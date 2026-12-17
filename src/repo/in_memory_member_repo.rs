//! [`MemberRepo`] 的内存实现(tenant_members + member_roles)。
//! 共享存储与共用的件见 [`in_memory_support`](super::in_memory_support)。

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::in_memory_support::{MemberRecord, OutboxStore, RoleStore, TenantStore, UserRow};
use super::in_memory_user_repo::InMemoryUserRepo;
use super::list_page::{ListPage, ListResult};
use super::member_repo::MemberRepo;
use super::{event_payload, in_memory_support};
use crate::idm_error::IdmError;
use crate::tenant::{MemberKey, MemberStatus, Membership, Tenant, TenantStatus};

/// 成员内存实现。与 `InMemoryUserRepo` 共享用户(FK 校验)、角色(名 + scope)、租户、发件箱存储。
///
/// # Panics
///
/// 各仓储方法在锁已中毒(共享这份存储的某个调用方持锁时 panic 过)时 panic:状态可能只改了一半,
/// 不能接着读(指南「Handling poison」)。
#[derive(Default)]
pub struct InMemoryMemberRepo {
    users: Arc<Mutex<HashMap<Uuid, UserRow>>>,
    roles: Arc<RoleStore>,
    tenants: Arc<TenantStore>,
    outbox: Arc<OutboxStore>,
}

impl InMemoryMemberRepo {
    /// 独立一套存储(只有默认租户、没有账号)。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 与给定 `InMemoryUserRepo` **共享**用户 / 角色 / 租户 / 发件箱存储(镜像 PG 共表)。
    #[must_use]
    pub fn new_shared_with(users: &InMemoryUserRepo) -> Self {
        Self {
            users: Arc::clone(&users.store),
            roles: Arc::clone(&users.roles),
            tenants: Arc::clone(&users.tenants),
            outbox: Arc::clone(&users.outbox),
        }
    }

    fn to_membership(&self, tenant: &Tenant, record: &MemberRecord) -> Membership {
        Membership {
            tenant: tenant.clone(),
            user_id: record.key.user_id,
            status: record.status,
            roles: in_memory_support::tenant_role_names(&self.roles, &record.role_ids),
            last_used_at: record.last_used_at,
            added_at: record.added_at,
        }
    }

    /// 在成员行上改一下;不是成员 / 租户已软删 → `NotFound`。
    fn with_member<T>(
        &self,
        member: MemberKey,
        mutate: impl FnOnce(&mut MemberRecord) -> T,
    ) -> Result<T, IdmError> {
        let mut members = in_memory_support::lock(&self.tenants.members);
        self.ensure_tenant_alive(member.tenant_id)?;
        let record = members
            .iter_mut()
            .find(|record| record.key == member)
            .ok_or(IdmError::NotFound)?;
        Ok(mutate(record))
    }

    /// 租户须存活(未软删),否则 `NotFound` —— 成员写操作对已删租户一律 404(镜像 PG)。
    /// 锁序:调用方已持 members 锁,这里再取 tenants 锁(与 get / list 同序)。
    fn ensure_tenant_alive(&self, tenant_id: Uuid) -> Result<(), IdmError> {
        let tenants = in_memory_support::lock(&self.tenants.tenants);
        TenantStore::find_alive(&tenants, tenant_id)
            .map(|_| ())
            .ok_or(IdmError::NotFound)
    }
}

#[async_trait]
impl MemberRepo for InMemoryMemberRepo {
    async fn add(
        &self,
        member: MemberKey,
        role_ids: &[Uuid],
        _by: Option<&str>,
    ) -> Result<Membership, IdmError> {
        // 先校验(各自短暂持锁,避免与 UserRepo::list 的锁序交叉),后改状态。
        // role_ids 都得存在(镜像 PG member_roles → roles 的 FK)。
        in_memory_support::resolve_role_names(&self.roles, role_ids)?;
        // 用户须存活:已软删的账号同"不存在"(镜像 PG 的 deleted_at is null 检查)。
        let user_alive = in_memory_support::lock(&self.users)
            .get(&member.user_id)
            .is_some_and(UserRow::is_alive);
        if !user_alive {
            return Err(IdmError::NotFound);
        }
        let mut members = in_memory_support::lock(&self.tenants.members);
        let tenants = in_memory_support::lock(&self.tenants.tenants);
        let tenant =
            TenantStore::find_alive(&tenants, member.tenant_id).ok_or(IdmError::NotFound)?;
        if members.iter().any(|record| record.key == member) {
            return Err(IdmError::Conflict(
                "Already a member of this tenant".to_owned(),
            ));
        }
        let record = MemberRecord {
            key: member,
            status: MemberStatus::Active,
            last_used_at: None,
            added_at: OffsetDateTime::now_utc(),
            role_ids: in_memory_support::dedup_ids(role_ids),
        };
        let added = self.to_membership(tenant, &record);
        members.push(record);
        self.outbox.emit(
            "tenant.member_added",
            member.tenant_id,
            event_payload::member_added(
                member.tenant_id,
                member.user_id,
                added.status,
                &added.roles,
                added.added_at,
            ),
        );
        Ok(added)
    }

    async fn remove(&self, member: MemberKey, _by: Option<&str>) -> Result<(), IdmError> {
        let mut members = in_memory_support::lock(&self.tenants.members);
        self.ensure_tenant_alive(member.tenant_id)?;
        let before = members.len();
        members.retain(|record| record.key != member);
        if members.len() == before {
            return Err(IdmError::NotFound);
        }
        self.outbox.emit(
            "tenant.member_removed",
            member.tenant_id,
            event_payload::member(member.tenant_id, member.user_id, None, None),
        );
        Ok(())
    }

    async fn set_status(
        &self,
        member: MemberKey,
        status: MemberStatus,
        _by: Option<&str>,
    ) -> Result<(), IdmError> {
        self.with_member(member, |record| record.status = status)?;
        self.outbox.emit(
            "tenant.member_updated",
            member.tenant_id,
            event_payload::member(member.tenant_id, member.user_id, Some(status), None),
        );
        Ok(())
    }

    async fn set_roles(
        &self,
        member: MemberKey,
        role_ids: &[Uuid],
        _by: Option<&str>,
    ) -> Result<(), IdmError> {
        in_memory_support::resolve_role_names(&self.roles, role_ids)?;
        let ids = in_memory_support::dedup_ids(role_ids);
        let names = in_memory_support::tenant_role_names(&self.roles, &ids);
        self.with_member(member, |record| record.role_ids = ids)?;
        self.outbox.emit(
            "tenant.member_roles_set",
            member.tenant_id,
            event_payload::member(member.tenant_id, member.user_id, None, Some(&names)),
        );
        Ok(())
    }

    async fn get(&self, member: MemberKey) -> Result<Option<Membership>, IdmError> {
        let members = in_memory_support::lock(&self.tenants.members);
        let tenants = in_memory_support::lock(&self.tenants.tenants);
        let Some(tenant) = TenantStore::find_alive(&tenants, member.tenant_id) else {
            return Ok(None);
        };
        Ok(members
            .iter()
            .find(|record| record.key == member)
            .map(|record| self.to_membership(tenant, record)))
    }

    async fn list_by_tenant(
        &self,
        tenant_id: Uuid,
        page: &ListPage,
    ) -> Result<ListResult<Membership>, IdmError> {
        // 存活账号快照:先短暂持用户锁再放掉,不和成员 / 租户锁嵌套(建号路径是 用户锁 → 租户锁)。
        let alive_users: HashSet<Uuid> = in_memory_support::lock(&self.users)
            .values()
            .filter(|row| row.is_alive())
            .map(|row| row.id)
            .collect();
        let members = in_memory_support::lock(&self.tenants.members);
        let tenants = in_memory_support::lock(&self.tenants.tenants);
        let mut rows: Vec<Membership> = match TenantStore::find_alive(&tenants, tenant_id) {
            // 已软删账号不进成员列表 / total(镜像 PG 的 users.deleted_at is null 条件)
            Some(tenant) => members
                .iter()
                .filter(|record| {
                    record.key.tenant_id == tenant_id && alive_users.contains(&record.key.user_id)
                })
                .map(|record| self.to_membership(tenant, record))
                .collect(),
            None => Vec::new(),
        };
        rows.sort_by_key(|membership| membership.user_id);
        Ok(in_memory_support::paginate(rows, page, |membership| {
            membership.user_id
        }))
    }

    async fn memberships_for_user(&self, user_id: Uuid) -> Result<Vec<Membership>, IdmError> {
        let members = in_memory_support::lock(&self.tenants.members);
        let tenants = in_memory_support::lock(&self.tenants.tenants);
        let mut effective: Vec<Membership> = Vec::new();
        let active_records = members.iter().filter(|record| {
            record.key.user_id == user_id && record.status == MemberStatus::Active
        });
        for record in active_records {
            let active_tenant = TenantStore::find_alive(&tenants, record.key.tenant_id)
                .filter(|tenant| tenant.status == TenantStatus::Active);
            if let Some(tenant) = active_tenant {
                effective.push(self.to_membership(tenant, record));
            }
        }
        // last_used_at 降序、NULL 最后,再按租户 id 升序(镜像 PG ORDER BY)
        effective.sort_by(|left, right| {
            match (left.last_used_at, right.last_used_at) {
                (Some(left_used), Some(right_used)) => right_used.cmp(&left_used),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => Ordering::Equal,
            }
            .then_with(|| left.tenant.id.cmp(&right.tenant.id))
        });
        Ok(effective)
    }

    async fn touch_last_used(&self, member: MemberKey) -> Result<(), IdmError> {
        let now = OffsetDateTime::now_utc();
        self.with_member(member, |record| record.last_used_at = Some(now))
    }
}
