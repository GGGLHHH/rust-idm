//! 内存仓储共用的件:共享存储(用户行、角色 + 授予、租户 + 成员、发件箱)、取锁、角色名解析、分页。
//!
//! 内存实现是脚手架默认:无 DB 即可跑通注册 / 登录全链路 + 写单测;镜像 PG 的软删过滤、username 唯一、
//! email(有则)唯一、外键,保 parity。
//!
//! 各仓储方法在锁已中毒(别的线程持锁时 panic 过)时 panic,见 [`lock`]。
//!
//! **共享存储用 `Arc<Mutex<…>>`**:PG 下几个仓储读写同一个库的不同表(外键、跨表查询);内存下要镜像这一点,
//! 各仓储就得共享同一份存储(`new_shared_with(&users)`)。改成借用会让每个仓储带生命周期参数、一路传染到
//! `AuthService` 和消费方的 `AppState`,属于指南「Avoid Rc and Arc」例外里"替代的借用结构过于复杂"的情形。

use std::sync::{Mutex, MutexGuard};

use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use super::list_page::{ListPage, ListResult};
use super::outbox_repo::OutboxRecord;
use super::role_repo::RoleGrant;
use super::tenant_repo::NewTenant;
use super::user_repo::User;
use crate::idm_error::IdmError;
use crate::tenant::{DEFAULT_TENANT_ID, MemberKey, MemberStatus, RoleScope, Tenant};

/// 取锁。中毒 = 别的线程持锁时 panic 过、状态可能只改了一半 —— 不去读里面的数据(指南「Handling poison」),
/// 直接 panic。
pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .expect("内存仓储的锁已中毒:持锁的线程 panic 过")
}

/// 内存内部行:比 `User` 多 password_hash + deleted_at(DTO 不暴露)。
/// `password_hash` 为 `None` = 没有密码(手机号注册、还没设初始密码;镜像 PG 没有 `user_password` 行)。
/// `updated_at` 镜像 PG `users` 表的触发器:只有改这一行的写(`update` / `soft_delete`)才刷新它,
/// 改密码(另一张表)、改角色、改成员关系不动它。
pub(super) struct UserRow {
    pub(super) id: Uuid,
    pub(super) username: String,
    pub(super) email: Option<String>,
    pub(super) email_verified: bool,
    pub(super) phone: Option<String>,
    pub(super) password_hash: Option<String>,
    /// `password_hash` 是自动生成的(镜像 `user_password.generated`)。
    pub(super) password_generated: bool,
    pub(super) quick_signup: bool,
    pub(super) username_changes: u32,
    pub(super) created_at: OffsetDateTime,
    pub(super) updated_at: OffsetDateTime,
    pub(super) deleted_at: Option<OffsetDateTime>,
}

impl UserRow {
    pub(super) fn to_user(&self) -> User {
        User {
            id: self.id,
            username: self.username.clone(),
            email: self.email.clone(),
            email_verified: self.email_verified,
            phone: self.phone.clone(),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }

    pub(super) fn is_alive(&self) -> bool {
        self.deleted_at.is_none()
    }

    /// 是否占用了 `username` / `email`(唯一性只看存活行,镜像两个 partial unique 索引)。
    pub(super) fn takes(&self, username: &str, email: Option<&str>) -> bool {
        self.is_alive()
            && (self.username == username || (email.is_some() && self.email.as_deref() == email))
    }

    /// 是否占用了手机号 `phone`(只看存活行,镜像 `users_phone_alive_uidx`)。
    pub(super) fn takes_phone(&self, phone: &str) -> bool {
        self.is_alive() && self.phone.as_deref() == Some(phone)
    }
}

/// 角色 + 授予关系的**共享**存储:`UserRepo`(create_with_roles / list 读角色名)与 `RoleRepo`
/// (upsert / grant / set_roles / roles_for_user)必须共用同一份,才能镜像 PG 两 repo 共表的语义。
#[derive(Default)]
pub(super) struct RoleStore {
    /// 存活角色(内存无软删)。
    pub(super) roles: Mutex<Vec<RoleRecord>>,
    /// 平台角色授予(`user_roles`)。
    pub(super) grants: Mutex<Vec<RoleGrant>>,
}

pub(super) struct RoleRecord {
    pub(super) id: Uuid,
    pub(super) name: String,
    pub(super) display_name: String,
    pub(super) scope: RoleScope,
}

/// 把 role_ids 解到存活角色名(按名排序),供 `user.created` / `user.roles_set` 的 outbox payload 用;
/// 成员仓储的 `add` / `set_roles` 也拿它只做存在性校验。任一 id 查不到存活角色 → `NotFound`
/// (镜像 PG user_roles / member_roles → roles 的 FK:非法 role_id 整体失败)。
pub(super) fn resolve_role_names(
    store: &RoleStore,
    role_ids: &[Uuid],
) -> Result<Vec<String>, IdmError> {
    let roles = lock(&store.roles);
    let mut names: Vec<String> = Vec::with_capacity(role_ids.len());
    for role_id in role_ids {
        let role = roles
            .iter()
            .find(|role| role.id == *role_id)
            .ok_or(IdmError::NotFound)?;
        names.push(role.name.clone());
    }
    names.sort();
    Ok(names)
}

/// role_ids 里**租户角色**的名字(按名排序)——`Membership.roles` 与成员事件 payload 共用。
pub(super) fn tenant_role_names(store: &RoleStore, role_ids: &[Uuid]) -> Vec<String> {
    let roles = lock(&store.roles);
    let mut names: Vec<String> = roles
        .iter()
        .filter(|role| role.scope == RoleScope::Tenant && role_ids.contains(&role.id))
        .map(|role| role.name.clone())
        .collect();
    names.sort();
    names
}

/// 某用户经 `user_roles` 授予的存活**平台**角色名(按名排序)。
pub(super) fn platform_role_names(
    roles: &[RoleRecord],
    grants: &[RoleGrant],
    user_id: Uuid,
) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let user_grants = grants.iter().filter(|grant| grant.user_id == user_id);
    for grant in user_grants {
        let platform_role = roles
            .iter()
            .find(|role| role.id == grant.role_id && role.scope == RoleScope::Platform);
        if let Some(role) = platform_role {
            names.push(role.name.clone());
        }
    }
    names.sort();
    names
}

/// 给 `user_id` 授 `role_ids`(已授的跳过,镜像 PG 主键冲突 do nothing)。
pub(super) fn grant_all(grants: &mut Vec<RoleGrant>, user_id: Uuid, role_ids: &[Uuid]) {
    for role_id in role_ids {
        let grant = RoleGrant {
            user_id,
            role_id: *role_id,
        };
        if !grants.contains(&grant) {
            grants.push(grant);
        }
    }
}

/// 去重保序(镜像 PG 主键冲突跳过)。
pub(super) fn dedup_ids(role_ids: &[Uuid]) -> Vec<Uuid> {
    let mut ids: Vec<Uuid> = Vec::with_capacity(role_ids.len());
    for role_id in role_ids {
        if !ids.contains(role_id) {
            ids.push(*role_id);
        }
    }
    ids
}

/// 发件箱内部行:比 `OutboxRecord` 多 `published_at`(是否已发布,对外不暴露 —— poll 只返未发布行)。
pub(super) struct OutboxRow {
    pub(super) id: i64,
    pub(super) event_type: String,
    pub(super) aggregate_id: Uuid,
    pub(super) payload: Value,
    pub(super) created_at: OffsetDateTime,
    pub(super) published_at: Option<OffsetDateTime>,
}

impl OutboxRow {
    pub(super) fn to_record(&self) -> OutboxRecord {
        OutboxRecord {
            id: self.id,
            event_type: self.event_type.clone(),
            aggregate_id: self.aggregate_id,
            payload: self.payload.clone(),
            created_at: self.created_at,
        }
    }
}

/// 发件箱的**共享**存储:各仓储写方法内 emit 与 `InMemoryOutboxRepo`(poll / mark)共用同一份,
/// 镜像 PG "同库不同表" 的语义。
#[derive(Default)]
pub(super) struct OutboxStore {
    pub(super) rows: Mutex<Vec<OutboxRow>>,
}

impl OutboxStore {
    /// 内部 emit 助手:追加一行(id 递增,未发布)。
    pub(super) fn emit(&self, event_type: &str, aggregate_id: Uuid, payload: Value) {
        let mut rows = lock(&self.rows);
        let id = rows.len() as i64 + 1;
        rows.push(OutboxRow {
            id,
            event_type: event_type.to_owned(),
            aggregate_id,
            payload,
            created_at: OffsetDateTime::now_utc(),
            published_at: None,
        });
    }
}

/// 租户 + 成员关系的**共享**存储。构造时就带默认租户(镜像迁移 0004 的插入)。
pub(super) struct TenantStore {
    /// 含已软删(slug 不复用要看它们)。
    pub(super) tenants: Mutex<Vec<Tenant>>,
    pub(super) members: Mutex<Vec<MemberRecord>>,
}

impl Default for TenantStore {
    fn default() -> Self {
        let default_tenant = Tenant::new(
            DEFAULT_TENANT_ID,
            NewTenant {
                slug: "default",
                name: "默认组织",
            },
            OffsetDateTime::now_utc(),
        );
        Self {
            tenants: Mutex::new(vec![default_tenant]),
            members: Mutex::new(Vec::new()),
        }
    }
}

impl TenantStore {
    /// 存活(未软删)的租户。
    pub(super) fn find_alive(tenants: &[Tenant], id: Uuid) -> Option<&Tenant> {
        tenants
            .iter()
            .find(|tenant| tenant.id == id && tenant.deleted_at.is_none())
    }
}

/// 成员内存行:`role_ids` 即该成员在该租户的 member_roles。
pub(super) struct MemberRecord {
    pub(super) key: MemberKey,
    pub(super) status: MemberStatus,
    pub(super) last_used_at: Option<OffsetDateTime>,
    pub(super) added_at: OffsetDateTime,
    pub(super) role_ids: Vec<Uuid>,
}

/// 内存侧 offset / cursor 分页(`rows` 已按 key 升序)。
pub(super) fn paginate<T>(
    rows: Vec<T>,
    page: &ListPage,
    key: impl Fn(&T) -> Uuid,
) -> ListResult<T> {
    match *page {
        ListPage::Offset {
            offset,
            limit,
            with_total,
        } => {
            let total = with_total.then_some(rows.len() as u64);
            let page_rows: Vec<T> = rows
                .into_iter()
                .skip(offset as usize)
                .take(limit as usize)
                .collect();
            ListResult::new(page_rows, total, None)
        }
        ListPage::Cursor { after, limit } => {
            let kept: Vec<T> = rows
                .into_iter()
                .filter(|row| after.is_none_or(|after| key(row) > after))
                .take(limit as usize + 1)
                .collect();
            ListResult::from_cursor_rows(kept, limit, key)
        }
    }
}
