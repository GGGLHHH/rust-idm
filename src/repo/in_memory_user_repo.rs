//! [`UserRepo`] 的内存实现(users + user_password;建号时连带授角色 / 加成员)。
//! 共享存储与共用的件见 [`in_memory_support`](super::in_memory_support)。

use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use super::in_memory_support::{MemberRecord, OutboxStore, RoleStore, TenantStore, UserRow};
use super::list_page::{ListPage, ListResult, SortDirection};
use super::user_repo::{
    NewUser, User, UserListFilter, UserListRow, UserRepo, UserSortBy, UserWithHash,
};
use super::{event_payload, in_memory_support};
use crate::idm_error::IdmError;
use crate::tenant::{MemberKey, MemberStatus, TenantStatus};

/// 用户名 / 邮箱撞存活用户时的冲突消息(与 PG 实现同文)。
const USER_TAKEN: &str = "Username or email already taken";

/// 排序方向套到一个原始 `Ordering` 上。
fn apply_direction(ordering: Ordering, direction: SortDirection) -> Ordering {
    match direction {
        SortDirection::Ascending => ordering,
        SortDirection::Descending => ordering.reverse(),
    }
}

/// `NULLS LAST` 比较:非空恒排在空之前(与方向无关),两非空按方向比。
fn compare_nulls_last(
    left: Option<&str>,
    right: Option<&str>,
    direction: SortDirection,
) -> Ordering {
    match (left, right) {
        (Some(left), Some(right)) => apply_direction(left.cmp(right), direction),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

/// 单行比较:主键按 `sort_by` × 方向(email `NULLS LAST`),再以 id 兜底(同方向,镜像 PG)。
fn compare_rows(
    left: &UserListRow,
    right: &UserListRow,
    sort_by: UserSortBy,
    direction: SortDirection,
) -> Ordering {
    let primary = match sort_by {
        UserSortBy::Username => apply_direction(left.username.cmp(&right.username), direction),
        UserSortBy::CreatedAt => apply_direction(left.created_at.cmp(&right.created_at), direction),
        UserSortBy::Email => {
            compare_nulls_last(left.email.as_deref(), right.email.as_deref(), direction)
        }
    };
    primary.then_with(|| apply_direction(left.id.cmp(&right.id), direction))
}

/// 建号三处(create / create_with_roles / create_with_membership)共用:查重 → `precheck` → 写用户行。
/// `precheck` 在查重**之后**、写入**之前**跑(镜像 PG 先撞唯一索引、再撞后续外键的错误优先级),失败则不写;
/// 其返回值原样带回给调用方。
fn insert_user_row<T>(
    store: &mut HashMap<Uuid, UserRow>,
    new_user: NewUser<'_>,
    precheck: impl FnOnce() -> Result<T, IdmError>,
) -> Result<(User, T), IdmError> {
    let taken = store
        .values()
        .any(|row| row.takes(new_user.username, new_user.email));
    if taken {
        return Err(IdmError::Conflict(USER_TAKEN.to_owned()));
    }
    let extra = precheck()?;
    let row = UserRow {
        id: Uuid::now_v7(),
        username: new_user.username.to_owned(),
        email: new_user.email.map(str::to_owned),
        email_verified: false,
        password_hash: new_user.password_hash.to_owned(),
        created_at: OffsetDateTime::now_utc(),
        deleted_at: None,
    };
    let user = row.to_user();
    store.insert(row.id, row);
    Ok((user, extra))
}

/// 用户内存实现。它持有所有共享存储;其它内存仓储经 `new_shared_with(&users)` 共享。
///
/// # Panics
///
/// 各仓储方法在锁已中毒(共享这份存储的某个调用方持锁时 panic 过)时 panic:状态可能只改了一半,
/// 不能接着读(指南「Handling poison」)。
#[derive(Default)]
pub struct InMemoryUserRepo {
    /// 成员仓储也读它,镜像 PG `tenant_members.user_id → users` 的 FK(查用户是否存在)。
    pub(super) store: Arc<Mutex<HashMap<Uuid, UserRow>>>,
    pub(super) roles: Arc<RoleStore>,
    pub(super) outbox: Arc<OutboxStore>,
    pub(super) tenants: Arc<TenantStore>,
}

impl InMemoryUserRepo {
    /// 一套全新的空存储(只有默认租户)。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl UserRepo for InMemoryUserRepo {
    async fn create(&self, user: NewUser<'_>, _by: Option<&str>) -> Result<User, IdmError> {
        let mut store = in_memory_support::lock(&self.store);
        let (created, ()) = insert_user_row(&mut store, user, || Ok(()))?;
        drop(store);
        self.outbox.emit(
            "user.created",
            created.id,
            event_payload::user_created(&created, &[]),
        );
        Ok(created)
    }

    async fn find_by_identifier(&self, identifier: &str) -> Result<Option<UserWithHash>, IdmError> {
        let store = in_memory_support::lock(&self.store);
        let found = store.values().find(|row| {
            row.is_alive()
                && (row.username == identifier || row.email.as_deref() == Some(identifier))
        });
        Ok(found.map(|row| UserWithHash::new(row.to_user(), row.password_hash.clone())))
    }

    async fn find_by_id(&self, id: Uuid) -> Result<User, IdmError> {
        in_memory_support::lock(&self.store)
            .get(&id)
            .filter(|row| row.is_alive())
            .map(UserRow::to_user)
            .ok_or(IdmError::NotFound)
    }

    async fn find_by_ids(&self, ids: &[Uuid]) -> Result<Vec<User>, IdmError> {
        let store = in_memory_support::lock(&self.store);
        // 镜像 PG:只返存活行,查不到的 id 直接缺席(不报错)。
        Ok(ids
            .iter()
            .filter_map(|id| store.get(id))
            .filter(|row| row.is_alive())
            .map(UserRow::to_user)
            .collect())
    }

    async fn update(
        &self,
        id: Uuid,
        username: &str,
        email: Option<&str>,
        _by: Option<&str>,
    ) -> Result<User, IdmError> {
        let mut store = in_memory_support::lock(&self.store);
        // 冲突检查(排除自己):username / email 撞别的存活用户
        let taken = store
            .values()
            .any(|row| row.id != id && row.takes(username, email));
        if taken {
            return Err(IdmError::Conflict(USER_TAKEN.to_owned()));
        }
        let row = store
            .get_mut(&id)
            .filter(|row| row.is_alive())
            .ok_or(IdmError::NotFound)?;
        // PUT 全量替换:username 必填、email 总替换(含清空),替换 email 即重置验证。
        row.username = username.to_owned();
        row.email = email.map(str::to_owned);
        row.email_verified = false;
        let user = row.to_user();
        self.outbox
            .emit("user.updated", user.id, event_payload::user_updated(&user));
        Ok(user)
    }

    async fn soft_delete(&self, id: Uuid, _by: Option<&str>) -> Result<(), IdmError> {
        let mut store = in_memory_support::lock(&self.store);
        let row = store
            .get_mut(&id)
            .filter(|row| row.is_alive())
            .ok_or(IdmError::NotFound)?;
        row.deleted_at = Some(OffsetDateTime::now_utc());
        self.outbox
            .emit("user.deleted", id, json!({ "user_id": id }));
        Ok(())
    }

    async fn update_password(&self, user_id: Uuid, password_hash: &str) -> Result<(), IdmError> {
        let mut store = in_memory_support::lock(&self.store);
        let row = store
            .get_mut(&user_id)
            .filter(|row| row.is_alive())
            .ok_or(IdmError::NotFound)?;
        row.password_hash = password_hash.to_owned();
        Ok(())
    }

    async fn password_hash(&self, user_id: Uuid) -> Result<Option<String>, IdmError> {
        Ok(in_memory_support::lock(&self.store)
            .get(&user_id)
            .filter(|row| row.is_alive())
            .map(|row| row.password_hash.clone()))
    }

    async fn create_with_roles(
        &self,
        user: NewUser<'_>,
        role_ids: &[Uuid],
        _by: Option<&str>,
    ) -> Result<User, IdmError> {
        let mut store = in_memory_support::lock(&self.store);
        // 查重之后、写入之前校验 role_ids 都是存活角色(镜像 PG user_roles 对 roles 的 FK),否则不动任何存储。
        let (created, role_names) = insert_user_row(&mut store, user, || {
            in_memory_support::resolve_role_names(&self.roles, role_ids)
        })?;
        drop(store);
        in_memory_support::grant_all(
            &mut in_memory_support::lock(&self.roles.grants),
            created.id,
            role_ids,
        );
        self.outbox.emit(
            "user.created",
            created.id,
            event_payload::user_created(&created, &role_names),
        );
        Ok(created)
    }

    async fn create_with_membership(
        &self,
        user: NewUser<'_>,
        tenant_id: Uuid,
        role_ids: &[Uuid],
        _by: Option<&str>,
    ) -> Result<User, IdmError> {
        let mut store = in_memory_support::lock(&self.store);
        // 查重之后、写入之前:校验角色(FK)+ 判断租户能不能加入(存活且 active;否则只建账号)。
        let (created, joinable) = insert_user_row(&mut store, user, || {
            in_memory_support::resolve_role_names(&self.roles, role_ids)?;
            let tenants = in_memory_support::lock(&self.tenants.tenants);
            Ok(TenantStore::find_alive(&tenants, tenant_id)
                .is_some_and(|tenant| tenant.status == TenantStatus::Active))
        })?;
        drop(store);
        self.outbox.emit(
            "user.created",
            created.id,
            event_payload::user_created(&created, &[]),
        );

        if joinable {
            let ids = in_memory_support::dedup_ids(role_ids);
            let names = in_memory_support::tenant_role_names(&self.roles, &ids);
            in_memory_support::lock(&self.tenants.members).push(MemberRecord {
                key: MemberKey {
                    tenant_id,
                    user_id: created.id,
                },
                status: MemberStatus::Active,
                last_used_at: None,
                role_ids: ids,
            });
            self.outbox.emit(
                "tenant.member_added",
                tenant_id,
                event_payload::member(
                    tenant_id,
                    created.id,
                    Some(MemberStatus::Active),
                    Some(&names),
                ),
            );
        }
        Ok(created)
    }

    async fn list(
        &self,
        filter: &UserListFilter,
        sort_by: UserSortBy,
        direction: SortDirection,
        page: &ListPage,
    ) -> Result<ListResult<UserListRow>, IdmError> {
        let store = in_memory_support::lock(&self.store);
        let grants = in_memory_support::lock(&self.roles.grants);
        let roles = in_memory_support::lock(&self.roles.roles);
        let username_query: Option<String> = filter
            .username
            .as_ref()
            .map(|username| username.to_lowercase());
        let mut rows: Vec<UserListRow> = Vec::new();
        let alive_rows = store.values().filter(|row| row.is_alive());
        for row in alive_rows {
            let username_matches = username_query
                .as_ref()
                .is_none_or(|query| row.username.to_lowercase().contains(query));
            let created_in_range = filter
                .created_from
                .is_none_or(|from| row.created_at >= from)
                && filter.created_to.is_none_or(|to| row.created_at <= to);
            if !username_matches || !created_in_range {
                continue;
            }
            // 存活**平台**角色名(按名排序,parity with PG 子查询 ORDER BY r.name)。user_roles 里的租户
            // 作用域行(迁移 0004 复制残留)不算,镜像 PG 的 scope = 'platform' 过滤。
            let mut role_names = in_memory_support::platform_role_names(&roles, &grants, row.id);
            role_names.sort();
            let any_matches = filter.roles_any.is_empty()
                || filter
                    .roles_any
                    .iter()
                    .any(|name| role_names.contains(name));
            let none_matches = filter
                .roles_none
                .iter()
                .any(|name| role_names.contains(name));
            if !any_matches || none_matches {
                continue;
            }
            rows.push(UserListRow::new(row.to_user(), role_names));
        }
        rows.sort_by(|left, right| compare_rows(left, right, sort_by, direction));

        match *page {
            ListPage::Offset {
                offset,
                limit,
                with_total,
            } => {
                let total = with_total.then_some(rows.len() as u64);
                let page_rows: Vec<UserListRow> = rows
                    .into_iter()
                    .skip(offset as usize)
                    .take(limit as usize)
                    .collect();
                Ok(ListResult::new(page_rows, total, None))
            }
            ListPage::Cursor { after, limit } => {
                // 镜像 PG:先 WHERE id keyset(相对方向),再 ORDER BY,再取 limit + 1 判下一页。
                let kept: Vec<UserListRow> = rows
                    .into_iter()
                    .filter(|row| {
                        after.is_none_or(|after| match direction {
                            SortDirection::Ascending => row.id > after,
                            SortDirection::Descending => row.id < after,
                        })
                    })
                    .collect();
                Ok(ListResult::from_cursor_rows(kept, limit, |row| row.id))
            }
        }
    }
}
