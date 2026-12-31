//! [`RoleRepo`] 的内存实现(roles + user_roles)。
//! 共享存储与共用的件见 [`in_memory_support`](super::in_memory_support)。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::json;
use uuid::Uuid;

use super::in_memory_support;
use super::in_memory_support::{OutboxStore, RoleRecord, RoleStore, UserRow};
use super::in_memory_user_repo::InMemoryUserRepo;
use super::role_repo::{NewRole, Role, RoleGrant, RoleRepo};
use crate::idm_error::IdmError;

/// 角色内存实现。与 `InMemoryUserRepo` 可共享角色存储(见 [`InMemoryRoleRepo::new_shared_with`]),
/// 从而 `create_with_roles` / `set_roles` 写的授予对 `roles_for_user` / `list` 可见(镜像 PG 共表)。
///
/// # Panics
///
/// 各仓储方法在锁已中毒(共享这份存储的某个调用方持锁时 panic 过)时 panic:状态可能只改了一半,
/// 不能接着读(指南「Handling poison」)。
#[derive(Default)]
pub struct InMemoryRoleRepo {
    inner: Arc<RoleStore>,
    /// 只读,看持有者注销没有(镜像 PG 连 `users` 表)。
    users: Arc<Mutex<HashMap<Uuid, UserRow>>>,
    /// `pub(super)`:发件箱仓储的单测要比对它和用户 / 发件箱仓储共享的是同一份存储。
    pub(super) outbox: Arc<OutboxStore>,
}

impl InMemoryRoleRepo {
    /// 独立一份角色 / 发件箱存储;看不到账号,所以 `roles_for_users` 当它们都没注销。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 与给定 `InMemoryUserRepo` **共享**账号 / 角色 / 授予 / 发件箱存储 —— 内存模式下让两 repo 语义等价于 PG 共表。
    #[must_use]
    pub fn new_shared_with(users: &InMemoryUserRepo) -> Self {
        Self {
            inner: Arc::clone(&users.roles),
            users: Arc::clone(&users.store),
            outbox: Arc::clone(&users.outbox),
        }
    }
}

#[async_trait]
impl RoleRepo for InMemoryRoleRepo {
    async fn upsert(&self, role: NewRole<'_>, _by: Option<&str>) -> Result<Uuid, IdmError> {
        let mut roles = in_memory_support::lock(&self.inner.roles);
        if let Some(existing) = roles.iter_mut().find(|existing| existing.name == role.name) {
            existing.scope = role.scope; // 以调用方的代码闭集为准校正 scope
            return Ok(existing.id);
        }
        let id = Uuid::now_v7();
        roles.push(RoleRecord {
            id,
            name: role.name.to_owned(),
            display_name: role.display_name.to_owned(),
            scope: role.scope,
        });
        Ok(id)
    }

    async fn grant(&self, grant: RoleGrant, _by: Option<&str>) -> Result<(), IdmError> {
        in_memory_support::grant_all(
            &mut in_memory_support::lock(&self.inner.grants),
            grant.user_id,
            &[grant.role_id],
        );
        Ok(())
    }

    async fn roles_for_user(&self, user_id: Uuid) -> Result<Vec<String>, IdmError> {
        let grants = in_memory_support::lock(&self.inner.grants);
        let roles = in_memory_support::lock(&self.inner.roles);
        // 只回平台角色(镜像 PG 的 scope = 'platform' 过滤)
        Ok(in_memory_support::platform_role_names(
            &roles, &grants, user_id,
        ))
    }

    async fn roles_for_users(
        &self,
        user_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, Vec<String>>, IdmError> {
        let users = in_memory_support::lock(&self.users);
        let grants = in_memory_support::lock(&self.inner.grants);
        let roles = in_memory_support::lock(&self.inner.roles);
        let mut roles_by_user: HashMap<Uuid, Vec<String>> = HashMap::new();
        for user_id in user_ids {
            if users.get(user_id).is_some_and(|user| !user.is_alive()) {
                continue;
            }
            let names = in_memory_support::platform_role_names(&roles, &grants, *user_id);
            if !names.is_empty() {
                roles_by_user.insert(*user_id, names);
            }
        }
        Ok(roles_by_user)
    }

    async fn list(&self) -> Result<Vec<Role>, IdmError> {
        let mut list: Vec<Role> = in_memory_support::lock(&self.inner.roles)
            .iter()
            .map(|role| Role {
                id: role.id,
                name: role.name.clone(),
                display_name: role.display_name.clone(),
                scope: role.scope,
            })
            .collect();
        list.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(list)
    }

    async fn set_roles(
        &self,
        user_id: Uuid,
        role_ids: &[Uuid],
        _by: Option<&str>,
    ) -> Result<(), IdmError> {
        // 先校验:role_ids 必须都是存活角色,否则不动 grants(镜像 PG FK)。
        let role_names = in_memory_support::resolve_role_names(&self.inner, role_ids)?;

        // 全量替换:清该 user 的所有授予,再批量加新(去重)。幂等。
        let mut grants = in_memory_support::lock(&self.inner.grants);
        grants.retain(|grant| grant.user_id != user_id);
        in_memory_support::grant_all(&mut grants, user_id, role_ids);
        drop(grants);

        self.outbox.emit(
            "user.roles_set",
            user_id,
            json!({ "user_id": user_id, "roles": role_names }),
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tenant::RoleScope;

    /// 独立存储里没有账号:不能因此把谁都当成已注销。
    #[tokio::test]
    async fn standalone_repo_counts_every_holder_as_alive() {
        let repo = InMemoryRoleRepo::new();
        let role = NewRole {
            name: "auditor",
            display_name: "auditor",
            scope: RoleScope::Platform,
        };
        let role_id = repo.upsert(role, None).await.unwrap();
        let user_id = Uuid::now_v7();
        repo.grant(RoleGrant { user_id, role_id }, None)
            .await
            .unwrap();
        let roles_by_user = repo.roles_for_users(&[user_id]).await.unwrap();
        assert_eq!(roles_by_user[&user_id], ["auditor"]);
    }
}
