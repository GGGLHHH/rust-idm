//! [`SessionRepo`] 的内存实现(sessions)。
//! 共享存储与共用的件见 [`in_memory_support`](super::in_memory_support)。

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use time::OffsetDateTime;
use tokio::sync::RwLock;
use uuid::Uuid;

use super::in_memory_support::TenantStore;
use super::in_memory_user_repo::InMemoryUserRepo;
use super::session_repo::{
    AccountRepos, IssuedSession, NewSession, RotatedSession, Session, SessionRepo,
};
use super::{in_memory_support, session_repo};
use crate::idm_error::IdmError;
use crate::tenant::MemberKey;

/// 会话内存行。
struct SessionRow {
    session: Session,
    token_hash: String,
    expires_at: OffsetDateTime,
    revoked_at: Option<OffsetDateTime>,
}

/// 会话内存实现。
///
/// 登录 / 换发会话的几个方法用端口默认的组合方式:逐步调各个内存仓储,并发重放由 `revoke` 挡住(查和改在同一把锁里)。
/// 独立存储的([`Self::new`])也能用 —— 账号、角色、成员关系都从传进来的仓储读。
///
/// # Panics
///
/// 各仓储方法在锁已中毒(共享这份存储的某个调用方持锁时 panic 过)时 panic:状态可能只改了一半,
/// 不能接着读(指南「Handling poison」)。
#[derive(Default)]
pub struct InMemorySessionRepo {
    store: Mutex<Vec<SessionRow>>,
    /// 登录和换发拿读锁、`revoke_all` 拿写锁:撤销全部要等正在建的会话都建完,才撤得到它们。登录在锁里核对密码,所以改密码
    /// (先换 hash、再撤全部)要么被它看见,要么撤得到它建的会话。
    issuing: RwLock<()>,
    /// 租户存储(镜像 PG `sessions.tenant_id → tenants` 的外键:建会话时校验租户存在)。
    tenants: Arc<TenantStore>,
}

impl InMemorySessionRepo {
    /// 独立一份租户存储(只有默认租户)。要和别的内存仓储看同一批租户 → [`Self::new_shared_with`]。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 与给定 `InMemoryUserRepo` **共享**租户存储(镜像 PG 外键看的是同一张 tenants 表)。
    #[must_use]
    pub fn new_shared_with(users: &InMemoryUserRepo) -> Self {
        Self {
            tenants: Arc::clone(&users.tenants),
            ..Self::default()
        }
    }

    /// 给满足条件的活跃会话盖 revoked_at(已撤销的不动,幂等)。
    fn revoke_where(&self, predicate: impl Fn(&Session) -> bool) {
        let now = OffsetDateTime::now_utc();
        for row in in_memory_support::lock(&self.store).iter_mut() {
            if row.revoked_at.is_none() && predicate(&row.session) {
                row.revoked_at = Some(now);
            }
        }
    }
}

#[async_trait]
impl SessionRepo for InMemorySessionRepo {
    async fn create(
        &self,
        user_id: Uuid,
        tenant_id: Option<Uuid>,
        token_hash: &str,
        expires_at: OffsetDateTime,
        _by: Option<&str>,
    ) -> Result<Session, IdmError> {
        // 镜像 PG 外键:租户行须存在(已软删的行也还在,外键不拦)。
        if let Some(tenant_id) = tenant_id {
            let exists = in_memory_support::lock(&self.tenants.tenants)
                .iter()
                .any(|tenant| tenant.id == tenant_id);
            if !exists {
                return Err(IdmError::NotFound);
            }
        }
        let session = Session::new(user_id, tenant_id);
        in_memory_support::lock(&self.store).push(SessionRow {
            session: session.clone(),
            token_hash: token_hash.to_owned(),
            expires_at,
            revoked_at: None,
        });
        Ok(session)
    }

    async fn find_active(
        &self,
        token_hash: &str,
        now: OffsetDateTime,
    ) -> Result<Option<Session>, IdmError> {
        Ok(in_memory_support::lock(&self.store)
            .iter()
            .find(|row| {
                row.token_hash == token_hash && row.revoked_at.is_none() && row.expires_at > now
            })
            .map(|row| row.session.clone()))
    }

    async fn revoke(&self, session_id: Uuid) -> Result<bool, IdmError> {
        // 查 + 改在同一把锁里:镜像 PG 的条件更新,并发撤同一会话只有一个拿到 true。
        let mut store = in_memory_support::lock(&self.store);
        let active = store
            .iter_mut()
            .find(|row| row.session.id == session_id && row.revoked_at.is_none());
        let Some(row) = active else {
            return Ok(false);
        };
        row.revoked_at = Some(OffsetDateTime::now_utc());
        Ok(true)
    }

    async fn enter_latest_tenant(
        &self,
        user_id: Uuid,
        new_session: NewSession<'_>,
        repos: AccountRepos<'_>,
    ) -> Result<IssuedSession, IdmError> {
        let _issuing = self.issuing.read().await;
        session_repo::enter_latest_tenant_step_by_step(self, user_id, new_session, repos).await
    }

    async fn enter_tenant(
        &self,
        member: MemberKey,
        new_session: NewSession<'_>,
        repos: AccountRepos<'_>,
    ) -> Result<Option<Session>, IdmError> {
        let _issuing = self.issuing.read().await;
        session_repo::enter_tenant_step_by_step(self, member, new_session, repos).await
    }

    async fn enter_platform(
        &self,
        user_id: Uuid,
        new_session: NewSession<'_>,
        repos: AccountRepos<'_>,
    ) -> Result<Session, IdmError> {
        let _issuing = self.issuing.read().await;
        session_repo::enter_platform_step_by_step(self, user_id, new_session, repos).await
    }

    async fn rotate(
        &self,
        token_hash: &str,
        now: OffsetDateTime,
        next: NewSession<'_>,
        repos: AccountRepos<'_>,
    ) -> Result<RotatedSession, IdmError> {
        let _issuing = self.issuing.read().await;
        session_repo::rotate_step_by_step(self, token_hash, now, next, repos).await
    }

    async fn switch_tenant(
        &self,
        token_hash: &str,
        now: OffsetDateTime,
        member: MemberKey,
        next: NewSession<'_>,
        repos: AccountRepos<'_>,
    ) -> Result<RotatedSession, IdmError> {
        let _issuing = self.issuing.read().await;
        session_repo::switch_tenant_step_by_step(self, token_hash, now, member, next, repos).await
    }

    async fn revoke_all(&self, user_id: Uuid, except: Option<Uuid>) -> Result<(), IdmError> {
        let _nobody_issuing = self.issuing.write().await;
        self.revoke_where(|session| session.user_id == user_id && Some(session.id) != except);
        Ok(())
    }

    async fn revoke_for_member(&self, member: MemberKey) -> Result<(), IdmError> {
        self.revoke_where(|session| {
            session.tenant_id == Some(member.tenant_id) && session.user_id == member.user_id
        });
        Ok(())
    }

    async fn revoke_for_tenant(&self, tenant_id: Uuid) -> Result<(), IdmError> {
        self.revoke_where(|session| session.tenant_id == Some(tenant_id));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::time::Duration as StdDuration;

    use time::Duration;
    use tokio::time::timeout;

    use super::*;
    use crate::repo::{InMemoryMemberRepo, InMemoryRoleRepo, NewUser, UserRepo};
    use crate::tenant::DEFAULT_TENANT_ID;

    /// `task` 等在锁上,没有往下走。
    async fn assert_waits<T>(name: &str, task: impl Future<Output = T>) {
        let finished = timeout(StdDuration::from_millis(20), task).await.is_ok();
        assert!(!finished, "{name} 没有等锁");
    }

    /// 建会话的每条路都和 `revoke_all` 互斥:少一条,撤销全部就会漏掉从那条路正在建的会话。
    #[tokio::test]
    async fn every_way_to_issue_a_session_waits_for_revoke_all() {
        let users = InMemoryUserRepo::new();
        let sessions = InMemorySessionRepo::new_shared_with(&users);
        let roles = InMemoryRoleRepo::new_shared_with(&users);
        let members = InMemoryMemberRepo::new_shared_with(&users);
        let new_user = NewUser {
            username: "alice",
            password_hash: "hash",
            ..NewUser::default()
        };
        let user_id = users.create(new_user, None).await.unwrap().id;
        let member = MemberKey {
            tenant_id: DEFAULT_TENANT_ID,
            user_id,
        };
        let repos = AccountRepos::new(&users, &roles, &members);
        let now = OffsetDateTime::now_utc();
        let new_session = NewSession::new("new", now + Duration::hours(1), None);

        let revoking = sessions.issuing.write().await;
        assert_waits(
            "enter_latest_tenant",
            sessions.enter_latest_tenant(user_id, new_session, repos),
        )
        .await;
        assert_waits(
            "enter_tenant",
            sessions.enter_tenant(member, new_session, repos),
        )
        .await;
        assert_waits(
            "enter_platform",
            sessions.enter_platform(user_id, new_session, repos),
        )
        .await;
        assert_waits("rotate", sessions.rotate("old", now, new_session, repos)).await;
        assert_waits(
            "switch_tenant",
            sessions.switch_tenant("old", now, member, new_session, repos),
        )
        .await;
        drop(revoking);

        let _issuing = sessions.issuing.read().await;
        assert_waits("revoke_all", sessions.revoke_all(user_id, None)).await;
    }
}
