//! 会话仓储端口 [`SessionRepo`]、会话实体 [`Session`],和登录 / 换发会话的进出参([`NewSession`] / [`AccountRepos`] /
//! [`IssuedSession`] / [`RotatedSession`])。

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::member_repo::MemberRepo;
use super::role_repo::RoleRepo;
use super::user_repo::{User, UserRepo};
use crate::idm_error::{CredentialFailure, IdmError};
use crate::tenant::{MemberKey, Membership};

/// 会话内部实体。`id` 同时作 JWT 的 `jti`。
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct Session {
    /// 会话 id(uuid v7)= access token 的 `jti`。
    pub id: Uuid,
    /// 会话所属账号。
    pub user_id: Uuid,
    /// 会话所在租户,`None` = 平台上下文。
    pub tenant_id: Option<Uuid>,
}

impl Session {
    /// 新会话:生成 uuid v7 作 `id`(读回已有行时再改 `id`)。给自己实现 [`SessionRepo`] 的调用方用。
    #[must_use]
    pub fn new(user_id: Uuid, tenant_id: Option<Uuid>) -> Self {
        Self {
            id: Uuid::now_v7(),
            user_id,
            tenant_id,
        }
    }
}

/// 要建的会话。
#[derive(Clone, Copy, PartialEq)]
#[non_exhaustive]
pub struct NewSession<'fields> {
    /// 新 refresh token 的 SHA-256 hash(明文不入库)。
    pub token_hash: &'fields str,
    /// 到期时刻。
    pub expires_at: OffsetDateTime,
    /// 审计主体(created_by / updated_by)。
    pub by: Option<&'fields str>,
    /// 密码登录时:刚才验过的那份密码 hash(库里存的原样)。`None` = 不凭密码(验证码登录、注册、换发)。
    /// 三个 `enter_*` 建会话时拿它再核对一遍,见 [`SessionRepo::enter_latest_tenant`]。
    pub verified_password: Option<&'fields str>,
}

/// 手写 `Debug`:两个 hash 都不进日志。
impl fmt::Debug for NewSession<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewSession")
            .field("expires_at", &self.expires_at)
            .field("by", &self.by)
            .finish_non_exhaustive()
    }
}

impl<'fields> NewSession<'fields> {
    /// 组装,不凭密码(凭密码的再接 [`Self::with_verified_password`])。
    #[must_use]
    pub fn new(
        token_hash: &'fields str,
        expires_at: OffsetDateTime,
        by: Option<&'fields str>,
    ) -> Self {
        Self {
            token_hash,
            expires_at,
            by,
            verified_password: None,
        }
    }

    /// 凭密码登录:`password_hash` = 刚才验过的那份 hash。
    #[must_use]
    pub fn with_verified_password(self, password_hash: &'fields str) -> Self {
        Self {
            verified_password: Some(password_hash),
            ..self
        }
    }
}

/// 登录 / 换发会话时要一起读写的另外三个仓储。[`SessionRepo`] 的默认实现用它们一步步组合;PG 实现在一条 SQL 里
/// 直接读写同库的表,不经过它们。
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct AccountRepos<'repos> {
    /// 账号。
    pub users: &'repos dyn UserRepo,
    /// 平台角色。
    pub roles: &'repos dyn RoleRepo,
    /// 成员关系(租户角色、最近使用)。
    pub members: &'repos dyn MemberRepo,
}

impl<'repos> AccountRepos<'repos> {
    /// 组装。
    #[must_use]
    pub fn new(
        users: &'repos dyn UserRepo,
        roles: &'repos dyn RoleRepo,
        members: &'repos dyn MemberRepo,
    ) -> Self {
        Self {
            users,
            roles,
            members,
        }
    }

    /// 凭密码建的会话:账号还在、密码还是刚验过的那份,才放行。
    async fn recheck_password(
        self,
        user_id: Uuid,
        new_session: NewSession<'_>,
    ) -> Result<(), IdmError> {
        let Some(verified) = new_session.verified_password else {
            return Ok(());
        };
        let current = self.users.password_hash(user_id).await?;
        if current.as_deref() == Some(verified) {
            Ok(())
        } else {
            Err(IdmError::InvalidCredentials(CredentialFailure::BadPassword))
        }
    }

    /// 在该租户的**有效**成员关系(成员 active + 租户 active 且未删);否则 `None`。
    async fn effective_membership(self, member: MemberKey) -> Result<Option<Membership>, IdmError> {
        let membership = self.members.get(member).await?;
        Ok(membership.filter(Membership::is_effective))
    }
}

/// 新建的会话,连同签发 access token 要用的身份(和建会话在同一次调用里读到)。
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct IssuedSession {
    /// 新会话。
    pub session: Session,
    /// 会话主人的平台角色名(按名排序)。
    pub platform_roles: Vec<String>,
    /// 会话所在租户的成员关系(含租户角色);`None` = 平台上下文。`last_used_at` 是记这一次之前的值。
    pub membership: Option<Membership>,
}

impl IssuedSession {
    /// 组装(给自己实现 [`SessionRepo`] 的调用方用)。
    #[must_use]
    pub fn new(
        session: Session,
        platform_roles: Vec<String>,
        membership: Option<Membership>,
    ) -> Self {
        Self {
            session,
            platform_roles,
            membership,
        }
    }
}

/// 用旧会话换来的新会话([`SessionRepo::rotate`] / [`SessionRepo::switch_tenant`])。
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct RotatedSession {
    /// 会话的主人(换的时候重新读到的存活账号)。
    pub user: User,
    /// 新会话和它的身份。
    pub issued: IssuedSession,
}

impl RotatedSession {
    /// 组装(给自己实现 [`SessionRepo`] 的调用方用)。
    #[must_use]
    pub fn new(user: User, issued: IssuedSession) -> Self {
        Self { user, issued }
    }
}

/// 会话仓储端口。
///
/// 登录和换发会话的方法(`enter_latest_tenant` / `enter_tenant` / `enter_platform` / `rotate` / `switch_tenant`)要读写别的仓储管的表,各有一份
/// 只用旧方法组合的**默认实现**:自己实现本端口的不写也能用,只是一次要调好几次仓储。PG 实现各覆盖成一条 SQL。
///
/// 默认实现的几步之间有空当,保证不了 [`Self::revoke_all`] 里「正在换发的也算」和「正在凭旧密码登录的也算」那两条:自己实现
/// 本端口的要覆盖它们,或者像内存实现那样在外面加锁。
#[async_trait]
pub trait SessionRepo: Send + Sync {
    /// 建会话(refresh token 只落 SHA-256 hash,明文不入库)。返回的 `Session.id` 即 JWT `jti`。
    /// `tenant_id` = 会话所在租户(`None` = 平台上下文);租户行不存在 → `NotFound`(FK;已软删的行仍在,
    /// 不拦 —— 能否进入由 service 判断)。内存实现要和租户仓储看同一批租户须用
    /// `InMemorySessionRepo::new_shared_with`。
    async fn create(
        &self,
        user_id: Uuid,
        tenant_id: Option<Uuid>,
        token_hash: &str,
        expires_at: OffsetDateTime,
        by: Option<&str>,
    ) -> Result<Session, IdmError>;

    /// 按 refresh token hash 查**活跃**会话(未撤销、未过期)。
    async fn find_active(
        &self,
        token_hash: &str,
        now: OffsetDateTime,
    ) -> Result<Option<Session>, IdmError>;

    /// 撤销会话(盖 revoked_at)。**条件更新**(只动未撤销的行):真撤掉了一行 → `true`;
    /// 已撤销 / 不存在 → `false`(幂等,不报错)。并发撤同一会话只有一个调用方拿到 `true` ——
    /// [`Self::rotate`] / [`Self::switch_tenant`] 的默认实现靠它做轮换闸:拿到 `false` 说明这个 refresh token 已被别人
    /// 用掉,不能再签新会话。
    async fn revoke(&self, session_id: Uuid) -> Result<bool, IdmError>;

    /// **登录进默认租户的原子单元**:进账号最近用过的有效租户([`MemberRepo::memberships_for_user`] 的第一个),记它的
    /// `last_used_at`,建会话。一个有效的都没有 → 平台上下文的会话(`membership` 为 `None`)。
    ///
    /// 挑中之后、记 `last_used_at` 之前刚好被并发移出那个租户(PG 上刚好被停用也是)→ 同样按平台上下文建,不让登录
    /// 失败。
    ///
    /// `new_session` 带着 [`verified_password`](NewSession::verified_password) 时,**建会话的同时再核对一次**:密码已经不是
    /// 那一份(验完之后刚好被改掉),或者账号已注销 → `InvalidCredentials(BadPassword)`,什么都不写。验密码要几十毫秒,不核对
    /// 的话,拿旧密码登录的人只要赶在这个空当里,改密码就赶不走他。不带的不核对、也不看账号是否存活:调用方刚确认过身份。
    ///
    /// 「账号已注销」这一条是**尽力而为**:正好和注销同时发生时,PG 上仍可能建出一个会话。它续不了期([`Self::rotate`] 要求账号
    /// 存活),最多活到 access token 过期。
    async fn enter_latest_tenant(
        &self,
        user_id: Uuid,
        new_session: NewSession<'_>,
        repos: AccountRepos<'_>,
    ) -> Result<IssuedSession, IdmError> {
        enter_latest_tenant_step_by_step(self, user_id, new_session, repos).await
    }

    /// **登录进指定租户的原子单元**:`member` 是有效成员(成员 active + 租户 active 且未删)→ 记 `last_used_at`、建会话;
    /// 不是(含刚好被并发移出)→ `None`,什么都不写。密码的核对同 [`Self::enter_latest_tenant`],先于成员关系判断。
    async fn enter_tenant(
        &self,
        member: MemberKey,
        new_session: NewSession<'_>,
        repos: AccountRepos<'_>,
    ) -> Result<Option<Session>, IdmError> {
        enter_tenant_step_by_step(self, member, new_session, repos).await
    }

    /// **登录进平台上下文的原子单元**:建一个不带租户的会话。密码的核对同 [`Self::enter_latest_tenant`]。
    async fn enter_platform(
        &self,
        user_id: Uuid,
        new_session: NewSession<'_>,
        repos: AccountRepos<'_>,
    ) -> Result<Session, IdmError> {
        enter_platform_step_by_step(self, user_id, new_session, repos).await
    }

    /// **续期的原子单元**:用掉 `token_hash` 的活跃会话,换一个**同租户**的新会话。旧行只标记撤销、不删;账号、平台角色、
    /// 成员关系都重新读;不记 `last_used_at`。按这个顺序判断,任何一条不过都不建新会话:
    ///
    /// 1. 没有活跃会话(查不到 / 已撤销 / 到 `now` 已过期 / 刚好被并发用掉)→ `Unauthorized`;
    /// 2. 账号已软删 → `NotFound`,旧会话**照样作废**;
    /// 3. 会话带租户,而账号不再是那里的有效成员(成员 active + 租户 active 且未删)→ `Unauthorized`,旧会话**照样作废**。
    ///
    /// 同一个 `token_hash` 并发调用只有一个成功。默认实现靠 [`Self::revoke`] 的返回值做闸;PG 实现是一条语句,
    /// 库出错时旧会话也不动。
    async fn rotate(
        &self,
        token_hash: &str,
        now: OffsetDateTime,
        next: NewSession<'_>,
        repos: AccountRepos<'_>,
    ) -> Result<RotatedSession, IdmError> {
        rotate_step_by_step(self, token_hash, now, next, repos).await
    }

    /// **切换租户的原子单元**:用掉 `token_hash` 的活跃会话,换一个在 `member.tenant_id` 里的新会话,并记那里的
    /// `last_used_at`。`member.user_id` = 调用方已认证的身份。旧行只标记撤销、不删。按这个顺序判断,任何一条不过都不建新会话、
    /// **原会话不动**:
    ///
    /// 1. 没有活跃会话(同 [`Self::rotate`])→ `Unauthorized`;
    /// 2. 会话不是 `member.user_id` 的 → `Unauthorized`;
    /// 3. 不是 `member.tenant_id` 的有效成员 → `Forbidden`;
    /// 4. 账号已软删 → `NotFound`;
    /// 5. 判断完、记 `last_used_at` 之前刚好被并发移出那个租户 → `Forbidden`(PG 上刚好被停用也是);
    /// 6. 会话刚好被并发用掉 → `Unauthorized`(这时 `last_used_at` 已经记了:先记它再撤旧会话,才能保证第 5 条
    ///    不动原会话)。
    async fn switch_tenant(
        &self,
        token_hash: &str,
        now: OffsetDateTime,
        member: MemberKey,
        next: NewSession<'_>,
        repos: AccountRepos<'_>,
    ) -> Result<RotatedSession, IdmError> {
        switch_tenant_step_by_step(self, token_hash, now, member, next, repos).await
    }

    /// 撤销用户的所有活跃会话;`except` 排除某会话(改密保留当前)。
    ///
    /// **正在换发的也算**:来撤的时候 [`Self::rotate`] / [`Self::switch_tenant`] 正做到一半,那么这里返回之后,它换出来的会话
    /// 同样不能再用。否则拿着泄露的 refresh token 不停续期的人,改密码、登出全部都赶不走。
    ///
    /// **先改密码、再来撤的,正在凭旧密码登录的也算**:这里返回之后,它建出来的会话同样不能再用。`except` 只认 id:它刚好被
    /// 换掉的话,换出来的那个照撤。
    async fn revoke_all(&self, user_id: Uuid, except: Option<Uuid>) -> Result<(), IdmError>;

    /// 撤销某成员**在该租户里**的全部活跃会话(移出 / 停用成员时)。别的租户、平台上下文的会话不动。幂等。
    async fn revoke_for_member(&self, member: MemberKey) -> Result<(), IdmError>;

    /// 撤销某租户里所有人的活跃会话(停用 / 删除租户时)。幂等。
    async fn revoke_for_tenant(&self, tenant_id: Uuid) -> Result<(), IdmError>;
}

/// [`SessionRepo::enter_latest_tenant`] 的默认实现,用法同 [`rotate_step_by_step`]。
pub(super) async fn enter_latest_tenant_step_by_step<S: SessionRepo + ?Sized>(
    sessions: &S,
    user_id: Uuid,
    new_session: NewSession<'_>,
    repos: AccountRepos<'_>,
) -> Result<IssuedSession, IdmError> {
    repos.recheck_password(user_id, new_session).await?;
    let memberships = repos.members.memberships_for_user(user_id).await?;
    let membership: Option<Membership> = match memberships.into_iter().next() {
        None => None,
        Some(latest) => match repos.members.touch_last_used(latest.key()).await {
            Ok(()) => Some(latest),
            Err(IdmError::NotFound) => None,
            Err(e) => return Err(e),
        },
    };
    let platform_roles = repos.roles.roles_for_user(user_id).await?;
    let session = sessions
        .create(
            user_id,
            membership.as_ref().map(|membership| membership.tenant.id),
            new_session.token_hash,
            new_session.expires_at,
            new_session.by,
        )
        .await?;
    Ok(IssuedSession::new(session, platform_roles, membership))
}

/// [`SessionRepo::enter_tenant`] 的默认实现,用法同 [`rotate_step_by_step`]。
pub(super) async fn enter_tenant_step_by_step<S: SessionRepo + ?Sized>(
    sessions: &S,
    member: MemberKey,
    new_session: NewSession<'_>,
    repos: AccountRepos<'_>,
) -> Result<Option<Session>, IdmError> {
    repos.recheck_password(member.user_id, new_session).await?;
    if repos.effective_membership(member).await?.is_none() {
        return Ok(None);
    }
    match repos.members.touch_last_used(member).await {
        Err(IdmError::NotFound) => return Ok(None),
        other => other?,
    }
    let session = sessions
        .create(
            member.user_id,
            Some(member.tenant_id),
            new_session.token_hash,
            new_session.expires_at,
            new_session.by,
        )
        .await?;
    Ok(Some(session))
}

/// [`SessionRepo::enter_platform`] 的默认实现,用法同 [`rotate_step_by_step`]。
pub(super) async fn enter_platform_step_by_step<S: SessionRepo + ?Sized>(
    sessions: &S,
    user_id: Uuid,
    new_session: NewSession<'_>,
    repos: AccountRepos<'_>,
) -> Result<Session, IdmError> {
    repos.recheck_password(user_id, new_session).await?;
    let NewSession {
        token_hash,
        expires_at,
        by,
        ..
    } = new_session;
    sessions
        .create(user_id, None, token_hash, expires_at, by)
        .await
}

/// [`SessionRepo::rotate`] 的默认实现,只用旧方法组合。单拎出来给内存实现用:它要在外面套一把锁。
pub(super) async fn rotate_step_by_step<S: SessionRepo + ?Sized>(
    sessions: &S,
    token_hash: &str,
    now: OffsetDateTime,
    next: NewSession<'_>,
    repos: AccountRepos<'_>,
) -> Result<RotatedSession, IdmError> {
    let old = sessions
        .find_active(token_hash, now)
        .await?
        .ok_or(IdmError::Unauthorized)?;
    // 先撤:后面任何一步失败,旧会话都已作废。
    if !sessions.revoke(old.id).await? {
        return Err(IdmError::Unauthorized);
    }
    let user = repos.users.find_by_id(old.user_id).await?;
    let membership: Option<Membership> = match old.tenant_id {
        None => None,
        Some(tenant_id) => {
            let member = MemberKey {
                tenant_id,
                user_id: user.id,
            };
            let effective = repos.effective_membership(member).await?;
            Some(effective.ok_or(IdmError::Unauthorized)?)
        }
    };
    let platform_roles = repos.roles.roles_for_user(user.id).await?;
    let session = sessions
        .create(
            user.id,
            old.tenant_id,
            next.token_hash,
            next.expires_at,
            next.by,
        )
        .await?;
    let issued = IssuedSession::new(session, platform_roles, membership);
    Ok(RotatedSession::new(user, issued))
}

/// [`SessionRepo::switch_tenant`] 的默认实现,用法同 [`rotate_step_by_step`]。
pub(super) async fn switch_tenant_step_by_step<S: SessionRepo + ?Sized>(
    sessions: &S,
    token_hash: &str,
    now: OffsetDateTime,
    member: MemberKey,
    next: NewSession<'_>,
    repos: AccountRepos<'_>,
) -> Result<RotatedSession, IdmError> {
    let old = sessions
        .find_active(token_hash, now)
        .await?
        .ok_or(IdmError::Unauthorized)?;
    if old.user_id != member.user_id {
        return Err(IdmError::Unauthorized);
    }
    let membership = repos
        .effective_membership(member)
        .await?
        .ok_or(IdmError::Forbidden)?;
    let user = repos.users.find_by_id(member.user_id).await?;
    match repos.members.touch_last_used(member).await {
        Err(IdmError::NotFound) => return Err(IdmError::Forbidden),
        other => other?,
    }
    if !sessions.revoke(old.id).await? {
        return Err(IdmError::Unauthorized);
    }
    let platform_roles = repos.roles.roles_for_user(user.id).await?;
    let session = sessions
        .create(
            user.id,
            Some(member.tenant_id),
            next.token_hash,
            next.expires_at,
            next.by,
        )
        .await?;
    let issued = IssuedSession::new(session, platform_roles, Some(membership));
    Ok(RotatedSession::new(user, issued))
}

/// 转发实现:`Arc<dyn SessionRepo>` / `Arc<具体仓储>` 也是 `SessionRepo`。
#[async_trait]
impl<T: SessionRepo + ?Sized> SessionRepo for Arc<T> {
    async fn create(
        &self,
        user_id: Uuid,
        tenant_id: Option<Uuid>,
        token_hash: &str,
        expires_at: OffsetDateTime,
        by: Option<&str>,
    ) -> Result<Session, IdmError> {
        (**self)
            .create(user_id, tenant_id, token_hash, expires_at, by)
            .await
    }

    async fn find_active(
        &self,
        token_hash: &str,
        now: OffsetDateTime,
    ) -> Result<Option<Session>, IdmError> {
        (**self).find_active(token_hash, now).await
    }

    async fn revoke(&self, session_id: Uuid) -> Result<bool, IdmError> {
        (**self).revoke(session_id).await
    }

    async fn enter_latest_tenant(
        &self,
        user_id: Uuid,
        new_session: NewSession<'_>,
        repos: AccountRepos<'_>,
    ) -> Result<IssuedSession, IdmError> {
        (**self)
            .enter_latest_tenant(user_id, new_session, repos)
            .await
    }

    async fn enter_tenant(
        &self,
        member: MemberKey,
        new_session: NewSession<'_>,
        repos: AccountRepos<'_>,
    ) -> Result<Option<Session>, IdmError> {
        (**self).enter_tenant(member, new_session, repos).await
    }

    async fn enter_platform(
        &self,
        user_id: Uuid,
        new_session: NewSession<'_>,
        repos: AccountRepos<'_>,
    ) -> Result<Session, IdmError> {
        (**self).enter_platform(user_id, new_session, repos).await
    }

    async fn rotate(
        &self,
        token_hash: &str,
        now: OffsetDateTime,
        next: NewSession<'_>,
        repos: AccountRepos<'_>,
    ) -> Result<RotatedSession, IdmError> {
        (**self).rotate(token_hash, now, next, repos).await
    }

    async fn switch_tenant(
        &self,
        token_hash: &str,
        now: OffsetDateTime,
        member: MemberKey,
        next: NewSession<'_>,
        repos: AccountRepos<'_>,
    ) -> Result<RotatedSession, IdmError> {
        (**self)
            .switch_tenant(token_hash, now, member, next, repos)
            .await
    }

    async fn revoke_all(&self, user_id: Uuid, except: Option<Uuid>) -> Result<(), IdmError> {
        (**self).revoke_all(user_id, except).await
    }

    async fn revoke_for_member(&self, member: MemberKey) -> Result<(), IdmError> {
        (**self).revoke_for_member(member).await
    }

    async fn revoke_for_tenant(&self, tenant_id: Uuid) -> Result<(), IdmError> {
        (**self).revoke_for_tenant(tenant_id).await
    }
}

/// 转发实现:同 `Arc<T>`,给独占所有权的 `Box<dyn SessionRepo>` / `Box<具体实现>` 用。**每个方法都转发**。
#[async_trait]
impl<T: SessionRepo + ?Sized> SessionRepo for Box<T> {
    async fn create(
        &self,
        user_id: Uuid,
        tenant_id: Option<Uuid>,
        token_hash: &str,
        expires_at: OffsetDateTime,
        by: Option<&str>,
    ) -> Result<Session, IdmError> {
        (**self)
            .create(user_id, tenant_id, token_hash, expires_at, by)
            .await
    }

    async fn find_active(
        &self,
        token_hash: &str,
        now: OffsetDateTime,
    ) -> Result<Option<Session>, IdmError> {
        (**self).find_active(token_hash, now).await
    }

    async fn revoke(&self, session_id: Uuid) -> Result<bool, IdmError> {
        (**self).revoke(session_id).await
    }

    async fn enter_latest_tenant(
        &self,
        user_id: Uuid,
        new_session: NewSession<'_>,
        repos: AccountRepos<'_>,
    ) -> Result<IssuedSession, IdmError> {
        (**self)
            .enter_latest_tenant(user_id, new_session, repos)
            .await
    }

    async fn enter_tenant(
        &self,
        member: MemberKey,
        new_session: NewSession<'_>,
        repos: AccountRepos<'_>,
    ) -> Result<Option<Session>, IdmError> {
        (**self).enter_tenant(member, new_session, repos).await
    }

    async fn enter_platform(
        &self,
        user_id: Uuid,
        new_session: NewSession<'_>,
        repos: AccountRepos<'_>,
    ) -> Result<Session, IdmError> {
        (**self).enter_platform(user_id, new_session, repos).await
    }

    async fn rotate(
        &self,
        token_hash: &str,
        now: OffsetDateTime,
        next: NewSession<'_>,
        repos: AccountRepos<'_>,
    ) -> Result<RotatedSession, IdmError> {
        (**self).rotate(token_hash, now, next, repos).await
    }

    async fn switch_tenant(
        &self,
        token_hash: &str,
        now: OffsetDateTime,
        member: MemberKey,
        next: NewSession<'_>,
        repos: AccountRepos<'_>,
    ) -> Result<RotatedSession, IdmError> {
        (**self)
            .switch_tenant(token_hash, now, member, next, repos)
            .await
    }

    async fn revoke_all(&self, user_id: Uuid, except: Option<Uuid>) -> Result<(), IdmError> {
        (**self).revoke_all(user_id, except).await
    }

    async fn revoke_for_member(&self, member: MemberKey) -> Result<(), IdmError> {
        (**self).revoke_for_member(member).await
    }

    async fn revoke_for_tenant(&self, tenant_id: Uuid) -> Result<(), IdmError> {
        (**self).revoke_for_tenant(tenant_id).await
    }
}
