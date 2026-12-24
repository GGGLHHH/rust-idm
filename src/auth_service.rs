//! idm 认证业务 [`AuthService`]:持仓储 / 哈希 / token / 时钟端口,编排注册 / 登录 / 发会话。
//! 依赖 trait 而非实现,在此做归一 / 编排 / 审计下传。
//! **入参是领域结构(`input` 模块),已由 app 在 HTTP 边界校验完**;审计主体经 `by: Option<&str>` 传。
//!
//! **多租户**(成员仓储是必填端口,没有关闭开关):会话 / access token 带**一个当前租户**。登录进
//! `last_used_at` 最近的有效成员关系(没有 → 平台上下文,`tenant_id = None`);refresh 沿用会话上的租户并
//! 重新校验成员关系与租户状态(失效 → `Unauthorized`,绝不落到别的租户);`switch_tenant` 换租户(非有效成员
//! → `Forbidden`);注册在同一事务里加入 `signup_tenant`。
//!
//! **端口怎么持有**:四个仓储是类型参数(指南「Generics versus dyn Trait」:库优先泛型);下游要运行时二选一
//! 实现,就用 `AuthService<Arc<dyn UserRepo>, Arc<dyn SessionRepo>, …>` 实例化(各端口有 `Arc<T>` / `Box<T>` 转发实现)。
//! 哈希 / 签发 / 验证 / 时钟四个策略端口经 builder 的泛型参数传入、内部存成 trait 对象:若也做成类型参数,
//! `AuthService` 会有 8 个类型参数、builder 每个 setter 都得换类型,下游的类型签名不可读;它们每次调用只走
//! 一次虚调用,开销相对 argon2 / 验签可忽略。

use std::sync::Arc;

use time::Duration;
use tokio::task;
use uuid::Uuid;

use crate::auth_outcome::AuthOutcome;
use crate::auth_user::AuthUser;
use crate::clock::{Clock, SystemClock};
use crate::hs256_tokens::Hs256Tokens;
use crate::idm_error::{CredentialFailure, IdmError};
use crate::input::{ChangePasswordInput, LoginInput, RegisterInput, UpdateMeInput};
use crate::login_candidates::{LoginCandidates, LoginEntry};
use crate::password_hasher::{Argon2Hasher, PasswordHasher};
use crate::refresh_token::{self, RefreshToken};
use crate::repo::{
    AccountSecurity, MemberRepo, NewPhoneUser, NewUser, PasswordOrigin, RoleRepo, Session,
    SessionRepo, User, UserRepo,
};
use crate::tenant::{DEFAULT_TENANT_ID, MemberKey, Membership, RoleScope};
use crate::token::{TokenClaims, TokenSigner, TokenVerifier};
use crate::user_view::UserView;

/// 默认的注册租户角色。
const DEFAULT_SIGNUP_ROLE: &str = "user";
/// 默认 access token 有效期:15 分钟。
const DEFAULT_ACCESS_TTL: Duration = Duration::minutes(15);
/// 默认 refresh token 有效期:7 天。
const DEFAULT_REFRESH_TTL: Duration = Duration::days(7);
/// 手机号注册时生成用户名的最多次数(撞名就换一个再试)。36^10 的空间里连撞几次几乎不可能,用尽即装配 / 数据异常。
const GENERATED_USERNAME_ATTEMPTS: usize = 5;
/// 手机号已被存活账号占用时的冲突消息。
const PHONE_TAKEN: &str = "Phone already registered";
/// 设初始密码时账号已有密码的冲突消息(与仓储实现同文)。
const PASSWORD_ALREADY_SET: &str = "Password already set";

/// 认证服务。`U` / `S` / `R` / `M` = 用户 / 会话 / 角色 / 成员仓储。
///
/// 不实现 `Clone`:库内唯一所有权(指南「Avoid Rc and Arc」),要在多处共享(如 axum 的 `AppState`)
/// 由消费方包一层 `Arc<AuthService<…>>`。
pub struct AuthService<U, S, R, M> {
    users: U,
    sessions: S,
    roles: R,
    members: M,
    signup_tenant: Option<Uuid>,
    signup_roles: Vec<String>,
    /// `Arc` 而非 `Box`:哈希在 `spawn_blocking` 里跑,闭包要 `'static`、借不了 `&self`,只能共享所有权
    /// (指南「Avoid Rc and Arc」例外:借用结构做不到)。
    hasher: Arc<dyn PasswordHasher>,
    signer: Box<dyn TokenSigner>,
    verifier: Box<dyn TokenVerifier>,
    clock: Box<dyn Clock>,
    access_ttl: Duration,
    refresh_ttl: Duration,
}

impl<U, S, R, M> AuthService<U, S, R, M>
where
    U: UserRepo,
    S: SessionRepo,
    R: RoleRepo,
    M: MemberRepo,
{
    /// 建 builder:只设要 override 的端口,其余取默认(Argon2 / `SystemClock` / 15 分钟 / 7 天)。
    /// 四个仓储没有默认,必须传(含成员仓储:多租户恒开,没有"不启用租户"的降级);签验端口没有安全默认 ——
    /// 必须经 [`AuthServiceBuilder::hs256_secret`] 或 `signer` + `verifier` 给出,否则
    /// [`AuthServiceBuilder::build`] panic。
    pub fn builder(users: U, sessions: S, roles: R, members: M) -> AuthServiceBuilder<U, S, R, M> {
        AuthServiceBuilder {
            users,
            sessions,
            roles,
            members,
            signup_tenant: Some(DEFAULT_TENANT_ID),
            signup_roles: vec![DEFAULT_SIGNUP_ROLE.to_owned()],
            hasher: Arc::new(Argon2Hasher),
            signer: None,
            verifier: None,
            clock: Box::new(SystemClock),
            access_ttl: DEFAULT_ACCESS_TTL,
            refresh_ttl: DEFAULT_REFRESH_TTL,
        }
    }

    /// 注册:归一 username / email → hash 密码 → 建账号 → 发会话。`by` = 审计主体。
    /// 配了 `signup_tenant`(默认)时,**同一事务**里把账号加入该租户(存活且 active 才加)并授
    /// `signup_roles`(必须都是存活的租户角色,否则 `Internal`,什么都不建);随后像登录一样进入它。
    ///
    /// # Errors
    ///
    /// username / email 已占用 → `Conflict`;注册角色配错 → `Internal`;仓储 / 哈希失败 → `Internal`。
    pub async fn register(
        &self,
        input: RegisterInput,
        by: Option<&str>,
    ) -> Result<AuthOutcome, IdmError> {
        let username = normalize_identifier(&input.username);
        let email: Option<String> = input.email.as_deref().map(normalize_identifier);
        let password_hash = self.hash_password(input.password).await?;
        let new_user = NewUser {
            username: &username,
            email: email.as_deref(),
            password_hash: &password_hash,
            quick_signup: input.quick_signup,
        };
        let user = match self.signup_tenant {
            Some(tenant_id) => {
                let role_ids = self.signup_role_ids().await?;
                self.users
                    .create_with_membership(new_user, tenant_id, &role_ids, by)
                    .await?
            }
            None => self.users.create(new_user, by).await?,
        };
        let tenant = self.enter_default_tenant(user.id).await?;
        self.issue_session(&user, tenant.as_ref(), by).await
    }

    /// 登录:查用户(identifier = username 或 email)→ 验密 → 进 `last_used_at` 最近的有效租户
    /// (没有 → 平台上下文)→ 发会话。
    ///
    /// # Errors
    ///
    /// 查无此人 / 密码错 → `InvalidCredentials`(原因**仅供审计**,HTTP 401 收口由消费方统一,防枚举)。
    pub async fn login(&self, input: LoginInput) -> Result<AuthOutcome, IdmError> {
        let user = self.check_credentials(input).await?;
        let tenant = self.enter_default_tenant(user.id).await?;
        self.issue_session(&user, tenant.as_ref(), None).await
    }

    /// 用**已验证的**手机号登录(不验密码):查存活账号 → 进 `last_used_at` 最近的有效租户(没有 → 平台上下文)
    /// → 发会话,同 [`Self::login`]。
    ///
    /// **调用方必须已经验证过手机号的所有权**(短信验证码等,本库不发短信、不存验证码):本方法只认号码,
    /// 拿到号码就能登录。`phone` 须是 E.164(`+` 加 8~15 位数字,如 `+8613800000000`),首尾空白会去掉。
    ///
    /// # Errors
    ///
    /// 手机号格式不对 → `InvalidInput`;没有绑定这个手机号的存活账号 → `NotFound`(消费方据此决定是否走
    /// [`Self::register_with_verified_phone`]);仓储失败 → `Internal`。
    pub async fn login_with_verified_phone(&self, phone: &str) -> Result<AuthOutcome, IdmError> {
        let phone = e164_phone(phone)?;
        let user = self
            .users
            .find_by_phone(phone)
            .await?
            .ok_or(IdmError::NotFound)?;
        let tenant = self.enter_default_tenant(user.id).await?;
        self.issue_session(&user, tenant.as_ref(), None).await
    }

    /// 用**已验证的**手机号注册(没有密码):生成用户名(`u` + 10 位随机小写字母数字,撞名换一个再试)→
    /// 建账号并在同一事务里加入 `signup_tenant`、授 `signup_roles`(规则同 [`Self::register`])→ 像登录一样进入它。
    /// 发 `user.created`(payload 带 `phone`)和加入租户时的 `tenant.member_added`,同 `register`。
    /// 账号没有密码,用户名 / 邮箱 + 密码登录不了,要设密码用 [`Self::set_initial_password`]。
    ///
    /// **调用方必须已经验证过手机号的所有权**(短信验证码等):本方法不校验所有权。`phone` 格式要求同
    /// [`Self::login_with_verified_phone`]。`by` = 审计主体。
    ///
    /// # Errors
    ///
    /// 手机号格式不对 → `InvalidInput`;手机号已被存活账号占用 → `Conflict`;注册角色配错 → `Internal`;
    /// 连续几次生成的用户名都被占用、仓储失败 → `Internal`。
    pub async fn register_with_verified_phone(
        &self,
        phone: &str,
        by: Option<&str>,
    ) -> Result<AuthOutcome, IdmError> {
        let phone = e164_phone(phone)?;
        let role_ids = match self.signup_tenant {
            Some(_) => self.signup_role_ids().await?,
            None => Vec::new(),
        };
        let user = self.create_phone_user(phone, &role_ids, by).await?;
        let tenant = self.enter_default_tenant(user.id).await?;
        self.issue_session(&user, tenant.as_ref(), by).await
    }

    /// 用**已验证的**邮箱登录(不用密码):查绑定了它的存活账号 → 像 [`Self::login`] 一样进入租户并发会话。
    ///
    /// **调用方必须已经验证过邮箱的所有权**(邮件验证码等):本方法不校验所有权。去首尾空白、转小写后查。
    ///
    /// # Errors
    ///
    /// 邮箱格式不对 → `InvalidInput`;没有账号绑定它(填了但没验证的不算)→ `NotFound`;仓储失败 → `Internal`。
    pub async fn login_with_verified_email(&self, email: &str) -> Result<AuthOutcome, IdmError> {
        let user = self.verified_email_user(email).await?;
        let tenant = self.enter_default_tenant(user.id).await?;
        self.issue_session(&user, tenant.as_ref(), None).await
    }

    /// 给账号绑定**已验证的**邮箱(没有就设上,有就换掉),之后能用它登录、重设密码。`by` = 审计主体。
    ///
    /// **调用方必须已经验证过邮箱的所有权**(同 [`Self::login_with_verified_email`])。
    ///
    /// # Errors
    ///
    /// 邮箱格式不对 → `InvalidInput`;已被别的存活账号占用 → `Conflict`;账号不存在 / 已软删 → `NotFound`。
    pub async fn bind_verified_email(
        &self,
        user_id: Uuid,
        email: &str,
        by: Option<&str>,
    ) -> Result<UserView, IdmError> {
        let email = email_address(email)?;
        let user = self.users.set_verified_email(user_id, &email, by).await?;
        let roles = self.roles.roles_for_user(user_id).await?;
        Ok(UserView::new(&user, roles))
    }

    /// 忘了密码:用**已验证的**邮箱换一份新密码(原来没有密码的就是设上)→ 撤销这个账号的全部会话 →
    /// 像 [`Self::login_with_verified_email`] 一样登录。
    ///
    /// **调用方必须已经验证过邮箱的所有权**(同上)。
    ///
    /// # Errors
    ///
    /// 同 [`Self::login_with_verified_email`];哈希失败 → `Internal`。
    pub async fn reset_password_with_verified_email(
        &self,
        email: &str,
        new_password: String,
    ) -> Result<AuthOutcome, IdmError> {
        let user = self.verified_email_user(email).await?;
        self.replace_password(user, new_password).await
    }

    /// 给账号绑定**已验证的**手机号(没有就设上,有就换掉),之后能用它登录、重设密码。`by` = 审计主体。
    ///
    /// **调用方必须已经验证过手机号的所有权**(同 [`Self::login_with_verified_phone`])。
    ///
    /// # Errors
    ///
    /// 手机号不是 E.164 → `InvalidInput`;已被别的存活账号占用 → `Conflict`;账号不存在 / 已软删 → `NotFound`。
    pub async fn bind_verified_phone(
        &self,
        user_id: Uuid,
        phone: &str,
        by: Option<&str>,
    ) -> Result<UserView, IdmError> {
        let phone = e164_phone(phone)?;
        let user = self.users.set_phone(user_id, phone, by).await?;
        let roles = self.roles.roles_for_user(user_id).await?;
        Ok(UserView::new(&user, roles))
    }

    /// 忘了密码,用**已验证的**手机号换:同 [`Self::reset_password_with_verified_email`]。没有账号时不注册。
    ///
    /// # Errors
    ///
    /// 同 [`Self::login_with_verified_phone`];哈希失败 → `Internal`。
    pub async fn reset_password_with_verified_phone(
        &self,
        phone: &str,
        new_password: String,
    ) -> Result<AuthOutcome, IdmError> {
        let phone = e164_phone(phone)?;
        let user = self
            .users
            .find_by_phone(phone)
            .await?
            .ok_or(IdmError::NotFound)?;
        self.replace_password(user, new_password).await
    }

    /// 已经证明了是本人:换密码(原来没有的就是设上)→ 撤销全部会话 → 登录。
    async fn replace_password(
        &self,
        user: User,
        new_password: String,
    ) -> Result<AuthOutcome, IdmError> {
        let password_hash = self.hash_password(new_password).await?;
        if self.users.password_hash(user.id).await?.is_some() {
            self.users.update_password(user.id, &password_hash).await?;
        } else {
            self.users
                .set_initial_password(user.id, &password_hash)
                .await?;
        }
        self.sessions.revoke_all(user.id, None).await?;
        let tenant = self.enter_default_tenant(user.id).await?;
        self.issue_session(&user, tenant.as_ref(), None).await
    }

    /// 绑定了这个邮箱(已验证)的存活账号;没有 → `NotFound`。
    async fn verified_email_user(&self, email: &str) -> Result<User, IdmError> {
        let email = email_address(email)?;
        self.users
            .find_by_verified_email(&email)
            .await?
            .ok_or(IdmError::NotFound)
    }

    /// 给**还没有自己的密码**的账号设密码:手机号注册的没有密码,一键注册的是自动生成的(换掉,不用先验)。
    /// hash → 写入,之后可以用用户名 + 密码登录。不撤销现有会话:换掉自动生成的密码后要不要踢掉其他设备由消费方定
    /// ([`Self::logout_all`])。已有自己设的密码的要走 [`Self::change_password`](先验旧密码)。
    ///
    /// `user_id` = 调用方已认证的当前身份(消费方从 access token 取)。
    ///
    /// # Errors
    ///
    /// 已有自己设的密码 → `Conflict`;账号不存在 / 已软删 → `NotFound`;仓储 / 哈希失败 → `Internal`。
    pub async fn set_initial_password(
        &self,
        user_id: Uuid,
        password: String,
    ) -> Result<(), IdmError> {
        // 先查一次:已有自己的密码就不白算 argon2(仓储写入时仍原子地再判一次,并发设置只有一个成功)。
        if self.users.account_security(user_id).await?.password == PasswordOrigin::Chosen {
            return Err(IdmError::Conflict(PASSWORD_ALREADY_SET.to_owned()));
        }
        let password_hash = self.hash_password(password).await?;
        self.users
            .set_initial_password(user_id, &password_hash)
            .await
    }

    /// 账号的安全状况:密码是哪来的(没有 / 自动生成 / 自己设的)、是不是一键生成的、改过几次用户名。
    ///
    /// # Errors
    ///
    /// 账号不存在 / 已软删 → `NotFound`;仓储失败 → `Internal`。
    pub async fn account_security(&self, user_id: Uuid) -> Result<AccountSecurity, IdmError> {
        self.users.account_security(user_id).await
    }

    /// 一键生成的账号改用户名,最多 `max_changes` 次;和现在的一样就什么都不改、不算次数。`by` = 审计主体。
    ///
    /// # Errors
    ///
    /// 不是一键生成的 / 次数用完 → `Forbidden`;用户名已占用 → `Conflict`;账号不存在 / 已软删 → `NotFound`;
    /// 仓储失败 → `Internal`。
    pub async fn rename_quick_account(
        &self,
        user_id: Uuid,
        username: &str,
        max_changes: u32,
        by: Option<&str>,
    ) -> Result<UserView, IdmError> {
        let username = normalize_identifier(username);
        let current = self.users.find_by_id(user_id).await?;
        let user = if current.username == username {
            current
        } else {
            self.users
                .rename_quick_account(user_id, &username, max_changes, by)
                .await?
        };
        let roles = self.roles.roles_for_user(user_id).await?;
        Ok(UserView::new(&user, roles))
    }

    /// 登录,但**进哪里由消费方挑**(如后台登录:挑第一个有后台权限的租户,没有再看平台权限)。
    /// 验密(失败同 [`Self::login`])→ 把平台角色 + 有效成员关系交给 `choose` →
    /// `Some(Tenant(id))` 进该租户并记 `last_used_at`;`Some(Platform)` 进平台上下文;
    /// `None` → `Forbidden`,**不建会话、不记 last_used_at**。授权规则(哪个角色给后台权限)在消费方,
    /// 本库不认识权限。
    ///
    /// # Errors
    ///
    /// 凭据错 → `InvalidCredentials`(不调用 `choose`);`choose` 返回 `None`、挑了不在候选里的租户,或刚好
    /// 被并发移出 → `Forbidden`(不像 `login` 那样退回平台上下文:消费方挑租户是有授权含义的)。
    pub async fn login_with<F>(&self, input: LoginInput, choose: F) -> Result<AuthOutcome, IdmError>
    where
        F: FnOnce(&LoginCandidates<'_>) -> Option<LoginEntry>,
    {
        let user = self.check_credentials(input).await?;
        let platform_roles = self.roles.roles_for_user(user.id).await?;
        let memberships = self.members.memberships_for_user(user.id).await?;
        let candidates = LoginCandidates {
            user_id: user.id,
            platform_roles: &platform_roles,
            memberships: &memberships,
        };
        let entry = choose(&candidates).ok_or(IdmError::Forbidden)?;
        let tenant: Option<&Membership> = match entry {
            LoginEntry::Platform => None,
            LoginEntry::Tenant(tenant_id) => {
                let membership = memberships
                    .iter()
                    .find(|membership| membership.tenant.id == tenant_id)
                    .ok_or(IdmError::Forbidden)?;
                match self.members.touch_last_used(membership.key()).await {
                    Err(IdmError::NotFound) => return Err(IdmError::Forbidden),
                    other => other?,
                }
                Some(membership)
            }
        };
        self.issue_session(&user, tenant, None).await
    }

    /// 验 access token → 已认证身份(平台角色 + 当前租户 + 租户角色)。
    ///
    /// # Errors
    ///
    /// 验签 / 过期 / 格式任一失败 → `Unauthorized`。
    pub fn authenticate_token(&self, token: &str) -> Result<AuthUser, IdmError> {
        let verified = self.verifier.verify(token)?;
        Ok(AuthUser::from_verified_token(verified))
    }

    /// 当前用户资料(GET /me):查存活用户 + 平台角色 → `UserView`。
    ///
    /// # Errors
    ///
    /// 已软删 / 不存在 → `NotFound`。
    pub async fn me(&self, user_id: Uuid) -> Result<UserView, IdmError> {
        let user = self.users.find_by_id(user_id).await?;
        let roles = self.roles.roles_for_user(user_id).await?;
        Ok(UserView::new(&user, roles))
    }

    /// 刷新:验 refresh hash → 轮换(撤旧会话、发新会话)。同一 refresh token 并发使用:撤销是条件更新,
    /// 只有撤到行的那一个继续签发。**沿用会话上的租户**,重新读成员关系和租户角色;平台上下文的会话刷新后
    /// 仍是平台上下文。
    ///
    /// # Errors
    ///
    /// refresh 无效 / 过期 / 已撤销(含被并发用掉)→ `Unauthorized`;成员被移出 / 停用、租户停用 / 删除 →
    /// `Unauthorized`(旧会话照样作废,绝不悄悄落到别的租户)。
    pub async fn refresh(&self, refresh_token: &str) -> Result<AuthOutcome, IdmError> {
        let session = self.active_session(refresh_token).await?;
        // 轮换:旧 refresh 一次性,撤销后发新会话(防 refresh 重放)。先撤:后面任何一步失败旧会话都已作废。
        // 撤到 0 行 = 已被并发的另一次 refresh / 切换用掉 → Unauthorized,绝不再分出第二个会话。
        self.consume_session(session.id).await?;
        let user = self.users.find_by_id(session.user_id).await?;
        let tenant: Option<Membership> = match session.tenant_id {
            None => None,
            Some(tenant_id) => {
                let member = MemberKey {
                    tenant_id,
                    user_id: user.id,
                };
                Some(
                    self.effective_membership(member)
                        .await?
                        .ok_or(IdmError::Unauthorized)?,
                )
            }
        };
        self.issue_session(&user, tenant.as_ref(), None).await
    }

    /// 切换当前租户:凭 refresh token 认会话 → 校验 `member.user_id` 在 `member.tenant_id` 是**有效成员**
    /// (成员 active + 租户 active)→ 吊销旧会话 → 建带新租户的会话 → 记 `last_used_at`(下次登录默认进它)。
    ///
    /// `member.user_id` = 调用方已认证的当前身份(消费方从 access token 取)。
    ///
    /// # Errors
    ///
    /// refresh 无效(含已被并发的 refresh / 切换用掉)→ `Unauthorized`;refresh 会话不属于 `member.user_id`
    /// → `Unauthorized`、原会话不动(防止拿别人的 refresh cookie 借当前身份切换别人的会话);不是有效成员
    /// (含平台管理员切进自己不是成员的租户)→ `Forbidden`,原会话不动。
    pub async fn switch_tenant(
        &self,
        refresh_token: &str,
        member: MemberKey,
    ) -> Result<AuthOutcome, IdmError> {
        let session = self.active_session(refresh_token).await?;
        if session.user_id != member.user_id {
            return Err(IdmError::Unauthorized);
        }
        let membership = self
            .effective_membership(member)
            .await?
            .ok_or(IdmError::Forbidden)?;
        let user = self.users.find_by_id(session.user_id).await?;
        // 先记 last_used_at 再吊销:刚好被并发移出(NotFound)→ Forbidden,原会话不动。
        match self.members.touch_last_used(member).await {
            Err(IdmError::NotFound) => return Err(IdmError::Forbidden),
            other => other?,
        }
        // 撤销是轮换闸(同 refresh):撤到 0 行 = 这个 refresh 已被并发用掉 → Unauthorized,不签新会话。
        self.consume_session(session.id).await?;
        self.issue_session(&user, Some(&membership), None).await
    }

    /// 当前账号的有效成员关系(租户 active + 成员 active),`last_used_at` 最近的在前。
    /// 返回 `Vec`:原样转交仓储取回的 `Vec`(指南「Iterators vs. owned collections」例外)。
    ///
    /// # Errors
    ///
    /// 仓储失败 → `Internal`。
    pub async fn my_tenants(&self, user_id: Uuid) -> Result<Vec<Membership>, IdmError> {
        self.members.memberships_for_user(user_id).await
    }

    /// 登出:撤销该 refresh 对应的会话,返回被撤会话(含 `user_id`,审计用)。幂等(找不到活跃会话,
    /// 或被并发的登出 / 刷新抢先撤掉 → `None`)。
    ///
    /// # Errors
    ///
    /// 仓储失败 → `Internal`。
    pub async fn logout(&self, refresh_token: &str) -> Result<Option<Session>, IdmError> {
        let token_hash = refresh_token::hash_token(refresh_token);
        let active = self
            .sessions
            .find_active(&token_hash, self.clock.now())
            .await?;
        let Some(session) = active else {
            return Ok(None);
        };
        if self.sessions.revoke(session.id).await? {
            Ok(Some(session))
        } else {
            Ok(None)
        }
    }

    /// 登出所有设备:撤销用户全部活跃会话。
    ///
    /// # Errors
    ///
    /// 仓储失败 → `Internal`。
    pub async fn logout_all(&self, user_id: Uuid) -> Result<(), IdmError> {
        self.sessions.revoke_all(user_id, None).await
    }

    /// 改资料(PUT /me,**全量替换**):username 必填,email 给值 = 设 / 给空 = 清空。邮箱换了会重置
    /// email_verified(没换则保留)。`by` = 审计主体(updated_by)。
    ///
    /// # Errors
    ///
    /// 冲突 → `Conflict`;账号已不在 → `NotFound`。
    pub async fn update_me(
        &self,
        user_id: Uuid,
        input: UpdateMeInput,
        by: Option<&str>,
    ) -> Result<UserView, IdmError> {
        let username = normalize_identifier(&input.username);
        let email: Option<String> = input.email.as_deref().map(normalize_identifier);
        let user = self
            .users
            .update(user_id, &username, email.as_deref(), by)
            .await?;
        let roles = self.roles.roles_for_user(user_id).await?;
        Ok(UserView::new(&user, roles))
    }

    /// 注销(DELETE /me):验密 → 撤销所有会话 → 软删账户。`by` = 审计主体。
    ///
    /// # Errors
    ///
    /// 密码错 → `InvalidCredentials(BadPassword)`(凭据错,会话仍有效);账号已不在 → `Unauthorized`
    /// (会话失效)。
    pub async fn delete_me(
        &self,
        user_id: Uuid,
        password: String,
        by: Option<&str>,
    ) -> Result<(), IdmError> {
        self.confirm_password(user_id, password).await?;
        self.sessions.revoke_all(user_id, None).await?;
        self.users.soft_delete(user_id, by).await
    }

    /// 改密(POST /me/password):验旧密码 → 换 hash → 撤销所有会话(强制重登录)。
    ///
    /// # Errors
    ///
    /// 旧密码错 → `InvalidCredentials(BadPassword)`(凭据错,会话仍有效);账号已不在 → `Unauthorized`
    /// (会话失效)。
    pub async fn change_password(
        &self,
        user_id: Uuid,
        input: ChangePasswordInput,
    ) -> Result<(), IdmError> {
        self.confirm_password(user_id, input.current_password)
            .await?;
        let new_hash = self.hash_password(input.new_password).await?;
        self.users.update_password(user_id, &new_hash).await?;
        self.sessions.revoke_all(user_id, None).await?;
        Ok(())
    }

    /// 建手机号账号:每次生成一个新用户名去建。撞了 `Conflict` 先看是不是手机号被占(是 → 原样报给调用方,
    /// 换用户名也没用);不是就当用户名撞了,换一个再试,最多 [`GENERATED_USERNAME_ATTEMPTS`] 次。
    async fn create_phone_user(
        &self,
        phone: &str,
        role_ids: &[Uuid],
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        for _attempt in 0..GENERATED_USERNAME_ATTEMPTS {
            let username = generated_username();
            let new_user = NewPhoneUser {
                username: &username,
                phone,
            };
            let created = self
                .users
                .create_phone_user_with_membership(new_user, self.signup_tenant, role_ids, by)
                .await;
            match created {
                Ok(user) => return Ok(user),
                Err(IdmError::Conflict(_)) => {
                    if self.users.find_by_phone(phone).await?.is_some() {
                        return Err(IdmError::Conflict(PHONE_TAKEN.to_owned()));
                    }
                }
                Err(e) => return Err(e),
            }
        }
        tracing::error!(
            attempts = GENERATED_USERNAME_ATTEMPTS,
            "手机号注册:生成的用户名连续撞名"
        );
        Err(IdmError::Internal(anyhow::anyhow!(
            "生成的用户名连续 {GENERATED_USERNAME_ATTEMPTS} 次都已被占用"
        )))
    }

    /// 查用户(identifier = username 或 email;给了 `phone` 先认手机号)→ 验密。失败原因只供审计(见 [`CredentialFailure`])。
    async fn check_credentials(&self, input: LoginInput) -> Result<User, IdmError> {
        // 手机号在前:有人把别人的号码起成用户名,也挡不住号码的主人登录。对不上再当用户名试。
        if let Some(phone) = &input.phone
            && let Some(user) = self.users.find_by_phone(phone).await?
            && let Some(hash) = self.users.password_hash(user.id).await?
            && self.verify_password(input.password.clone(), hash).await?
        {
            return Ok(user);
        }
        let identifier = normalize_identifier(&input.identifier);
        let Some(found) = self.users.find_by_identifier(&identifier).await? else {
            return Err(IdmError::InvalidCredentials(CredentialFailure::UnknownUser));
        };
        if !self
            .verify_password(input.password, found.password_hash)
            .await?
        {
            return Err(IdmError::InvalidCredentials(CredentialFailure::BadPassword));
        }
        Ok(found.user)
    }

    /// 已登录账号的密码确认(改密 / 注销):账号已不在 → `Unauthorized`;密码错 →
    /// `InvalidCredentials(BadPassword)`。
    async fn confirm_password(&self, user_id: Uuid, password: String) -> Result<(), IdmError> {
        let password_hash = self
            .users
            .password_hash(user_id)
            .await?
            .ok_or(IdmError::Unauthorized)?;
        if self.verify_password(password, password_hash).await? {
            Ok(())
        } else {
            Err(IdmError::InvalidCredentials(CredentialFailure::BadPassword))
        }
    }

    /// 一次性用掉 refresh 会话(轮换闸):真撤掉了 → `Ok`;已被别人撤掉(并发重放)→ `Unauthorized`。
    async fn consume_session(&self, session_id: Uuid) -> Result<(), IdmError> {
        if self.sessions.revoke(session_id).await? {
            Ok(())
        } else {
            Err(IdmError::Unauthorized)
        }
    }

    /// 按 refresh token 找活跃会话;无效 / 过期 / 已撤销 → `Unauthorized`。
    async fn active_session(&self, refresh_token: &str) -> Result<Session, IdmError> {
        let token_hash = refresh_token::hash_token(refresh_token);
        self.sessions
            .find_active(&token_hash, self.clock.now())
            .await?
            .ok_or(IdmError::Unauthorized)
    }

    /// 在该租户的**有效**成员关系(成员 active + 租户 active 且未删);否则 `None`。
    async fn effective_membership(
        &self,
        member: MemberKey,
    ) -> Result<Option<Membership>, IdmError> {
        let membership = self.members.get(member).await?;
        Ok(membership.filter(Membership::is_effective))
    }

    /// 登录 / 注册时进入的租户:有效成员关系里 `last_used_at` 最近的那个(并记一次 last_used_at);
    /// 没有 → `None`(平台上下文)。
    async fn enter_default_tenant(&self, user_id: Uuid) -> Result<Option<Membership>, IdmError> {
        let memberships = self.members.memberships_for_user(user_id).await?;
        let Some(latest) = memberships.into_iter().next() else {
            return Ok(None);
        };
        match self.members.touch_last_used(latest.key()).await {
            Ok(()) => Ok(Some(latest)),
            // 刚好被并发移出 / 租户刚被删:按平台上下文进,不让登录失败
            Err(IdmError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// `signup_roles` 的角色名 → id,**只在租户角色里找**(`scope = tenant`;注册是加入租户,平台角色
    /// 绝不能经注册授出)。配置的名字找不到(没 seed、或同名的是平台角色)→ `Internal` 并记 error 日志:
    /// 这是装配 / 数据错误,注册必须响亮失败,不能悄悄建一个没有角色的成员。
    async fn signup_role_ids(&self) -> Result<Vec<Uuid>, IdmError> {
        if self.signup_roles.is_empty() {
            return Ok(Vec::new());
        }
        let catalog = self.roles.list().await?;
        let mut role_ids: Vec<Uuid> = Vec::with_capacity(self.signup_roles.len());
        for name in &self.signup_roles {
            let tenant_role = catalog
                .iter()
                .find(|role| &role.name == name && role.scope == RoleScope::Tenant);
            let Some(role) = tenant_role else {
                tracing::error!(role = %name, "注册角色不是存活的租户角色(没 seed?作用域不对?)");
                return Err(IdmError::Internal(anyhow::anyhow!(
                    "注册角色 {name} 不存在或不是租户角色"
                )));
            };
            role_ids.push(role.id);
        }
        Ok(role_ids)
    }

    /// 发会话:查平台角色 → 生成 refresh + 建会话(带租户)→ 经 signer 签 access token(claim 形状由
    /// signer 决定),组 `AuthOutcome`。`tenant` = 当前租户的成员关系(`None` = 平台上下文)。
    async fn issue_session(
        &self,
        user: &User,
        tenant: Option<&Membership>,
        by: Option<&str>,
    ) -> Result<AuthOutcome, IdmError> {
        let now = self.clock.now();
        let roles = self.roles.roles_for_user(user.id).await?;
        let tenant_id: Option<Uuid> = tenant.map(|membership| membership.tenant.id);
        let tenant_roles: Vec<String> = tenant
            .map(|membership| membership.roles.clone())
            .unwrap_or_default();
        let refresh = RefreshToken::generate();
        let session = self
            .sessions
            .create(
                user.id,
                tenant_id,
                &refresh.hash,
                now + self.refresh_ttl,
                by,
            )
            .await?;
        let mut claims = TokenClaims::new(&session, user.username.clone(), now, self.access_ttl);
        claims.email.clone_from(&user.email);
        claims.email_verified = user.email_verified;
        claims.roles.clone_from(&roles);
        claims.tenant_roles.clone_from(&tenant_roles);
        claims.tenant_slug = tenant.map(|membership| membership.tenant.slug.clone());
        claims.tenant_name = tenant.map(|membership| membership.tenant.name.clone());
        let access_token = self.signer.sign(&claims)?;
        Ok(AuthOutcome {
            user: UserView::new(user, roles),
            session_id: session.id,
            access_token,
            refresh_token: refresh.token,
            access_max_age: self.access_ttl,
            refresh_max_age: self.refresh_ttl,
            tenant_id,
            tenant_roles,
        })
    }

    /// argon2 hash 是 CPU 密集 → `spawn_blocking`,不阻塞 tokio worker 线程。
    async fn hash_password(&self, password: String) -> Result<String, IdmError> {
        let hasher = Arc::clone(&self.hasher);
        task::spawn_blocking(move || hasher.hash(&password))
            .await
            .map_err(|e| IdmError::Internal(anyhow::anyhow!("hash 任务异常: {e}")))?
    }

    async fn verify_password(
        &self,
        password: String,
        phc_string: String,
    ) -> Result<bool, IdmError> {
        let hasher = Arc::clone(&self.hasher);
        task::spawn_blocking(move || hasher.verify(&password, &phc_string))
            .await
            .map_err(|e| IdmError::Internal(anyhow::anyhow!("verify 任务异常: {e}")))?
    }
}

/// [`AuthService`] 的 builder —— 只设要 override 的端口,其余取默认。见 [`AuthService::builder`]。
/// 默认:`hasher` = Argon2、`clock` = `SystemClock`、有效期 15 分钟 / 7 天;签验端口无默认(`build` 前必设)。
#[must_use = "builder 不调 build() 什么也不会发生"]
pub struct AuthServiceBuilder<U, S, R, M> {
    users: U,
    sessions: S,
    roles: R,
    members: M,
    signup_tenant: Option<Uuid>,
    signup_roles: Vec<String>,
    hasher: Arc<dyn PasswordHasher>,
    signer: Option<Box<dyn TokenSigner>>,
    verifier: Option<Box<dyn TokenVerifier>>,
    clock: Box<dyn Clock>,
    access_ttl: Duration,
    refresh_ttl: Duration,
}

impl<U, S, R, M> AuthServiceBuilder<U, S, R, M>
where
    U: UserRepo,
    S: SessionRepo,
    R: RoleRepo,
    M: MemberRepo,
{
    /// 用 HS256 对称密钥设签验端口(签发和验证同一把密钥)。与 `signer` / `verifier` 二选一。
    ///
    /// # Errors
    ///
    /// `secret` 为空 → `IdmError::Internal`(见 [`Hs256Tokens::try_new`])。
    pub fn hs256_secret(mut self, secret: &str) -> Result<Self, IdmError> {
        let tokens = Hs256Tokens::try_new(secret)?;
        self.signer = Some(Box::new(tokens.clone()));
        self.verifier = Some(Box::new(tokens));
        Ok(self)
    }

    /// 自定义签发端口(RS256 / KMS / 自定义 claims)。分进程时 idm 侧持私钥用。
    pub fn signer(mut self, signer: impl TokenSigner + 'static) -> Self {
        self.signer = Some(Box::new(signer));
        self
    }

    /// 自定义验证端口(只验不签 —— app 侧最小权限,持公钥)。
    pub fn verifier(mut self, verifier: impl TokenVerifier + 'static) -> Self {
        self.verifier = Some(Box::new(verifier));
        self
    }

    /// 公开注册加入的租户(默认 `Some(DEFAULT_TENANT_ID)`)。`None` = 注册只建账号。
    /// 该租户不存在 / 已删 / 停用时同样只建账号。
    pub fn signup_tenant(mut self, tenant_id: Option<Uuid>) -> Self {
        self.signup_tenant = tenant_id;
        self
    }

    /// 注册时在 `signup_tenant` 里授的租户角色名(默认 `["user"]`)。每个名字都必须是存活的**租户角色**,
    /// 否则注册返回 `Internal`(装配错误要响亮);不想授角色就传空集合。
    pub fn signup_roles<I>(mut self, roles: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<String>,
    {
        self.signup_roles = roles.into_iter().map(Into::into).collect();
        self
    }

    /// 替换密码哈希端口(默认 `Argon2Hasher`;测试用 `FakeHasher`)。
    pub fn hasher(mut self, hasher: impl PasswordHasher + 'static) -> Self {
        self.hasher = Arc::new(hasher);
        self
    }

    /// 替换时间端口(默认 `SystemClock`;测试注入固定时钟可确定性测过期 / 轮换)。
    pub fn clock(mut self, clock: impl Clock + 'static) -> Self {
        self.clock = Box::new(clock);
        self
    }

    /// access token 有效期(默认 15 分钟)。
    pub fn access_ttl(mut self, ttl: Duration) -> Self {
        self.access_ttl = ttl;
        self
    }

    /// refresh token 有效期(默认 7 天)。
    pub fn refresh_ttl(mut self, ttl: Duration) -> Self {
        self.refresh_ttl = ttl;
        self
    }

    /// 组装。
    ///
    /// # Panics
    ///
    /// 没经 `hs256_secret` 或 `signer` + `verifier` 设签验端口 → panic(装配错误,启动期即暴露,不会静默
    /// 跑出无法签发 / 验签的服务)。
    #[must_use]
    pub fn build(self) -> AuthService<U, S, R, M> {
        let signer = self
            .signer
            .expect("AuthServiceBuilder::build: 须先调 hs256_secret 或 signer 设签发端口");
        let verifier = self
            .verifier
            .expect("AuthServiceBuilder::build: 须先调 hs256_secret 或 verifier 设验证端口");
        AuthService {
            users: self.users,
            sessions: self.sessions,
            roles: self.roles,
            members: self.members,
            signup_tenant: self.signup_tenant,
            signup_roles: self.signup_roles,
            hasher: self.hasher,
            signer,
            verifier,
            clock: self.clock,
            access_ttl: self.access_ttl,
            refresh_ttl: self.refresh_ttl,
        }
    }
}

/// 标识符归一:去空白 + 转小写(配合 username / email 存活唯一索引,避免大小写绕过唯一)。
fn normalize_identifier(identifier: &str) -> String {
    identifier.trim().to_lowercase()
}

/// 归一并粗查邮箱:去首尾空白、转小写后须是 `本地部分@域名`(各不为空、只有一个 `@`、没有空白、不超过 320 字节)。
/// 完整的格式校验在消费方的边界;这里只挡住明显不是邮箱的键。不合法 → `InvalidInput`。
fn email_address(email: &str) -> Result<String, IdmError> {
    const MAX_BYTES: usize = 320;
    let email = normalize_identifier(email);
    let valid = email.len() <= MAX_BYTES
        && !email.contains(char::is_whitespace)
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
        });
    if valid {
        Ok(email)
    } else {
        Err(IdmError::InvalidInput(
            "Email must look like name@example.com".to_owned(),
        ))
    }
}

/// 校验 E.164 手机号:去首尾空白后须是 `+` 加 8~15 位 ASCII 数字(`users.phone` 唯一索引的键,格式不统一
/// 就会出现同一个号码两个账号)。返回去掉空白的号码;不合法 → `InvalidInput`。
fn e164_phone(phone: &str) -> Result<&str, IdmError> {
    let phone = phone.trim();
    let valid = phone.strip_prefix('+').is_some_and(|digits| {
        (8..=15).contains(&digits.len()) && digits.bytes().all(|byte| byte.is_ascii_digit())
    });
    if valid {
        Ok(phone)
    } else {
        Err(IdmError::InvalidInput(
            "Phone must be in E.164 format, e.g. +8613800000000".to_owned(),
        ))
    }
}

/// 手机号注册的用户名:`u` + 10 位随机小写字母数字(操作系统随机数)。
///
/// 拒绝采样:只收小于 252(36 的 7 倍)的字节再取模,免得取模偏向前几个字符。操作系统的随机数源不可用时
/// panic(同 refresh token:那种机器上任何令牌都不该发出去)。
fn generated_username() -> String {
    use rand::TryRng as _;
    use rand::rngs::SysRng;

    const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    const RANDOM_LENGTH: usize = 10;
    /// 小于它的字节取模 36 才均匀(36 × 7 = 252)。
    const UNBIASED_BELOW: u8 = 252;

    let mut username = String::with_capacity(1 + RANDOM_LENGTH);
    username.push('u');
    let mut bytes = [0u8; 16];
    while username.len() < 1 + RANDOM_LENGTH {
        SysRng
            .try_fill_bytes(&mut bytes)
            .expect("操作系统的随机数源不可用");
        let accepted = bytes.iter().filter(|byte| **byte < UNBIASED_BELOW);
        for byte in accepted {
            if username.len() == 1 + RANDOM_LENGTH {
                break;
            }
            let index = usize::from(*byte) % ALPHABET.len();
            username.push(char::from(ALPHABET[index]));
        }
    }
    username
}

// 单元测试在同目录的 `auth_service_tests.rs`(占了原文件的大半)。用 `#[path]` 挂进来而不是建
// `auth_service/` 目录:本文件保持叶子模块(非叶子模块只放声明和重新导出)。
#[cfg(test)]
#[path = "auth_service_tests.rs"]
mod tests;
