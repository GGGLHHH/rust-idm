//! [`AuthService`] 会话流程的契约:登录 / 后台登录 / 续期 / 切换租户 / `me` 的结果、错误码与判断顺序,以及留下的
//! 痕迹(旧会话作废没有、`last_used_at` 记没记)。**同一批断言对内存与 PG 各跑一遍**;并发竞态两边造法不同,
//! 单独写在 `pg_only` / `memory_only` 里。
//!
//! 只经公开 API 观察,不看里面调了几次仓储:合并往返、换 SQL 都不该让这里变红。
//! 会话还活不活用 `logout` 判断:撤到了返回 `Some`(顺带把它用掉),已经作废返回 `None`。

use std::sync::{Arc, Mutex};

use idm::{
    AuthOutcome, AuthService, AuthUser, Clock, CredentialFailure, DEFAULT_TENANT_ID, FakeHasher,
    Hs256Tokens, IdmError, LoginEntry, LoginInput, MemberKey, MemberRepo, MemberStatus, NewRole,
    NewTenant, NewUser, RegisterInput, RoleGrant, RoleRepo, RoleScope, SessionRepo, TenantRepo,
    TenantStatus, TokenClaims, TokenSigner, UserRepo,
};
#[cfg(feature = "pg-conformance")]
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::idm_tenant_contract::tick;

/// 测试账号的密码,和它按 `FakeHasher` 的格式写进库里的 hash。
const PASSWORD: &str = "password123";
const PASSWORD_HASH: &str = "fake$password123";
/// refresh token 有效期(边界用例按它拨时钟)。
const REFRESH_TTL: Duration = Duration::hours(1);

/// 断言结果是某个错误变体,失败时打印实际结果。
macro_rules! assert_fails {
    ($result:expr, $error:pat) => {{
        let result = $result;
        assert!(
            matches!(result, Err($error)),
            "应为 {},得到 {result:?}",
            stringify!($error)
        );
    }};
}

/// 可拨动的时钟:从真实时间起步(验 access token 用的是系统时钟)。
struct ManualClock(Mutex<OffsetDateTime>);

impl ManualClock {
    fn advance(&self, by: Duration) {
        *self.0.lock().unwrap() += by;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> OffsetDateTime {
        *self.0.lock().unwrap()
    }
}

/// 记下最近一次签发拿到的身份事实(HS256 token 里没有的也在:会话 id、租户的 slug / 名称 …),再照常签。
struct RecordingSigner {
    tokens: Hs256Tokens,
    last: Mutex<Option<TokenClaims>>,
}

impl TokenSigner for RecordingSigner {
    fn sign(&self, claims: &TokenClaims) -> Result<String, IdmError> {
        *self.last.lock().unwrap() = Some(claims.clone());
        self.tokens.sign(claims)
    }
}

/// 下游的装配方式:四个仓储都是 `Arc<dyn …>`(顺带覆盖 `Arc<T>` 转发实现)。
type FlowService =
    AuthService<Arc<dyn UserRepo>, Arc<dyn SessionRepo>, Arc<dyn RoleRepo>, Arc<dyn MemberRepo>>;

/// 一套接好的服务 + 测试要直接读写的仓储。
struct Flow {
    service: FlowService,
    users: Arc<dyn UserRepo>,
    roles: Arc<dyn RoleRepo>,
    tenants: Arc<dyn TenantRepo>,
    members: Arc<dyn MemberRepo>,
    clock: Arc<ManualClock>,
    signer: Arc<RecordingSigner>,
}

impl Flow {
    fn memory() -> Self {
        use idm::{
            InMemoryMemberRepo, InMemoryRoleRepo, InMemorySessionRepo, InMemoryTenantRepo,
            InMemoryUserRepo,
        };

        let users = InMemoryUserRepo::new();
        Self::assemble(
            Arc::new(InMemorySessionRepo::new_shared_with(&users)),
            Arc::new(InMemoryRoleRepo::new_shared_with(&users)),
            Arc::new(InMemoryTenantRepo::new_shared_with(&users)),
            Arc::new(InMemoryMemberRepo::new_shared_with(&users)),
            Arc::new(users),
        )
    }

    #[cfg(feature = "pg-conformance")]
    fn pg(pool: PgPool) -> Self {
        use idm::{PgMemberRepo, PgRoleRepo, PgSessionRepo, PgTenantRepo, PgUserRepo};

        Self::assemble(
            Arc::new(PgSessionRepo::new(pool.clone())),
            Arc::new(PgRoleRepo::new(pool.clone())),
            Arc::new(PgTenantRepo::new(pool.clone())),
            Arc::new(PgMemberRepo::new(pool.clone())),
            Arc::new(PgUserRepo::new(pool)),
        )
    }

    fn assemble(
        sessions: Arc<dyn SessionRepo>,
        roles: Arc<dyn RoleRepo>,
        tenants: Arc<dyn TenantRepo>,
        members: Arc<dyn MemberRepo>,
        users: Arc<dyn UserRepo>,
    ) -> Self {
        let clock = Arc::new(ManualClock(Mutex::new(OffsetDateTime::now_utc())));
        let tokens = Hs256Tokens::try_new("secret").unwrap();
        let signer = Arc::new(RecordingSigner {
            tokens: tokens.clone(),
            last: Mutex::new(None),
        });
        let service = AuthService::builder(
            Arc::clone(&users),
            sessions,
            Arc::clone(&roles),
            Arc::clone(&members),
        )
        .signer(Arc::clone(&signer))
        .verifier(tokens)
        .hasher(FakeHasher)
        .clock(Arc::clone(&clock))
        .refresh_ttl(REFRESH_TTL)
        .build();
        Self {
            service,
            users,
            roles,
            tenants,
            members,
            clock,
            signer,
        }
    }

    /// 建账号(不加入任何租户)。
    async fn account(&self, username: &str) -> Uuid {
        let new_user = NewUser {
            username,
            password_hash: PASSWORD_HASH,
            ..NewUser::default()
        };
        self.users.create(new_user, None).await.unwrap().id
    }

    async fn role(&self, name: &str, scope: RoleScope) -> Uuid {
        let role = NewRole {
            name,
            display_name: name,
            scope,
        };
        self.roles.upsert(role, None).await.unwrap()
    }

    async fn tenant(&self, slug: &str) -> Uuid {
        let fields = NewTenant { slug, name: slug };
        self.tenants.create(fields, None).await.unwrap().id
    }

    async fn join(&self, tenant_id: Uuid, user_id: Uuid, role_ids: &[Uuid]) {
        self.members
            .add(key(tenant_id, user_id), role_ids, None)
            .await
            .unwrap();
    }

    /// 把 `tenant_id` 记成刚用过(比之前记过的都晚)。
    async fn touch(&self, tenant_id: Uuid, user_id: Uuid) {
        tick().await;
        self.members
            .touch_last_used(key(tenant_id, user_id))
            .await
            .unwrap();
        tick().await;
    }

    async fn last_used_at(&self, tenant_id: Uuid, user_id: Uuid) -> Option<OffsetDateTime> {
        self.members
            .get(key(tenant_id, user_id))
            .await
            .unwrap()
            .expect("应是成员")
            .last_used_at
    }

    async fn login(&self, username: &str) -> AuthOutcome {
        self.service
            .login(login_input(username))
            .await
            .unwrap_or_else(|error| panic!("登录 {username} 失败: {error:?}"))
    }

    /// access token 验出来的身份(以 token 为准,不只看 `AuthOutcome`)。
    fn claims(&self, outcome: &AuthOutcome) -> AuthUser {
        self.service
            .authenticate_token(&outcome.access_token)
            .unwrap()
    }

    /// 刚签发 `outcome` 时签发端口拿到的身份,和结果、和现在的时钟对得上。`tenant` = 当前租户的 (slug, 名称)。
    fn assert_signed(&self, outcome: &AuthOutcome, tenant: Option<(&str, &str)>) {
        let last = self.signer.last.lock().unwrap().clone();
        let claims = last.expect("签发过");
        assert_eq!(claims.session_id, outcome.session_id);
        assert_eq!(claims.user_id, outcome.user.id);
        assert_eq!(claims.username, outcome.user.username);
        assert_eq!(claims.email, outcome.user.email);
        assert_eq!(claims.email_verified, outcome.user.email_verified);
        assert_eq!(claims.roles, outcome.user.roles);
        assert_eq!(claims.tenant_id, outcome.tenant_id);
        assert_eq!(claims.tenant_roles, outcome.tenant_roles);
        let named = claims
            .tenant_slug
            .as_deref()
            .zip(claims.tenant_name.as_deref());
        assert_eq!(named, tenant);
        assert_eq!(claims.issued_at, self.clock.now());
        assert_eq!(claims.expires_at - claims.issued_at, outcome.access_max_age);
        assert_eq!(outcome.refresh_max_age, REFRESH_TTL);
    }

    /// 用掉 `outcome` 的 refresh 换一个新会话:续期,或者(`switching`)切换到默认租户。
    async fn rotate(
        &self,
        outcome: &AuthOutcome,
        switching: bool,
    ) -> Result<AuthOutcome, IdmError> {
        let refresh_token = &outcome.refresh_token;
        if switching {
            let member = key(DEFAULT_TENANT_ID, outcome.user.id);
            self.service.switch_tenant(refresh_token, member).await
        } else {
            self.service.refresh(refresh_token).await
        }
    }

    /// 这个结果里的 refresh 会话还活着吗。**会把它用掉**。
    async fn take_active(&self, outcome: &AuthOutcome) -> bool {
        self.service
            .logout(&outcome.refresh_token)
            .await
            .unwrap()
            .is_some_and(|session| session.id == outcome.session_id)
    }
}

fn key(tenant_id: Uuid, user_id: Uuid) -> MemberKey {
    MemberKey { tenant_id, user_id }
}

fn login_input(username: &str) -> LoginInput {
    LoginInput {
        identifier: username.to_owned(),
        password: PASSWORD.to_owned(),
        ..LoginInput::default()
    }
}

fn sorted(names: &[String]) -> Vec<&str> {
    let mut names: Vec<&str> = names.iter().map(String::as_str).collect();
    names.sort_unstable();
    names
}

// ── 续期 ──

/// 续期沿用会话上的租户;账号资料、平台角色、租户角色都重新读;旧 refresh 用掉、新的可用;不记 `last_used_at`。
async fn refresh_rereads_identity_and_keeps_the_tenant(flow: Flow) {
    let auditor = flow.role("auditor", RoleScope::Platform).await;
    let operator = flow.role("operator", RoleScope::Platform).await;
    let admin = flow.role("t_admin", RoleScope::Tenant).await;
    let member = flow.role("t_member", RoleScope::Tenant).await;
    let alice = flow.account("alice").await;
    let acme = flow.tenant("acme").await;
    flow.join(DEFAULT_TENANT_ID, alice, &[]).await;
    flow.join(acme, alice, &[member]).await;
    flow.touch(acme, alice).await;
    let first = flow.login("alice").await;
    assert_eq!(first.tenant_id, Some(acme));
    assert_eq!(first.tenant_roles, ["t_member"]);
    assert!(first.user.roles.is_empty());

    // 登录之后:改名和邮箱、授平台角色、改租户角色、又用过别的租户
    flow.users
        .update(alice, "alice2", Some("alice@x.io"), None)
        .await
        .unwrap();
    flow.roles
        .set_roles(alice, &[operator, auditor], None)
        .await
        .unwrap();
    flow.members
        .set_roles(key(acme, alice), &[member, admin], None)
        .await
        .unwrap();
    flow.touch(DEFAULT_TENANT_ID, alice).await;
    let acme_used_at = flow.last_used_at(acme, alice).await;
    let default_used_at = flow.last_used_at(DEFAULT_TENANT_ID, alice).await;

    let second = flow.service.refresh(&first.refresh_token).await.unwrap();
    assert_ne!(second.session_id, first.session_id, "换了新会话");
    assert_ne!(second.refresh_token, first.refresh_token);
    assert_eq!(second.user.id, alice);
    assert_eq!(second.user.username, "alice2");
    assert_eq!(second.user.email.as_deref(), Some("alice@x.io"));
    assert_eq!(sorted(&second.user.roles), ["auditor", "operator"]);
    assert_eq!(second.tenant_id, Some(acme), "沿用会话上的租户,不重新挑");
    assert_eq!(second.tenant_roles, ["t_admin", "t_member"]);
    flow.assert_signed(&second, Some(("acme", "acme")));
    let claims = flow.claims(&second);
    assert_eq!((claims.id, claims.username.as_str()), (alice, "alice2"));
    assert_eq!(sorted(&claims.roles), ["auditor", "operator"]);
    assert_eq!(claims.tenant_id, Some(acme));
    assert_eq!(claims.tenant_roles, ["t_admin", "t_member"]);
    assert_eq!(flow.last_used_at(acme, alice).await, acme_used_at);
    assert_eq!(
        flow.last_used_at(DEFAULT_TENANT_ID, alice).await,
        default_used_at,
        "续期不记 last_used_at"
    );

    assert_fails!(
        flow.service.refresh(&first.refresh_token).await,
        IdmError::Unauthorized
    );
    let third = flow.service.refresh(&second.refresh_token).await.unwrap();
    assert_eq!(third.tenant_id, Some(acme));
}

/// 平台上下文的会话续期后仍是平台上下文,哪怕这期间加入了租户。
async fn refresh_in_platform_context_stays_there(flow: Flow) {
    let auditor = flow.role("auditor", RoleScope::Platform).await;
    let alice = flow.account("alice").await;
    let grant = RoleGrant {
        user_id: alice,
        role_id: auditor,
    };
    flow.roles.grant(grant, None).await.unwrap();
    let first = flow.login("alice").await;
    assert_eq!(first.tenant_id, None);
    flow.join(DEFAULT_TENANT_ID, alice, &[]).await;

    let second = flow.service.refresh(&first.refresh_token).await.unwrap();
    assert_eq!(second.tenant_id, None);
    assert!(second.tenant_roles.is_empty());
    flow.assert_signed(&second, None);
    let claims = flow.claims(&second);
    assert_eq!(claims.roles, ["auditor"]);
    assert_eq!(claims.tenant_id, None);
    assert_eq!(flow.last_used_at(DEFAULT_TENANT_ID, alice).await, None);
}

/// 不存在 / 登出过 / 到期(`expires_at` 正好等于现在也算到期)的 refresh → `Unauthorized`;差一点到期的还能用。
/// 只影响这一个会话,同一个人的别的会话照常。
async fn refresh_rejects_unusable_tokens(flow: Flow) {
    flow.account("alice").await;
    assert_fails!(
        flow.service.refresh("no-such-token").await,
        IdmError::Unauthorized
    );
    assert_fails!(flow.service.refresh("").await, IdmError::Unauthorized);

    let logged_out = flow.login("alice").await;
    let other = flow.login("alice").await;
    assert!(flow.take_active(&logged_out).await);
    assert_fails!(
        flow.service.refresh(&logged_out.refresh_token).await,
        IdmError::Unauthorized
    );
    let other = flow.service.refresh(&other.refresh_token).await.unwrap();

    flow.clock.advance(REFRESH_TTL - Duration::MICROSECOND);
    let renewed = flow.service.refresh(&other.refresh_token).await.unwrap();
    flow.clock.advance(REFRESH_TTL);
    assert_fails!(
        flow.service.refresh(&renewed.refresh_token).await,
        IdmError::Unauthorized
    );
    assert!(!flow.take_active(&renewed).await, "到期的会话登不出");
}

/// 账号已注销 → `NotFound`(先于「不再是有效成员」的 `Unauthorized`),旧会话照样作废:再试是 `Unauthorized`。
async fn refresh_of_a_deleted_account_is_not_found(flow: Flow) {
    // 成员关系还有效
    let alice = flow.account("alice").await;
    flow.join(DEFAULT_TENANT_ID, alice, &[]).await;
    let in_tenant = flow.login("alice").await;
    assert_eq!(in_tenant.tenant_id, Some(DEFAULT_TENANT_ID));
    flow.users.soft_delete(alice, None).await.unwrap();
    // 成员关系也没了:仍是 NotFound
    let bob = flow.account("bob").await;
    flow.join(DEFAULT_TENANT_ID, bob, &[]).await;
    let without_membership = flow.login("bob").await;
    flow.members
        .remove(key(DEFAULT_TENANT_ID, bob), None)
        .await
        .unwrap();
    flow.users.soft_delete(bob, None).await.unwrap();
    // 平台上下文
    let carol = flow.account("carol").await;
    let platform = flow.login("carol").await;
    assert_eq!(platform.tenant_id, None);
    flow.users.soft_delete(carol, None).await.unwrap();

    for outcome in [in_tenant, without_membership, platform] {
        assert_fails!(
            flow.service.refresh(&outcome.refresh_token).await,
            IdmError::NotFound
        );
        assert_fails!(
            flow.service.refresh(&outcome.refresh_token).await,
            IdmError::Unauthorized
        );
        assert!(!flow.take_active(&outcome).await, "旧会话已作废");
    }
}

/// 让成员关系失效的四种办法。
#[derive(Clone, Copy, Debug)]
enum Loss {
    Removed,
    Deactivated,
    TenantSuspended,
    TenantDeleted,
}

const LOSSES: [Loss; 4] = [
    Loss::Removed,
    Loss::Deactivated,
    Loss::TenantSuspended,
    Loss::TenantDeleted,
];

impl Flow {
    async fn lose(&self, loss: Loss, member: MemberKey) {
        let suspended = TenantStatus::Suspended;
        match loss {
            Loss::Removed => self.members.remove(member, None).await.unwrap(),
            Loss::Deactivated => self
                .members
                .set_status(member, MemberStatus::Inactive, None)
                .await
                .unwrap(),
            Loss::TenantSuspended => {
                let tenant = self.tenants.set_status(member.tenant_id, suspended, None);
                assert_eq!(tenant.await.unwrap().status, suspended);
            }
            Loss::TenantDeleted => self
                .tenants
                .soft_delete(member.tenant_id, None)
                .await
                .unwrap(),
        }
    }

    /// 撤回 [`Self::lose`];租户删了恢复不了 → `false`。
    async fn restore(&self, loss: Loss, member: MemberKey) -> bool {
        match loss {
            Loss::Removed => {
                self.members.add(member, &[], None).await.unwrap();
            }
            Loss::Deactivated => self
                .members
                .set_status(member, MemberStatus::Active, None)
                .await
                .unwrap(),
            Loss::TenantSuspended => {
                let active = TenantStatus::Active;
                let tenant = self.tenants.set_status(member.tenant_id, active, None);
                assert_eq!(tenant.await.unwrap().status, active);
            }
            Loss::TenantDeleted => return false,
        }
        true
    }
}

/// 会话所在租户的成员关系失效(移出 / 停用 / 租户停用 / 租户删除)→ `Unauthorized`,旧会话作废:恢复成员关系
/// 也不能再用;绝不落到这个人的别的有效租户;他在别的租户的会话不受影响。
async fn refresh_after_losing_the_membership_is_unauthorized(flow: Flow) {
    let alice = flow.account("alice").await;
    flow.join(DEFAULT_TENANT_ID, alice, &[]).await;
    for (index, loss) in LOSSES.into_iter().enumerate() {
        let tenant_id = flow.tenant(&format!("t{index}")).await;
        flow.join(tenant_id, alice, &[]).await;
        flow.touch(DEFAULT_TENANT_ID, alice).await;
        let elsewhere = flow.login("alice").await;
        assert_eq!(elsewhere.tenant_id, Some(DEFAULT_TENANT_ID));
        flow.touch(tenant_id, alice).await;
        let outcome = flow.login("alice").await;
        assert_eq!(outcome.tenant_id, Some(tenant_id));

        flow.lose(loss, key(tenant_id, alice)).await;
        let refused = flow.service.refresh(&outcome.refresh_token).await;
        assert!(
            matches!(refused, Err(IdmError::Unauthorized)),
            "{loss:?}: {refused:?}"
        );
        if flow.restore(loss, key(tenant_id, alice)).await {
            assert_fails!(
                flow.service.refresh(&outcome.refresh_token).await,
                IdmError::Unauthorized
            );
        }
        assert!(!flow.take_active(&outcome).await, "{loss:?}: 旧会话已作废");
        assert!(
            flow.take_active(&elsewhere).await,
            "{loss:?}: 别的会话不受影响"
        );
    }
}

// ── 切换租户 ──

/// 切换:换到目标租户的新会话,旧 refresh 用掉;只记目标租户的 `last_used_at`(下次登录默认进它);切到当前租户、
/// 从平台上下文切进租户也行。
async fn switch_tenant_moves_the_session(flow: Flow) {
    let auditor = flow.role("auditor", RoleScope::Platform).await;
    let admin = flow.role("t_admin", RoleScope::Tenant).await;
    let alice = flow.account("alice").await;
    let acme = flow.tenant("acme").await;
    let platform = flow.login("alice").await;
    assert_eq!(platform.tenant_id, None);
    flow.roles.set_roles(alice, &[auditor], None).await.unwrap();
    flow.join(DEFAULT_TENANT_ID, alice, &[]).await;
    flow.join(acme, alice, &[admin]).await;
    let first = flow.login("alice").await;
    assert_eq!(first.tenant_id, Some(DEFAULT_TENANT_ID));
    let default_used_at = flow.last_used_at(DEFAULT_TENANT_ID, alice).await;
    assert_eq!(flow.last_used_at(acme, alice).await, None);
    tick().await;

    let second = flow
        .service
        .switch_tenant(&first.refresh_token, key(acme, alice))
        .await
        .unwrap();
    assert_ne!(second.session_id, first.session_id);
    assert_eq!(second.user.id, alice);
    assert_eq!(second.user.roles, ["auditor"], "平台角色重新读");
    assert_eq!(second.tenant_id, Some(acme));
    assert_eq!(second.tenant_roles, ["t_admin"]);
    flow.assert_signed(&second, Some(("acme", "acme")));
    let claims = flow.claims(&second);
    assert_eq!(claims.tenant_id, Some(acme));
    assert_eq!(claims.tenant_roles, ["t_admin"]);
    let acme_used_at = flow.last_used_at(acme, alice).await;
    assert!(acme_used_at > default_used_at, "目标租户排到最近");
    assert_eq!(
        flow.last_used_at(DEFAULT_TENANT_ID, alice).await,
        default_used_at,
        "离开的租户不动"
    );
    assert!(!flow.take_active(&first).await, "旧会话已作废");

    // 切到当前就在的租户:照样换会话、再记一次
    tick().await;
    let third = flow
        .service
        .switch_tenant(&second.refresh_token, key(acme, alice))
        .await
        .unwrap();
    assert_eq!(third.tenant_id, Some(acme));
    assert!(flow.last_used_at(acme, alice).await > acme_used_at);
    let refreshed = flow.service.refresh(&third.refresh_token).await.unwrap();
    assert_eq!(refreshed.tenant_id, Some(acme));
    assert_eq!(flow.login("alice").await.tenant_id, Some(acme));

    // 平台上下文 → 租户
    let entered = flow
        .service
        .switch_tenant(&platform.refresh_token, key(DEFAULT_TENANT_ID, alice))
        .await
        .unwrap();
    assert_eq!(entered.tenant_id, Some(DEFAULT_TENANT_ID));
    flow.assert_signed(&entered, Some(("default", "默认组织")));
}

/// 切换的错误码按固定顺序判:refresh 无效 / 到期 / 用过 → `Unauthorized`;会话是别人的 → `Unauthorized`;不是有效成员 →
/// `Forbidden`。失败都不动原会话、不记 `last_used_at`。
async fn switch_tenant_checks_in_a_fixed_order(flow: Flow) {
    let alice = flow.account("alice").await;
    let bob = flow.account("bob").await;
    let acme = flow.tenant("acme").await;
    let stranger = flow.tenant("stranger").await;
    for user_id in [alice, bob] {
        flow.join(DEFAULT_TENANT_ID, user_id, &[]).await;
    }
    flow.join(acme, bob, &[]).await;
    let outcome = flow.login("alice").await;

    // refresh 本身不行:先于「不是成员」
    for target in [DEFAULT_TENANT_ID, stranger] {
        assert_fails!(
            flow.service
                .switch_tenant("no-such-token", key(target, alice))
                .await,
            IdmError::Unauthorized
        );
    }
    // 会话是 alice 的、身份是 bob:先于「不是成员」
    for target in [acme, stranger] {
        assert_fails!(
            flow.service
                .switch_tenant(&outcome.refresh_token, key(target, bob))
                .await,
            IdmError::Unauthorized
        );
    }
    assert_eq!(flow.last_used_at(acme, bob).await, None);

    // 不是有效成员(没加入 / 不存在的租户 / 四种失效)
    for target in [stranger, Uuid::now_v7(), Uuid::nil()] {
        assert_fails!(
            flow.service
                .switch_tenant(&outcome.refresh_token, key(target, alice))
                .await,
            IdmError::Forbidden
        );
    }
    for (index, loss) in LOSSES.into_iter().enumerate() {
        let tenant_id = flow.tenant(&format!("t{index}")).await;
        flow.join(tenant_id, alice, &[]).await;
        flow.lose(loss, key(tenant_id, alice)).await;
        let refused = flow
            .service
            .switch_tenant(&outcome.refresh_token, key(tenant_id, alice))
            .await;
        assert!(
            matches!(refused, Err(IdmError::Forbidden)),
            "{loss:?}: {refused:?}"
        );
        if flow.restore(loss, key(tenant_id, alice)).await {
            assert_eq!(
                flow.last_used_at(tenant_id, alice).await,
                None,
                "{loss:?}: 失败不记 last_used_at"
            );
        }
    }

    // 一路失败都没动原会话:还能切换;用过之后就是 Unauthorized
    let switched = flow
        .service
        .switch_tenant(&outcome.refresh_token, key(DEFAULT_TENANT_ID, alice))
        .await
        .unwrap();
    assert_fails!(
        flow.service
            .switch_tenant(&outcome.refresh_token, key(stranger, alice))
            .await,
        IdmError::Unauthorized
    );
    // 到期
    flow.clock.advance(REFRESH_TTL);
    assert_fails!(
        flow.service
            .switch_tenant(&switched.refresh_token, key(DEFAULT_TENANT_ID, alice))
            .await,
        IdmError::Unauthorized
    );
}

/// 账号已注销:成员关系还有效 → `NotFound`;成员关系也无效 → `Forbidden`(先判成员关系)。两种都不动原会话。
async fn switch_tenant_of_a_deleted_account(flow: Flow) {
    let alice = flow.account("alice").await;
    let stranger = flow.tenant("stranger").await;
    flow.join(DEFAULT_TENANT_ID, alice, &[]).await;
    let outcome = flow.login("alice").await;
    let used_at = flow.last_used_at(DEFAULT_TENANT_ID, alice).await;
    flow.users.soft_delete(alice, None).await.unwrap();

    assert_fails!(
        flow.service
            .switch_tenant(&outcome.refresh_token, key(stranger, alice))
            .await,
        IdmError::Forbidden
    );
    assert_fails!(
        flow.service
            .switch_tenant(&outcome.refresh_token, key(DEFAULT_TENANT_ID, alice))
            .await,
        IdmError::NotFound
    );
    assert_eq!(flow.last_used_at(DEFAULT_TENANT_ID, alice).await, used_at);
    assert!(flow.take_active(&outcome).await, "原会话不动");
}

// ── 登录 ──

/// 登录进 `last_used_at` 最近的有效租户;都没用过按租户 id;停用成员 / 停用租户 / 已删租户跳过;一个都没有 → 平台上下文。
/// 每次登录都记进入的那个租户,别的不动。
async fn login_enters_the_latest_effective_tenant(flow: Flow) {
    let auditor = flow.role("auditor", RoleScope::Platform).await;
    let admin = flow.role("t_admin", RoleScope::Tenant).await;
    let member = flow.role("t_member", RoleScope::Tenant).await;
    let alice = flow.account("alice").await;
    flow.roles.set_roles(alice, &[auditor], None).await.unwrap();
    let nowhere = flow.login("alice").await;
    assert_eq!(nowhere.tenant_id, None);
    assert!(nowhere.tenant_roles.is_empty());
    assert_eq!(nowhere.user.roles, ["auditor"]);
    flow.assert_signed(&nowhere, None);
    assert_eq!(flow.claims(&nowhere).tenant_id, None);

    // 都没用过 → id 最小的(租户 id 是 v7,默认租户固定最小)
    let early = flow.tenant("early").await;
    let late = flow.tenant("late").await;
    flow.join(late, alice, &[member, admin]).await;
    flow.join(early, alice, &[member]).await;
    let first = flow.login("alice").await;
    assert_eq!(first.tenant_id, Some(early));
    let early_used_at = flow.last_used_at(early, alice).await;
    assert!(early_used_at.is_some());
    assert_eq!(flow.last_used_at(late, alice).await, None);

    // 用过的排在没用过的前面,再登录还是它,而且又记一次
    tick().await;
    assert_eq!(flow.login("alice").await.tenant_id, Some(early));
    assert!(flow.last_used_at(early, alice).await > early_used_at);

    // 最近用过的换了 → 进它
    flow.touch(late, alice).await;
    let second = flow.login("alice").await;
    assert_eq!(second.tenant_id, Some(late));
    assert_eq!(second.tenant_roles, ["t_admin", "t_member"]);
    flow.assert_signed(&second, Some(("late", "late")));
    let claims = flow.claims(&second);
    assert_eq!(claims.tenant_id, Some(late));
    assert_eq!(claims.tenant_roles, ["t_admin", "t_member"]);
    assert_eq!(claims.roles, ["auditor"]);

    // 最近的失效 → 下一个;全失效 → 平台上下文
    for loss in [Loss::Deactivated, Loss::TenantSuspended] {
        flow.lose(loss, key(late, alice)).await;
        let late_used_at = flow.last_used_at(late, alice).await;
        assert_eq!(flow.login("alice").await.tenant_id, Some(early), "{loss:?}");
        assert_eq!(flow.last_used_at(late, alice).await, late_used_at);
        flow.restore(loss, key(late, alice)).await;
        flow.touch(late, alice).await;
    }
    flow.lose(Loss::TenantDeleted, key(late, alice)).await;
    assert_eq!(flow.login("alice").await.tenant_id, Some(early));
    flow.lose(Loss::Removed, key(early, alice)).await;
    assert_eq!(flow.login("alice").await.tenant_id, None);
}

/// 登录失败(查无此人 / 密码错 / 账号已注销)不留痕迹:`last_used_at` 不动。
async fn failed_login_leaves_no_trace(flow: Flow) {
    let alice = flow.account("alice").await;
    flow.join(DEFAULT_TENANT_ID, alice, &[]).await;
    let wrong_password = LoginInput {
        password: "wrong".to_owned(),
        ..login_input("alice")
    };
    assert_fails!(
        flow.service.login(wrong_password).await,
        IdmError::InvalidCredentials(CredentialFailure::BadPassword)
    );
    assert_fails!(
        flow.service.login(login_input("ghost")).await,
        IdmError::InvalidCredentials(CredentialFailure::UnknownUser)
    );
    assert_eq!(flow.last_used_at(DEFAULT_TENANT_ID, alice).await, None);
    flow.users.soft_delete(alice, None).await.unwrap();
    assert_fails!(
        flow.service.login(login_input("alice")).await,
        IdmError::InvalidCredentials(CredentialFailure::UnknownUser)
    );
}

/// 注册、已验证手机号登录、重设密码走同一段「进默认租户 + 建会话」:都进租户、都记 `last_used_at`。
async fn other_ways_in_also_enter_the_tenant(flow: Flow) {
    flow.role("user", RoleScope::Tenant).await;
    let input = RegisterInput {
        username: "alice".to_owned(),
        password: PASSWORD.to_owned(),
        ..RegisterInput::default()
    };
    let registered = flow.service.register(input, Some("signup")).await.unwrap();
    let alice = registered.user.id;
    assert_eq!(registered.tenant_id, Some(DEFAULT_TENANT_ID));
    assert_eq!(registered.tenant_roles, ["user"]);
    let registered_at = flow.last_used_at(DEFAULT_TENANT_ID, alice).await;
    assert!(registered_at.is_some());

    flow.users
        .set_phone(alice, "+8613800000000", None)
        .await
        .unwrap();
    tick().await;
    let by_phone = flow
        .service
        .login_with_verified_phone("+8613800000000")
        .await
        .unwrap();
    assert_eq!(by_phone.tenant_id, Some(DEFAULT_TENANT_ID));
    let phone_login_at = flow.last_used_at(DEFAULT_TENANT_ID, alice).await;
    assert!(phone_login_at > registered_at);

    tick().await;
    let reset = flow
        .service
        .reset_password_with_verified_phone("+8613800000000", "another-one".to_owned())
        .await
        .unwrap();
    assert_eq!(reset.tenant_id, Some(DEFAULT_TENANT_ID));
    assert_eq!(reset.tenant_roles, ["user"]);
    assert!(flow.last_used_at(DEFAULT_TENANT_ID, alice).await > phone_login_at);
    for outcome in [registered, by_phone] {
        assert!(!flow.take_active(&outcome).await, "重设密码撤掉旧会话");
    }
    assert!(flow.take_active(&reset).await);
}

/// `login_with`:候选 = 平台角色 + 有效成员关系(最近用过的在前);挑哪个进哪个并记 `last_used_at`;平台上下文不记;
/// 拒绝 / 挑了不在候选里的 → `Forbidden` 且不留痕迹;密码错时不问挑选函数。
async fn login_with_enters_what_the_caller_chose(flow: Flow) {
    let auditor = flow.role("auditor", RoleScope::Platform).await;
    let operator = flow.role("operator", RoleScope::Platform).await;
    let admin = flow.role("t_admin", RoleScope::Tenant).await;
    let alice = flow.account("alice").await;
    flow.roles
        .set_roles(alice, &[operator, auditor], None)
        .await
        .unwrap();
    let never_used = flow.tenant("never").await;
    let suspended = flow.tenant("suspended").await;
    let acme = flow.tenant("acme").await;
    flow.join(never_used, alice, &[]).await;
    flow.join(suspended, alice, &[admin]).await;
    flow.join(acme, alice, &[admin]).await;
    flow.join(DEFAULT_TENANT_ID, alice, &[]).await;
    flow.touch(acme, alice).await;
    flow.touch(DEFAULT_TENANT_ID, alice).await;
    flow.lose(Loss::TenantSuspended, key(suspended, alice))
        .await;

    // 挑第一个有 t_admin 的 → acme(跳过最近用过的默认租户;停用的不在候选里)
    let outcome = flow
        .service
        .login_with(login_input("alice"), |candidates| {
            assert_eq!(candidates.user_id, alice);
            assert_eq!(sorted(candidates.platform_roles), ["auditor", "operator"]);
            let tenant_ids: Vec<Uuid> = candidates
                .memberships
                .iter()
                .map(|membership| membership.tenant.id)
                .collect();
            assert_eq!(tenant_ids, [DEFAULT_TENANT_ID, acme, never_used]);
            let admin_of = candidates
                .memberships
                .iter()
                .find(|membership| membership.roles.iter().any(|role| role == "t_admin"));
            admin_of.map(|membership| LoginEntry::Tenant(membership.tenant.id))
        })
        .await
        .unwrap();
    assert_eq!(outcome.tenant_id, Some(acme));
    assert_eq!(outcome.tenant_roles, ["t_admin"]);
    flow.assert_signed(&outcome, Some(("acme", "acme")));
    assert_eq!(sorted(&outcome.user.roles), ["auditor", "operator"]);
    assert_eq!(
        sorted(&flow.claims(&outcome).roles),
        ["auditor", "operator"]
    );
    let used_at = |tenant_id: Uuid| flow.last_used_at(tenant_id, alice);
    let acme_used_at = used_at(acme).await;
    let default_used_at = used_at(DEFAULT_TENANT_ID).await;
    assert!(acme_used_at > default_used_at, "挑中的记了 last_used_at");

    // 平台上下文;拒绝;挑了停用的 / 不存在的租户:都不记 last_used_at
    let platform = flow
        .service
        .login_with(login_input("alice"), |_| Some(LoginEntry::Platform))
        .await
        .unwrap();
    assert_eq!(platform.tenant_id, None);
    assert!(platform.tenant_roles.is_empty());
    flow.assert_signed(&platform, None);
    assert_eq!(sorted(&platform.user.roles), ["auditor", "operator"]);
    let refused = [
        None,
        Some(LoginEntry::Tenant(suspended)),
        Some(LoginEntry::Tenant(Uuid::now_v7())),
    ];
    for entry in refused {
        assert_fails!(
            flow.service
                .login_with(login_input("alice"), |_| entry)
                .await,
            IdmError::Forbidden
        );
    }
    assert_eq!(used_at(acme).await, acme_used_at);
    assert_eq!(used_at(DEFAULT_TENANT_ID).await, default_used_at);
    assert_eq!(used_at(never_used).await, None);

    // 一个成员关系都没有:候选为空,平台角色照样给
    let bob = flow.account("bob").await;
    flow.roles.set_roles(bob, &[auditor], None).await.unwrap();
    let bob_login = flow
        .service
        .login_with(login_input("bob"), |candidates| {
            assert!(candidates.memberships.is_empty());
            assert_eq!(candidates.platform_roles, ["auditor"]);
            Some(LoginEntry::Platform)
        })
        .await
        .unwrap();
    assert_eq!(bob_login.user.roles, ["auditor"]);

    // 进租户的、进平台的,会话有效期都和别的登录一样:差一点到期还能续,到期就不能
    flow.clock.advance(REFRESH_TTL - Duration::MICROSECOND);
    for login in [&outcome, &platform] {
        flow.service.refresh(&login.refresh_token).await.unwrap();
    }
    flow.clock.advance(Duration::MICROSECOND);
    assert_fails!(
        flow.service.refresh(&bob_login.refresh_token).await,
        IdmError::Unauthorized
    );

    let wrong_password = LoginInput {
        password: "wrong".to_owned(),
        ..login_input("alice")
    };
    assert_fails!(
        flow.service
            .login_with(wrong_password, |_| panic!("密码错不该走到挑选"))
            .await,
        IdmError::InvalidCredentials(CredentialFailure::BadPassword)
    );
}

// ── me ──

/// `me`:存活账号的资料 + 平台角色(`user_roles` 里租户作用域的角色不算);不存在 / 已注销 → `NotFound`。
async fn me_reads_the_account_and_platform_roles(flow: Flow) {
    let auditor = flow.role("auditor", RoleScope::Platform).await;
    let operator = flow.role("operator", RoleScope::Platform).await;
    let tenant_scoped = flow.role("t_admin", RoleScope::Tenant).await;
    let alice = flow.account("alice").await;
    let bob = flow.account("bob").await;
    assert!(flow.service.me(alice).await.unwrap().roles.is_empty());

    flow.users
        .update(alice, "alice2", Some("alice@x.io"), None)
        .await
        .unwrap();
    flow.roles
        .set_roles(alice, &[tenant_scoped, operator, auditor], None)
        .await
        .unwrap();
    let view = flow.service.me(alice).await.unwrap();
    assert_eq!(view.id, alice);
    assert_eq!(view.username, "alice2");
    assert_eq!(view.email.as_deref(), Some("alice@x.io"));
    assert!(!view.email_verified);
    assert_eq!(view.phone, None);
    assert_eq!(sorted(&view.roles), ["auditor", "operator"]);
    assert!(
        flow.service.me(bob).await.unwrap().roles.is_empty(),
        "别人的角色不串"
    );

    flow.users.soft_delete(alice, None).await.unwrap();
    assert_fails!(flow.service.me(alice).await, IdmError::NotFound);
    assert_fails!(flow.service.me(Uuid::now_v7()).await, IdmError::NotFound);
}

both_backends!(
    Flow:
    refresh_rereads_identity_and_keeps_the_tenant,
    refresh_in_platform_context_stays_there,
    refresh_rejects_unusable_tokens,
    refresh_of_a_deleted_account_is_not_found,
    refresh_after_losing_the_membership_is_unauthorized,
    switch_tenant_moves_the_session,
    switch_tenant_checks_in_a_fixed_order,
    switch_tenant_of_a_deleted_account,
    login_enters_the_latest_effective_tenant,
    failed_login_leaves_no_trace,
    other_ways_in_also_enter_the_tenant,
    login_with_enters_what_the_caller_chose,
    me_reads_the_account_and_platform_roles,
);

/// 只在内存实现上造的竞态。PG 靠行锁把一条语句卡在中间(见 `pg_only`);内存仓储没有这样的地方,从角色仓储插进去。
mod memory_only {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use idm::{
        DEFAULT_TENANT_ID, IdmError, InMemoryMemberRepo, InMemoryRoleRepo, InMemorySessionRepo,
        InMemoryTenantRepo, InMemoryUserRepo, NewRole, Role, RoleGrant, RoleRepo, SessionRepo,
    };
    use tokio::task;
    use tokio::task::JoinHandle;
    use uuid::Uuid;

    use super::Flow;

    /// 换发在撤掉旧会话之后、建新会话之前要查一次平台角色:`armed` 时趁这会儿起一个 `revoke_all`,任务留给用例去等。
    struct RevokingRoles {
        inner: InMemoryRoleRepo,
        sessions: Arc<dyn SessionRepo>,
        armed: AtomicBool,
        revocation: Mutex<Option<JoinHandle<Result<(), IdmError>>>>,
    }

    #[async_trait]
    impl RoleRepo for RevokingRoles {
        async fn upsert(&self, role: NewRole<'_>, by: Option<&str>) -> Result<Uuid, IdmError> {
            self.inner.upsert(role, by).await
        }

        async fn grant(&self, grant: RoleGrant, by: Option<&str>) -> Result<(), IdmError> {
            self.inner.grant(grant, by).await
        }

        async fn roles_for_user(&self, user_id: Uuid) -> Result<Vec<String>, IdmError> {
            if self.armed.swap(false, Ordering::SeqCst) {
                let sessions = Arc::clone(&self.sessions);
                let revocation =
                    tokio::spawn(async move { sessions.revoke_all(user_id, None).await });
                // 没有东西挡着的话,它在这几轮里就做完了
                for _turn in 0..8 {
                    task::yield_now().await;
                }
                *self.revocation.lock().unwrap() = Some(revocation);
            }
            self.inner.roles_for_user(user_id).await
        }

        async fn roles_for_users(
            &self,
            user_ids: &[Uuid],
        ) -> Result<HashMap<Uuid, Vec<String>>, IdmError> {
            self.inner.roles_for_users(user_ids).await
        }

        async fn list(&self) -> Result<Vec<Role>, IdmError> {
            self.inner.list().await
        }

        async fn set_roles(
            &self,
            user_id: Uuid,
            role_ids: &[Uuid],
            by: Option<&str>,
        ) -> Result<(), IdmError> {
            self.inner.set_roles(user_id, role_ids, by).await
        }
    }

    /// 接好 [`RevokingRoles`] 的服务,和一个默认租户的成员 `alice`。
    async fn flow_with_revoking_roles() -> (Flow, Arc<RevokingRoles>) {
        let users = InMemoryUserRepo::new();
        let sessions: Arc<dyn SessionRepo> = Arc::new(InMemorySessionRepo::new_shared_with(&users));
        let roles = Arc::new(RevokingRoles {
            inner: InMemoryRoleRepo::new_shared_with(&users),
            sessions: Arc::clone(&sessions),
            armed: AtomicBool::new(false),
            revocation: Mutex::new(None),
        });
        let flow = Flow::assemble(
            sessions,
            Arc::<RevokingRoles>::clone(&roles),
            Arc::new(InMemoryTenantRepo::new_shared_with(&users)),
            Arc::new(InMemoryMemberRepo::new_shared_with(&users)),
            Arc::new(users),
        );
        let alice = flow.account("alice").await;
        flow.join(DEFAULT_TENANT_ID, alice, &[]).await;
        (flow, roles)
    }

    /// 续期 / 切换进行到一半时来撤销全部:两边都做完之后,换出来的那个会话也不能再用。
    #[tokio::test]
    async fn revoking_everything_catches_a_rotation_in_flight() {
        let (flow, roles) = flow_with_revoking_roles().await;
        for switching in [false, true] {
            let outcome = flow.login("alice").await;
            roles.armed.store(true, Ordering::SeqCst);
            let rotated = flow.rotate(&outcome, switching).await.unwrap();
            let revocation = roles.revocation.lock().unwrap().take();
            let revocation = revocation.expect("换发途中撤销过");
            revocation.await.expect("撤销任务").unwrap();
            assert_fails!(
                flow.service.refresh(&rotated.refresh_token).await,
                IdmError::Unauthorized
            );
        }
    }

    /// 验过密码、会话还没建好时来撤销全部(改密码的最后一步):登录做完之后,那个会话也不能再用。
    #[tokio::test]
    async fn revoking_everything_catches_a_login_in_flight() {
        let (flow, roles) = flow_with_revoking_roles().await;
        roles.armed.store(true, Ordering::SeqCst);
        let outcome = flow.login("alice").await;
        let revocation = roles.revocation.lock().unwrap().take();
        let revocation = revocation.expect("登录途中撤销过");
        revocation.await.expect("撤销任务").unwrap();
        assert_fails!(
            flow.service.refresh(&outcome.refresh_token).await,
            IdmError::Unauthorized
        );
    }
}

/// 只在 PG 上有意义的:落库的行,和靠行锁造出来的并发竞态。
#[cfg(feature = "pg-conformance")]
mod pg_only {
    use std::cell::RefCell;
    use std::future::Future;
    use std::sync::{Arc, Once};
    use std::time::Duration as StdDuration;

    use idm::{
        AuthOutcome, AuthService, ChangePasswordInput, CredentialFailure, DEFAULT_TENANT_ID,
        FakeHasher, IdmError, LoginEntry, MemberRepo, PgMemberRepo, PgRoleRepo, PgSessionRepo,
        PgUserRepo, RegisterInput, RoleRepo, RoleScope, SessionRepo, UserRepo,
    };
    use sqlx::pool::PoolConnection;
    use sqlx::{PgPool, Postgres, Transaction};
    use time::OffsetDateTime;
    use tokio::task::JoinHandle;
    use tokio::time::sleep;
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber, callsite, subscriber};
    use uuid::Uuid;

    use super::{Clock as _, Flow, PASSWORD, PASSWORD_HASH, REFRESH_TTL, key, login_input};
    use crate::pg::bootstrap_idm;

    /// 一段流程里调了哪些仓储方法(`pg.*` span 名,按先后)、一共执行了几条 SQL(sqlx 每条语句记一个事件)。
    #[derive(Debug, Default, PartialEq)]
    struct DatabaseCalls {
        methods: Vec<&'static str>,
        statements: usize,
    }

    thread_local! {
        /// 本线程正在数的;`None` = 没在数。每个用例一个线程、单线程运行时,收得全,也不会和别的用例串。
        static CALLS: RefCell<Option<DatabaseCalls>> = const { RefCell::new(None) };
    }

    /// 往 [`CALLS`] 里记的 tracing 订阅者。**得装成全局的**:线程级的(`set_default`)会漏 —— 别的测试线程先碰到
    /// 某个 span 时,tracing 按那个线程(没有订阅者)把它缓存成「没人要」。
    struct CallRecorder;

    impl CallRecorder {
        fn record_with(&self, update: impl FnOnce(&mut DatabaseCalls)) {
            CALLS.with_borrow_mut(|calls| calls.as_mut().map(update));
        }
    }

    impl Subscriber for CallRecorder {
        fn enabled(&self, metadata: &Metadata<'_>) -> bool {
            metadata.name().starts_with("pg.") || metadata.target() == "sqlx::query"
        }

        fn new_span(&self, attributes: &Attributes<'_>) -> Id {
            let name = attributes.metadata().name();
            self.record_with(|calls| calls.methods.push(name));
            Id::from_u64(1)
        }

        fn event(&self, _event: &Event<'_>) {
            self.record_with(|calls| calls.statements += 1);
        }

        fn record(&self, _span: &Id, _values: &Record<'_>) {}
        fn record_follows_from(&self, _span: &Id, _follows: &Id) {}
        fn enter(&self, _span: &Id) {}
        fn exit(&self, _span: &Id) {}
    }

    /// 跑 `task`,数它碰了几次数据库。
    async fn count_calls<T>(task: impl Future<Output = T>) -> (T, DatabaseCalls) {
        static INSTALL: Once = Once::new();
        INSTALL.call_once(|| {
            subscriber::set_global_default(CallRecorder).expect("只有这里装全局订阅者");
            callsite::rebuild_interest_cache(); // 装之前就碰到过的 span 重新登记一遍
        });
        CALLS.set(Some(DatabaseCalls::default()));
        let output = task.await;
        (output, CALLS.take().unwrap_or_default())
    }

    /// `sessions` 的一行。
    #[derive(Debug, sqlx::FromRow)]
    struct StoredSession {
        id: Uuid,
        tenant_id: Option<Uuid>,
        token_hash: String,
        expires_at: OffsetDateTime,
        revoked: bool,
        created_by: Option<String>,
        updated_by: Option<String>,
    }

    /// 这个账号的全部会话行(含已撤销),按建的先后。
    async fn stored_sessions(pool: &PgPool, user_id: Uuid) -> Vec<StoredSession> {
        sqlx::query_as(
            "select id, tenant_id, token_hash, expires_at, revoked_at is not null as revoked, \
                    created_by, updated_by \
             from sessions where user_id = $1 order by id",
        )
        .bind(user_id)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    async fn flow_on(pool: &PgPool) -> Arc<Flow> {
        bootstrap_idm(pool)
            .await
            .expect("bootstrap idm schema + 跑 migrations");
        Arc::new(Flow::pg(pool.clone()))
    }

    /// 造一个竞态:在一个**没提交的**事务里执行 `change`(参数只有一个 id),再起 `task`,等到它真的被那几行的行锁挡住才
    /// 返回。返回 (那个事务, 任务):由调用方决定提交还是回滚。
    ///
    /// 两条连接先都占好,起任务前一刻才放回一条:测试框架的所有用例共用 20 条连接,忙的时候任务自己现要,可能等到超时。
    /// 「有没有人在等我」在那个事务自己的连接上查,不再多占一条。
    async fn start_behind<T: Send + 'static>(
        pool: &PgPool,
        change: &'static str,
        id: Uuid,
        task: impl Future<Output = T> + Send + 'static,
    ) -> (Transaction<'static, Postgres>, JoinHandle<T>) {
        let mut blocker = pool.begin().await.unwrap();
        let spare = pool.acquire().await.unwrap();
        let changed = sqlx::query(change)
            .bind(id)
            .execute(&mut *blocker)
            .await
            .unwrap();
        assert_eq!(changed.rows_affected(), 1);
        drop(spare);
        let handle = tokio::spawn(task);
        while !handle.is_finished() {
            let blocked: bool = sqlx::query_scalar(
                "select exists (select 1 from pg_locks where not granted \
                 and locktype = 'transactionid' and transactionid = pg_current_xact_id()::xid)",
            )
            .fetch_one(&mut *blocker)
            .await
            .unwrap();
            if blocked {
                return (blocker, handle);
            }
            sleep(StdDuration::from_millis(10)).await;
        }
        panic!("任务没有等行锁就结束了:竞态没有造出来");
    }

    /// 已经有一个任务被 `blocker` 挡住(见 [`start_behind`]),再起第二个,等到它也直接或间接地排上队,或者没等就
    /// 做完了。`spare`:先占好的连接,起任务前一刻放回去给它用。
    async fn queue_second<T: Send + 'static>(
        blocker: &mut Transaction<'_, Postgres>,
        spare: PoolConnection<Postgres>,
        task: impl Future<Output = T> + Send + 'static,
    ) -> JoinHandle<T> {
        drop(spare);
        let handle = tokio::spawn(task);
        while !handle.is_finished() {
            let queued: i64 = sqlx::query_scalar(
                "with recursive queued(pid) as ( \
                   select pid from pg_locks \
                    where not granted and pg_backend_pid() = any(pg_blocking_pids(pid)) \
                   union \
                   select waiting.pid from pg_locks waiting \
                     join queued on queued.pid = any(pg_blocking_pids(waiting.pid)) \
                    where not waiting.granted \
                 ) select count(*) from queued",
            )
            .fetch_one(&mut **blocker)
            .await
            .unwrap();
            if queued >= 2 {
                break;
            }
            sleep(StdDuration::from_millis(10)).await;
        }
        handle
    }

    /// `service` 的每个流程各调了哪些仓储方法,而且每个方法正好执行一条语句。账号 `alice` 是默认租户的成员。
    async fn assert_flow_calls<U, S, R, M>(service: &AuthService<U, S, R, M>, alice: Uuid)
    where
        U: UserRepo,
        S: SessionRepo,
        R: RoleRepo,
        M: MemberRepo,
    {
        /// 每个仓储方法正好执行一条语句。
        fn one_statement_each(methods: &[&'static str]) -> DatabaseCalls {
            DatabaseCalls {
                methods: methods.to_vec(),
                statements: methods.len(),
            }
        }

        let (session, calls) = count_calls(service.login(login_input("alice"))).await;
        let session = session.unwrap();
        assert_eq!(session.tenant_id, Some(DEFAULT_TENANT_ID));
        let methods = [
            "pg.users.find_by_identifier",
            "pg.sessions.enter_latest_tenant",
        ];
        assert_eq!(calls, one_statement_each(&methods));

        for (entry, last_method) in [
            (
                LoginEntry::Tenant(DEFAULT_TENANT_ID),
                "pg.sessions.enter_tenant",
            ),
            (LoginEntry::Platform, "pg.sessions.enter_platform"),
        ] {
            let login = service.login_with(login_input("alice"), |_| Some(entry));
            let (outcome, calls) = count_calls(login).await;
            outcome.unwrap();
            let methods = [
                "pg.users.find_by_identifier",
                "pg.tenant_members.access_for_user",
                last_method,
            ];
            assert_eq!(calls, one_statement_each(&methods));
        }

        let (view, calls) = count_calls(service.me(alice)).await;
        assert_eq!(view.unwrap().id, alice);
        assert_eq!(calls, one_statement_each(&["pg.users.find_with_roles"]));

        let refresh = service.refresh(&session.refresh_token);
        let (session, calls) = count_calls(refresh).await;
        let session = session.unwrap();
        assert_eq!(calls, one_statement_each(&["pg.sessions.rotate"]));

        let member = key(DEFAULT_TENANT_ID, alice);
        let switch = service.switch_tenant(&session.refresh_token, member);
        let (session, calls) = count_calls(switch).await;
        assert_eq!(session.unwrap().tenant_id, Some(DEFAULT_TENANT_ID));
        assert_eq!(calls, one_statement_each(&["pg.sessions.switch_tenant"]));
    }

    /// 每个流程碰几次数据库 —— 合并过的往返不许悄悄涨回去。仓储包成 `Arc<dyn …>` 和 `Box<dyn …>` 各跑一遍:转发实现
    /// 漏了哪个方法,就会退回默认实现、一步步查,结果对、不报错,只有这里看得出来。
    #[sqlx::test(migrations = false)]
    async fn flows_take_few_statements(pool: PgPool) -> sqlx::Result<()> {
        let flow = flow_on(&pool).await;
        let alice = flow.account("alice").await;
        flow.join(DEFAULT_TENANT_ID, alice, &[]).await;
        assert_flow_calls(&flow.service, alice).await;

        let users: Box<dyn UserRepo> = Box::new(PgUserRepo::new(pool.clone()));
        let sessions: Box<dyn SessionRepo> = Box::new(PgSessionRepo::new(pool.clone()));
        let roles: Box<dyn RoleRepo> = Box::new(PgRoleRepo::new(pool.clone()));
        let members: Box<dyn MemberRepo> = Box::new(PgMemberRepo::new(pool.clone()));
        let boxed = AuthService::builder(users, sessions, roles, members)
            .hs256_secret("secret")
            .unwrap()
            .hasher(FakeHasher)
            .build();
        assert_flow_calls(&boxed, alice).await;

        let boxed: Box<dyn RoleRepo> = Box::new(PgRoleRepo::new(pool));
        for calls in [
            count_calls(boxed.roles_for_users(&[alice])).await.1,
            count_calls(flow.roles.roles_for_users(&[alice])).await.1,
        ] {
            assert_eq!(calls.methods, ["pg.roles.roles_for_users"]);
        }
        Ok(())
    }

    /// 续期 / 切换把旧行标成已撤销、**不删**(保留多久由消费方的清理任务定),另插一行新的;库里只有 refresh 的
    /// hash;`expires_at` = 时钟 + 有效期;审计主体只有注册那一行有。
    #[sqlx::test(migrations = false)]
    async fn rotated_sessions_stay_as_revoked_rows(pool: PgPool) -> sqlx::Result<()> {
        let flow = flow_on(&pool).await;
        flow.role("user", RoleScope::Tenant).await;
        let input = RegisterInput {
            username: "alice".to_owned(),
            password: PASSWORD.to_owned(),
            ..RegisterInput::default()
        };
        let registered = flow.service.register(input, Some("signup")).await.unwrap();
        let alice = registered.user.id;
        let acme = flow.tenant("acme").await;
        flow.join(acme, alice, &[]).await;
        let refreshed = flow
            .service
            .refresh(&registered.refresh_token)
            .await
            .unwrap();
        let switched = flow
            .service
            .switch_tenant(&refreshed.refresh_token, key(acme, alice))
            .await
            .unwrap();
        let logged_in = flow.login("alice").await;

        let rows = stored_sessions(&pool, alice).await;
        let outcomes = [&registered, &refreshed, &switched, &logged_in];
        assert_eq!(rows.len(), outcomes.len(), "旧行都还在: {rows:?}");
        let expires_at = flow.clock.now() + REFRESH_TTL;
        for (row, outcome) in rows.iter().zip(outcomes) {
            assert_eq!(row.id, outcome.session_id);
            assert_eq!(row.tenant_id, outcome.tenant_id);
            assert_ne!(row.token_hash, outcome.refresh_token, "不存明文");
            assert_eq!(row.token_hash.len(), 43, "SHA-256 的 base64url");
            let drift = (row.expires_at - expires_at).abs();
            assert!(drift < time::Duration::MILLISECOND, "{row:?}");
        }
        let revoked: Vec<bool> = rows.iter().map(|row| row.revoked).collect();
        assert_eq!(revoked, [true, true, false, false]);
        let created_by: Vec<Option<&str>> =
            rows.iter().map(|row| row.created_by.as_deref()).collect();
        assert_eq!(created_by, [Some("signup"), None, None, None]);
        let updated_by: Vec<Option<&str>> =
            rows.iter().map(|row| row.updated_by.as_deref()).collect();
        assert_eq!(updated_by, [Some("signup"), None, None, None]);
        Ok(())
    }

    /// 登录挑中的租户刚好被并发移出 → 按平台上下文进,登录不失败;对方回滚了就照常进租户。
    #[sqlx::test(migrations = false)]
    async fn login_racing_a_member_removal(pool: PgPool) -> sqlx::Result<()> {
        let flow = flow_on(&pool).await;
        let alice = flow.account("alice").await;
        flow.join(DEFAULT_TENANT_ID, alice, &[]).await;
        for (removed, expected) in [(false, Some(DEFAULT_TENANT_ID)), (true, None)] {
            let racer = Arc::clone(&flow);
            let login = async move { racer.service.login(login_input("alice")).await };
            let remove = "delete from tenant_members where user_id = $1";
            let (removal, login) = start_behind(&pool, remove, alice, login).await;
            if removed {
                removal.commit().await?;
            } else {
                removal.rollback().await?;
            }
            let outcome = login.await.expect("登录任务").unwrap();
            assert_eq!(outcome.tenant_id, expected, "removed = {removed}");
            let rows = stored_sessions(&pool, alice).await;
            assert_eq!(rows.last().unwrap().id, outcome.session_id);
            assert_eq!(rows.last().unwrap().tenant_id, expected);
        }
        Ok(())
    }

    /// `login_with` 挑中的租户刚好被并发移出 → `Forbidden`,不建会话。
    #[sqlx::test(migrations = false)]
    async fn login_with_racing_a_member_removal(pool: PgPool) -> sqlx::Result<()> {
        let flow = flow_on(&pool).await;
        let alice = flow.account("alice").await;
        flow.join(DEFAULT_TENANT_ID, alice, &[]).await;
        let racer = Arc::clone(&flow);
        let login = async move {
            let entry = LoginEntry::Tenant(DEFAULT_TENANT_ID);
            let login = racer
                .service
                .login_with(login_input("alice"), |_| Some(entry));
            login.await
        };
        let remove = "delete from tenant_members where user_id = $1";
        let (removal, login) = start_behind(&pool, remove, alice, login).await;
        removal.commit().await?;
        assert_fails!(login.await.expect("登录任务"), IdmError::Forbidden);
        assert!(stored_sessions(&pool, alice).await.is_empty());
        Ok(())
    }

    /// 切换的目标租户刚好把人移出 → `Forbidden`,原会话不动。
    #[sqlx::test(migrations = false)]
    async fn switch_racing_a_member_removal(pool: PgPool) -> sqlx::Result<()> {
        let flow = flow_on(&pool).await;
        let alice = flow.account("alice").await;
        let acme = flow.tenant("acme").await;
        flow.join(DEFAULT_TENANT_ID, alice, &[]).await;
        flow.join(acme, alice, &[]).await;
        let outcome = flow.login("alice").await;
        let racer = Arc::clone(&flow);
        let refresh_token = outcome.refresh_token.clone();
        let switch = async move {
            let member = key(acme, alice);
            racer.service.switch_tenant(&refresh_token, member).await
        };
        let remove = "delete from tenant_members where tenant_id = $1";
        let (removal, switch) = start_behind(&pool, remove, acme, switch).await;
        removal.commit().await?;
        assert_fails!(switch.await.expect("切换任务"), IdmError::Forbidden);
        assert_eq!(stored_sessions(&pool, alice).await.len(), 1);
        assert!(flow.take_active(&outcome).await, "原会话不动");
        Ok(())
    }

    /// 登录挑中的租户刚好把人停用:停用在前,登录就进不去 —— `login` 按平台上下文进,`login_with` → `Forbidden`。
    #[sqlx::test(migrations = false)]
    async fn login_racing_a_member_deactivation(pool: PgPool) -> sqlx::Result<()> {
        let flow = flow_on(&pool).await;
        for (username, choosing) in [("alice", false), ("bob", true)] {
            let user_id = flow.account(username).await;
            flow.join(DEFAULT_TENANT_ID, user_id, &[]).await;
            let racer = Arc::clone(&flow);
            let login = async move {
                let input = login_input(username);
                if choosing {
                    let entry = LoginEntry::Tenant(DEFAULT_TENANT_ID);
                    racer.service.login_with(input, |_| Some(entry)).await
                } else {
                    racer.service.login(input).await
                }
            };
            let deactivate = "update tenant_members set status = 'inactive' where user_id = $1";
            let (deactivation, login) = start_behind(&pool, deactivate, user_id, login).await;
            deactivation.commit().await?;
            let login = login.await.expect("登录任务");
            if choosing {
                assert_fails!(login, IdmError::Forbidden);
                assert!(stored_sessions(&pool, user_id).await.is_empty());
            } else {
                assert_eq!(login.unwrap().tenant_id, None);
            }
            assert_eq!(flow.last_used_at(DEFAULT_TENANT_ID, user_id).await, None);
        }
        Ok(())
    }

    /// 目标租户刚好把人停用 → `Forbidden`,原会话不动(停用在前,切换就进不去)。
    #[sqlx::test(migrations = false)]
    async fn switch_racing_a_member_deactivation(pool: PgPool) -> sqlx::Result<()> {
        let flow = flow_on(&pool).await;
        let alice = flow.account("alice").await;
        let acme = flow.tenant("acme").await;
        flow.join(DEFAULT_TENANT_ID, alice, &[]).await;
        flow.join(acme, alice, &[]).await;
        let outcome = flow.login("alice").await;
        let racer = Arc::clone(&flow);
        let refresh_token = outcome.refresh_token.clone();
        let switch = async move {
            let member = key(acme, alice);
            racer.service.switch_tenant(&refresh_token, member).await
        };
        let deactivate = "update tenant_members set status = 'inactive' where tenant_id = $1";
        let (deactivation, switch) = start_behind(&pool, deactivate, acme, switch).await;
        deactivation.commit().await?;
        assert_fails!(switch.await.expect("切换任务"), IdmError::Forbidden);
        assert_eq!(flow.last_used_at(acme, alice).await, None);
        assert_eq!(stored_sessions(&pool, alice).await.len(), 1);
        assert!(flow.take_active(&outcome).await, "原会话不动");
        Ok(())
    }

    /// 会话正被别人撤销(登出 / 移出成员)时来续期或切换:对方提交了 → `Unauthorized`、不建新会话;对方回滚了 → 照常。
    #[sqlx::test(migrations = false)]
    async fn rotation_racing_a_revocation(pool: PgPool) -> sqlx::Result<()> {
        let flow = flow_on(&pool).await;
        let alice = flow.account("alice").await;
        flow.join(DEFAULT_TENANT_ID, alice, &[]).await;
        for (switching, revoked) in [(false, false), (false, true), (true, false), (true, true)] {
            let outcome = flow.login("alice").await;
            let before = stored_sessions(&pool, alice).await.len();
            let racer = Arc::clone(&flow);
            let refresh_token = outcome.refresh_token.clone();
            let rotation = async move {
                if switching {
                    let member = key(DEFAULT_TENANT_ID, alice);
                    racer.service.switch_tenant(&refresh_token, member).await
                } else {
                    racer.service.refresh(&refresh_token).await
                }
            };
            let revoke = "update sessions set revoked_at = now() where id = $1";
            let session_id = outcome.session_id;
            let (revocation, rotation) = start_behind(&pool, revoke, session_id, rotation).await;
            let created = if revoked {
                revocation.commit().await?;
                assert_fails!(rotation.await.expect("续期任务"), IdmError::Unauthorized);
                0
            } else {
                revocation.rollback().await?;
                let rotated = rotation.await.expect("续期任务").unwrap();
                assert!(flow.take_active(&rotated).await);
                1
            };
            assert_eq!(stored_sessions(&pool, alice).await.len(), before + created);
        }
        Ok(())
    }

    /// 续期 / 切换已经撤掉旧会话、插好新会话、还没提交的时候来登出全部或改密码:撤销返回之后,刚换出来的那个会话也不能
    /// 再用 —— 不然拿着别人 refresh token 的人正好在续期,就躲过去了,之后还能一直续下去。
    #[sqlx::test(migrations = false)]
    async fn revoking_everything_catches_a_rotation_in_flight(pool: PgPool) -> sqlx::Result<()> {
        let flow = flow_on(&pool).await;
        let alice = flow.account("alice").await;
        flow.join(DEFAULT_TENANT_ID, alice, &[]).await;
        for (switching, changing_password) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            let outcome = flow.login("alice").await;
            let racer = Arc::clone(&flow);
            let rotation = async move { racer.rotate(&outcome, switching).await };
            let spare = pool.acquire().await?;
            // 锁住账号行:两行会话都写好了,停在外键检查上,提交不了
            let lock_account = "select 1 from users where id = $1 for update";
            let (mut account, rotation) = start_behind(&pool, lock_account, alice, rotation).await;
            let revoker = Arc::clone(&flow);
            let revocation = queue_second(&mut account, spare, async move {
                if changing_password {
                    let input = ChangePasswordInput {
                        current_password: PASSWORD.to_owned(),
                        new_password: PASSWORD.to_owned(),
                    };
                    revoker.service.change_password(alice, input).await
                } else {
                    revoker.service.logout_all(alice).await
                }
            })
            .await;
            assert!(!revocation.is_finished(), "没等在途的换发就返回了");
            account.rollback().await?;

            let rotated = rotation.await.expect("换发任务").unwrap();
            revocation.await.expect("撤销任务").unwrap();
            assert_fails!(
                flow.service.refresh(&rotated.refresh_token).await,
                IdmError::Unauthorized
            );
            let rows = stored_sessions(&pool, alice).await;
            assert!(rows.iter().all(|row| row.revoked), "{rows:?}");
        }
        Ok(())
    }

    /// 反过来:登出全部撤到一半(卡在其中一个会话的行锁上)时,拿另一个会话来续期 / 切换 → 等它撤完,`Unauthorized`。
    #[sqlx::test(migrations = false)]
    async fn rotation_cannot_slip_past_a_revocation_in_progress(pool: PgPool) -> sqlx::Result<()> {
        let flow = flow_on(&pool).await;
        let alice = flow.account("alice").await;
        flow.join(DEFAULT_TENANT_ID, alice, &[]).await;
        // 先撤哪一行由扫描顺序定,所以两行轮流卡住
        for (switching, stuck) in [(false, 0), (false, 1), (true, 0), (true, 1)] {
            let sessions = [flow.login("alice").await, flow.login("alice").await];
            let spare = pool.acquire().await?;
            let revoker = Arc::clone(&flow);
            let revocation = async move { revoker.service.logout_all(alice).await };
            let lock_session = "select 1 from sessions where id = $1 for update";
            let session_id = sessions[stuck].session_id;
            let (mut session, revocation) =
                start_behind(&pool, lock_session, session_id, revocation).await;
            let racer = Arc::clone(&flow);
            let rotation = queue_second(&mut session, spare, async move {
                racer.rotate(&sessions[1 - stuck], switching).await
            })
            .await;
            session.rollback().await?;

            revocation.await.expect("撤销任务").unwrap();
            assert_fails!(rotation.await.expect("换发任务"), IdmError::Unauthorized);
            let rows = stored_sessions(&pool, alice).await;
            assert!(rows.iter().all(|row| row.revoked), "{rows:?}");
        }
        Ok(())
    }

    /// 同一个 refresh 同时拿去续期、切到两个不同的租户:只有一个成功,活着的会话就是它的。
    #[sqlx::test(migrations = false)]
    async fn one_refresh_token_used_for_everything_at_once(pool: PgPool) -> sqlx::Result<()> {
        const ROUNDS: usize = 5;
        const RACERS: usize = 9;

        let flow = flow_on(&pool).await;
        let alice = flow.account("alice").await;
        let acme = flow.tenant("acme").await;
        let beta = flow.tenant("beta").await;
        for tenant_id in [DEFAULT_TENANT_ID, acme, beta] {
            flow.join(tenant_id, alice, &[]).await;
        }
        for round in 0..ROUNDS {
            let outcome = flow.login("alice").await;
            let mut racers = Vec::new();
            for racer in 0..RACERS {
                let flow = Arc::clone(&flow);
                let refresh_token = outcome.refresh_token.clone();
                racers.push(tokio::spawn(async move {
                    match racer % 3 {
                        0 => flow.service.refresh(&refresh_token).await,
                        1 => {
                            let member = key(acme, alice);
                            flow.service.switch_tenant(&refresh_token, member).await
                        }
                        _ => {
                            let member = key(beta, alice);
                            flow.service.switch_tenant(&refresh_token, member).await
                        }
                    }
                }));
            }
            let mut winners = Vec::new();
            for racer in racers {
                match racer.await.expect("续期任务") {
                    Ok(rotated) => winners.push(rotated),
                    Err(IdmError::Unauthorized) => {}
                    Err(error) => {
                        panic!("第 {round} 轮:输的一方只该是 Unauthorized,得到 {error:?}")
                    }
                }
            }
            assert_eq!(winners.len(), 1, "第 {round} 轮:只能换出一个会话");
            let rows = stored_sessions(&pool, alice).await;
            assert_eq!(rows.len(), 2 * (round + 1), "登录一行 + 换出一行");
            let active: Vec<&StoredSession> = rows.iter().filter(|row| !row.revoked).collect();
            assert_eq!(active.len(), 1);
            assert_eq!(active[0].id, winners[0].session_id);
            assert_eq!(active[0].tenant_id, winners[0].tenant_id);
            assert!(flow.take_active(&winners[0]).await);
        }
        Ok(())
    }

    /// 同一个账号同时登录很多次:都成功、各有各的会话,`last_used_at` 记了。
    #[sqlx::test(migrations = false)]
    async fn many_logins_of_one_account_all_succeed(pool: PgPool) -> sqlx::Result<()> {
        const LOGINS: usize = 12;

        let flow = flow_on(&pool).await;
        let alice = flow.account("alice").await;
        flow.join(DEFAULT_TENANT_ID, alice, &[]).await;
        let mut logins = Vec::new();
        for _login in 0..LOGINS {
            let flow = Arc::clone(&flow);
            logins.push(tokio::spawn(async move { flow.login("alice").await }));
        }
        for login in logins {
            let outcome = login.await.expect("登录任务");
            assert_eq!(outcome.tenant_id, Some(DEFAULT_TENANT_ID));
        }
        let rows = stored_sessions(&pool, alice).await;
        assert_eq!(rows.len(), LOGINS);
        assert!(rows.iter().all(|row| !row.revoked));
        let used_at = flow.last_used_at(DEFAULT_TENANT_ID, alice).await;
        assert!(used_at.is_some());
        Ok(())
    }

    /// 用密码登录的三条路:`login`,和 `login_with` 挑租户 / 挑平台上下文。
    const PASSWORD_LOGINS: [Option<LoginEntry>; 3] = [
        None,
        Some(LoginEntry::Tenant(DEFAULT_TENANT_ID)),
        Some(LoginEntry::Platform),
    ];

    /// `alice` 用 [`PASSWORD`] 登录,走 [`PASSWORD_LOGINS`] 里的一条。
    async fn login_through(
        flow: Arc<Flow>,
        entry: Option<LoginEntry>,
    ) -> Result<AuthOutcome, IdmError> {
        let input = login_input("alice");
        match entry {
            None => flow.service.login(input).await,
            Some(entry) => flow.service.login_with(input, |_| Some(entry)).await,
        }
    }

    /// 旧密码验过了、会话正在建(卡在外键要的账号行锁上)时改密码:改密码返回之后,那个会话不能再用。
    #[sqlx::test(migrations = false)]
    async fn password_change_catches_a_login_in_flight(pool: PgPool) -> sqlx::Result<()> {
        let flow = flow_on(&pool).await;
        let alice = flow.account("alice").await;
        flow.join(DEFAULT_TENANT_ID, alice, &[]).await;
        for entry in PASSWORD_LOGINS {
            let login = login_through(Arc::clone(&flow), entry);
            let hold_account = "select 1 from users where id = $1 for update";
            let (mut blocker, login) = start_behind(&pool, hold_account, alice, login).await;
            let spare = pool.acquire().await?;
            let changing = Arc::clone(&flow);
            let change = queue_second(&mut blocker, spare, async move {
                let input = ChangePasswordInput {
                    current_password: PASSWORD.to_owned(),
                    new_password: "changed-password".to_owned(),
                };
                changing.service.change_password(alice, input).await
            })
            .await;
            blocker.rollback().await?;
            login.await.unwrap().unwrap();
            change.await.unwrap().unwrap();

            let sessions = stored_sessions(&pool, alice).await;
            assert!(!sessions.is_empty());
            assert!(
                sessions.iter().all(|session| session.revoked),
                "{entry:?}: 旧密码登录的会话活过了改密码: {sessions:?}"
            );
            let reset = flow.users.update_password(alice, PASSWORD_HASH).await;
            reset.unwrap();
        }
        Ok(())
    }

    /// 旧密码刚验过,改密码抢先一步、还没提交:登录等它。提交了 → 按密码错处理,什么都不留;回滚了 → 照常登录。
    #[sqlx::test(migrations = false)]
    async fn login_waits_for_a_password_change_in_flight(pool: PgPool) -> sqlx::Result<()> {
        let flow = flow_on(&pool).await;
        let alice = flow.account("alice").await;
        flow.join(DEFAULT_TENANT_ID, alice, &[]).await;
        let change = "update user_password set password_hash = 'fake$changed' where user_id = $1";
        for entry in PASSWORD_LOGINS {
            let login = login_through(Arc::clone(&flow), entry);
            let (password_change, login) = start_behind(&pool, change, alice, login).await;
            password_change.commit().await?;
            assert_fails!(
                login.await.unwrap(),
                IdmError::InvalidCredentials(CredentialFailure::BadPassword)
            );
            assert!(stored_sessions(&pool, alice).await.is_empty(), "{entry:?}");
            assert_eq!(flow.last_used_at(DEFAULT_TENANT_ID, alice).await, None);
            let reset = flow.users.update_password(alice, PASSWORD_HASH).await;
            reset.unwrap();
        }
        for (entry, count) in PASSWORD_LOGINS.into_iter().zip(1..) {
            let login = login_through(Arc::clone(&flow), entry);
            let (password_change, login) = start_behind(&pool, change, alice, login).await;
            password_change.rollback().await?;
            login.await.unwrap().unwrap();
            assert_eq!(
                stored_sessions(&pool, alice).await.len(),
                count,
                "{entry:?}"
            );
        }
        Ok(())
    }
}
