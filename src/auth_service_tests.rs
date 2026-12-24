//! [`AuthService`] 的单元测试。`auth_service.rs` 用 `#[path]` 把本文件挂成它的 `mod tests`
//! (测试占了原文件的大半;这样 `auth_service.rs` 仍是单文件的叶子模块)。

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use std::time::Duration as StdDuration;

use async_trait::async_trait;
use time::{Duration, OffsetDateTime};
// 「Qualify calls to top-level functions with a module name」例外:模块名 `time` 和 time crate 撞名。
use tokio::time::sleep;
use uuid::Uuid;

use super::{AuthService, AuthServiceBuilder};
use crate::auth_outcome::AuthOutcome;
use crate::auth_user::AuthUser;
use crate::clock::Clock;
use crate::hs256_tokens::Hs256Tokens;
use crate::idm_error::{CredentialFailure, IdmError};
use crate::input::{ChangePasswordInput, LoginInput, RegisterInput, UpdateMeInput};
use crate::login_candidates::LoginEntry;
use crate::password_hasher::{FakeHasher, PasswordHasher};
use crate::repo::{
    AccountSecurity, InMemoryMemberRepo, InMemoryOutboxRepo, InMemoryRoleRepo, InMemorySessionRepo,
    InMemoryTenantRepo, InMemoryUserRepo, ListPage, ListResult, MemberRepo, NewPhoneUser, NewRole,
    NewTenant, NewUser, OutboxRepo, PasswordOrigin, RoleGrant, RoleRepo, Session, SessionRepo,
    SortDirection, TenantRepo, User, UserListFilter, UserListRow, UserRepo, UserSortBy,
    UserWithHash,
};
use crate::tenant::{DEFAULT_TENANT_ID, MemberKey, MemberStatus, RoleScope, TenantStatus};
use crate::token::{TokenClaims, TokenSigner, TokenVerifier};

/// 测试里的内存装配:四个仓储都经 `Arc` 转发实现注入(测试还要直接读写这几个仓储)。
type MemoryAuthService = AuthService<
    Arc<InMemoryUserRepo>,
    Arc<InMemorySessionRepo>,
    Arc<InMemoryRoleRepo>,
    Arc<InMemoryMemberRepo>,
>;
type MemoryAuthServiceBuilder = AuthServiceBuilder<
    Arc<InMemoryUserRepo>,
    Arc<InMemorySessionRepo>,
    Arc<InMemoryRoleRepo>,
    Arc<InMemoryMemberRepo>,
>;

/// 不授任何注册角色(`signup_roles` 收任意 `Into<String>` 的迭代器,空集合要在声明上写明元素类型)。
const NO_SIGNUP_ROLES: [&str; 0] = [];

/// 成员键(测试里写短一点)。
fn key(tenant_id: Uuid, user_id: Uuid) -> MemberKey {
    MemberKey { tenant_id, user_id }
}

fn register_input(username: &str) -> RegisterInput {
    RegisterInput {
        username: username.to_owned(),
        password: "password123".to_owned(),
        ..RegisterInput::default()
    }
}

fn login_input(identifier: &str, password: &str) -> LoginInput {
    LoginInput {
        identifier: identifier.to_owned(),
        password: password.to_owned(),
        ..LoginInput::default()
    }
}

/// 各自独立存储的内存装配,注册不授租户角色(配了不存在的角色会响亮失败)。
fn isolated_service()
-> AuthService<InMemoryUserRepo, InMemorySessionRepo, InMemoryRoleRepo, InMemoryMemberRepo> {
    AuthService::builder(
        InMemoryUserRepo::new(),
        InMemorySessionRepo::new(),
        InMemoryRoleRepo::new(),
        InMemoryMemberRepo::new(),
    )
    .hs256_secret("secret")
    .unwrap()
    .hasher(FakeHasher)
    .signup_roles(NO_SIGNUP_ROLES)
    .build()
}

/// 签验端口无默认:builder 未设就 build → panic(装配错误启动期即暴露,不会静默跑出无法验签的服务)。
#[test]
#[should_panic(expected = "hs256_secret")]
fn builder_without_token_ports_panics() {
    let _service = AuthService::builder(
        InMemoryUserRepo::new(),
        InMemorySessionRepo::new(),
        InMemoryRoleRepo::new(),
        InMemoryMemberRepo::new(),
    )
    .build();
}

/// 空密钥在装配时就报错(`hs256_secret` 返回 `Err`),不会建出一个 token 谁都能伪造的服务。
#[test]
fn builder_rejects_an_empty_hs256_secret() {
    let builder = AuthService::builder(
        InMemoryUserRepo::new(),
        InMemorySessionRepo::new(),
        InMemoryRoleRepo::new(),
        InMemoryMemberRepo::new(),
    );
    assert!(matches!(
        builder.hs256_secret(""),
        Err(IdmError::Internal(_))
    ));
}

/// 下游运行时二选一实现时的实例化方式。
type DynAuthService =
    AuthService<Arc<dyn UserRepo>, Arc<dyn SessionRepo>, Arc<dyn RoleRepo>, Arc<dyn MemberRepo>>;

/// 下游可以用 `Arc<dyn …>` 实例化,运行时二选一实现(`Arc<T>` 转发实现的用途)。
#[tokio::test]
async fn service_accepts_trait_objects_for_runtime_choice() {
    let users = InMemoryUserRepo::new();
    let sessions: Arc<dyn SessionRepo> = Arc::new(InMemorySessionRepo::new_shared_with(&users));
    let roles: Arc<dyn RoleRepo> = Arc::new(InMemoryRoleRepo::new_shared_with(&users));
    let members: Arc<dyn MemberRepo> = Arc::new(InMemoryMemberRepo::new_shared_with(&users));
    let users: Arc<dyn UserRepo> = Arc::new(users);
    let tokens: Arc<Hs256Tokens> = Arc::new(Hs256Tokens::try_new("secret").unwrap());
    let service: DynAuthService = AuthService::builder(users, sessions, roles, members)
        .signer(Arc::clone(&tokens))
        .verifier(tokens)
        .hasher(Arc::new(FakeHasher))
        .signup_roles(NO_SIGNUP_ROLES)
        .build();
    let outcome = service
        .register(register_input("alice"), None)
        .await
        .unwrap();
    let who = service.authenticate_token(&outcome.access_token).unwrap();
    assert_eq!(who.username, "alice");
}

/// 可变测试时钟:证明注入的 `Clock` 真的驱动会话过期(Clock 端口的存在理由)。
struct TestClock(Mutex<OffsetDateTime>);

impl Clock for TestClock {
    fn now(&self) -> OffsetDateTime {
        *self.0.lock().unwrap()
    }
}

/// 注入固定时钟 → 会话过期由它**确定性**控制:未过期可 refresh,把时钟推过 refresh 有效期后同一
/// refresh → 401。不 sleep 真实时间也能测过期 / 轮换(refresh 只比对注入时钟的 `now` 与 `expires_at`)。
#[tokio::test]
async fn injected_clock_drives_session_expiry() {
    let start = OffsetDateTime::UNIX_EPOCH + Duration::days(20_000); // 固定,与真实时钟无关
    let clock = Arc::new(TestClock(Mutex::new(start)));
    let service = AuthService::builder(
        InMemoryUserRepo::new(),
        InMemorySessionRepo::new(),
        InMemoryRoleRepo::new(),
        InMemoryMemberRepo::new(),
    )
    .hs256_secret("secret")
    .unwrap()
    .hasher(FakeHasher)
    .signup_roles(NO_SIGNUP_ROLES)
    .clock(Arc::clone(&clock))
    .refresh_ttl(Duration::seconds(100))
    .build();

    // 用户 A:start 注册(会话 expires = start + 100),start 刷新 → 活跃。
    let alice = service
        .register(register_input("alice"), None)
        .await
        .unwrap();
    assert!(
        service.refresh(&alice.refresh_token).await.is_ok(),
        "未过期会话应可 refresh"
    );

    // 用户 B:start 注册,把时钟推到有效期之后 → 会话过期 → 同一 refresh 报 401。
    let bob = service.register(register_input("bob"), None).await.unwrap();
    *clock.0.lock().unwrap() = start + Duration::seconds(101);
    assert!(
        matches!(
            service.refresh(&bob.refresh_token).await,
            Err(IdmError::Unauthorized)
        ),
        "时钟越过 refresh 有效期后会话应过期 → 401"
    );
}

/// 独占所有权的运行时选择(`Box<dyn …>`)时的实例化方式。
type BoxedAuthService =
    AuthService<Box<dyn UserRepo>, Box<dyn SessionRepo>, Box<dyn RoleRepo>, Box<dyn MemberRepo>>;

/// 独占所有权的运行时选择:四个仓储和哈希 / 签发 / 验证 / 时钟端口全填 `Box<dyn …>`
/// (`Box<T>` 转发实现的用途)。注册 + 登录(对 / 错密码)走哈希端口两个方法,验 access token 走签验端口,
/// 推进时钟后 refresh 失效证明 `Box<dyn Clock>` 把 `now` 转发到了内层时钟。
#[tokio::test]
async fn service_accepts_boxed_trait_objects_for_every_port() {
    let users = InMemoryUserRepo::new();
    let sessions: Box<dyn SessionRepo> = Box::new(InMemorySessionRepo::new_shared_with(&users));
    let roles: Box<dyn RoleRepo> = Box::new(InMemoryRoleRepo::new_shared_with(&users));
    let members: Box<dyn MemberRepo> = Box::new(InMemoryMemberRepo::new_shared_with(&users));
    let users: Box<dyn UserRepo> = Box::new(users);
    let tokens = Hs256Tokens::try_new("secret").unwrap();
    let signer: Box<dyn TokenSigner> = Box::new(tokens.clone());
    let verifier: Box<dyn TokenVerifier> = Box::new(tokens);
    let hasher: Box<dyn PasswordHasher> = Box::new(FakeHasher);
    // 起点取真实时间:Hs256Tokens 验 exp 用的是系统时钟,固定在过去会让 access token 一签出就过期。
    let start = OffsetDateTime::now_utc();
    let test_clock = Arc::new(TestClock(Mutex::new(start)));
    let clock: Box<dyn Clock> = Box::new(Arc::clone(&test_clock));
    let service: BoxedAuthService = AuthService::builder(users, sessions, roles, members)
        .signer(signer)
        .verifier(verifier)
        .hasher(hasher)
        .clock(clock)
        .refresh_ttl(Duration::seconds(100))
        .signup_roles(NO_SIGNUP_ROLES)
        .build();

    let registered = service
        .register(register_input("alice"), None)
        .await
        .unwrap();
    let who = service
        .authenticate_token(&registered.access_token)
        .unwrap();
    assert_eq!(who.username, "alice", "签验端口经 Box 转发后应能验回本人");
    let logged_in = service
        .login(login_input("alice", "password123"))
        .await
        .unwrap();
    assert_eq!(logged_in.user.id, registered.user.id);
    let wrong = service.login(login_input("alice", "wrong")).await;
    assert!(
        matches!(
            wrong,
            Err(IdmError::InvalidCredentials(CredentialFailure::BadPassword))
        ),
        "哈希端口经 Box 转发后错密码应被拒: {wrong:?}"
    );

    *test_clock.0.lock().unwrap() = start + Duration::seconds(101);
    assert!(
        matches!(
            service.refresh(&logged_in.refresh_token).await,
            Err(IdmError::Unauthorized)
        ),
        "Box<dyn Clock> 应把 now 转发给内层时钟:推过 refresh 有效期后会话应过期"
    );
}

/// 改密 / 注销的密码确认错 = 凭据错(`InvalidCredentials(BadPassword)`),不是 `Unauthorized`:
/// 消费方据此把「密码不对」和「会话失效」分成两个机器码。
#[tokio::test]
async fn wrong_password_on_change_password_and_delete_me_is_invalid_credentials() {
    let service = isolated_service();
    let alice = service
        .register(register_input("alice"), None)
        .await
        .unwrap();

    let changed = service
        .change_password(
            alice.user.id,
            ChangePasswordInput {
                current_password: "wrong".to_owned(),
                new_password: "newpass456".to_owned(),
            },
        )
        .await;
    assert!(
        matches!(
            changed,
            Err(IdmError::InvalidCredentials(CredentialFailure::BadPassword))
        ),
        "改密旧密码错应为 InvalidCredentials(BadPassword): {changed:?}"
    );

    let deleted = service
        .delete_me(alice.user.id, "wrong".to_owned(), None)
        .await;
    assert!(
        matches!(
            deleted,
            Err(IdmError::InvalidCredentials(CredentialFailure::BadPassword))
        ),
        "注销密码错应为 InvalidCredentials(BadPassword): {deleted:?}"
    );
}

#[tokio::test]
async fn login_reports_distinct_failure_reasons() {
    let service = isolated_service();
    service
        .register(register_input("alice"), None)
        .await
        .unwrap();

    let unknown = service.login(login_input("ghost", "password123")).await;
    assert!(
        matches!(
            unknown,
            Err(IdmError::InvalidCredentials(CredentialFailure::UnknownUser))
        ),
        "查无此人应为 UnknownUser: {unknown:?}"
    );

    let bad = service.login(login_input("alice", "wrong")).await;
    assert!(
        matches!(
            bad,
            Err(IdmError::InvalidCredentials(CredentialFailure::BadPassword))
        ),
        "密码不匹配应为 BadPassword: {bad:?}"
    );
}

/// `AuthOutcome` 的 `Debug` 不带 token 明文(日志 / panic 输出安全)。
#[tokio::test]
async fn auth_outcome_debug_redacts_tokens() {
    let service = isolated_service();
    let outcome = service
        .register(register_input("alice"), None)
        .await
        .unwrap();
    let printed = format!("{outcome:?}");
    assert!(
        !printed.contains(&outcome.access_token),
        "access token 泄露: {printed}"
    );
    assert!(
        !printed.contains(&outcome.refresh_token),
        "refresh token 泄露: {printed}"
    );
    assert!(printed.contains("alice"), "非敏感字段照常打印: {printed}");
}

#[tokio::test]
async fn auth_outcome_exposes_rotating_session_id_and_ttls() {
    let service = isolated_service();
    let registered = service
        .register(register_input("alice"), None)
        .await
        .unwrap();
    assert!(!registered.session_id.is_nil(), "注册应带非空 session_id");
    assert_eq!(
        registered.access_max_age,
        Duration::minutes(15),
        "默认 access 有效期"
    );
    assert_eq!(
        registered.refresh_max_age,
        Duration::days(7),
        "默认 refresh 有效期"
    );

    // 刷新轮换 → 新会话,session_id 必不同。
    let refreshed = service.refresh(&registered.refresh_token).await.unwrap();
    assert_ne!(
        registered.session_id, refreshed.session_id,
        "refresh 轮换后应是新的 session_id"
    );
}

#[tokio::test]
async fn logout_returns_revoked_session_id_then_none() {
    let service = isolated_service();
    let registered = service
        .register(register_input("alice"), None)
        .await
        .unwrap();
    let revoked = service.logout(&registered.refresh_token).await.unwrap();
    assert!(
        matches!(revoked, Some(ref session) if session.id == registered.session_id),
        "登出应返回被撤会话,且 id 匹配"
    );

    // 幂等:同一 token 再登出 → 无活跃会话 → None。
    assert!(
        service
            .logout(&registered.refresh_token)
            .await
            .unwrap()
            .is_none()
    );
}

// ── 多租户:登录选租户 / 切换 / refresh 沿用租户 / 注册加入默认租户 ──

/// 模拟并发窗口:`find_active` 返回的是"别人撤销之前"读到的快照 —— 两个请求都先查到活跃会话、再去撤。
/// 撤销闸(条件更新)得让后到的那个撤到 0 行 → `Unauthorized`,不再签第二个会话。
struct StaleReadSessions {
    inner: InMemorySessionRepo,
    seen: Mutex<HashMap<String, Session>>,
    stale_hits: AtomicUsize,
    created: AtomicUsize,
}

#[async_trait]
impl SessionRepo for StaleReadSessions {
    async fn create(
        &self,
        user_id: Uuid,
        tenant_id: Option<Uuid>,
        token_hash: &str,
        expires_at: OffsetDateTime,
        by: Option<&str>,
    ) -> Result<Session, IdmError> {
        self.created.fetch_add(1, Ordering::SeqCst);
        self.inner
            .create(user_id, tenant_id, token_hash, expires_at, by)
            .await
    }

    async fn find_active(
        &self,
        token_hash: &str,
        now: OffsetDateTime,
    ) -> Result<Option<Session>, IdmError> {
        if let Some(session) = self.inner.find_active(token_hash, now).await? {
            self.seen
                .lock()
                .unwrap()
                .insert(token_hash.to_owned(), session.clone());
            return Ok(Some(session));
        }
        let stale: Option<Session> = self.seen.lock().unwrap().get(token_hash).cloned();
        if stale.is_some() {
            self.stale_hits.fetch_add(1, Ordering::SeqCst);
        }
        Ok(stale)
    }

    async fn revoke(&self, session_id: Uuid) -> Result<bool, IdmError> {
        self.inner.revoke(session_id).await
    }

    async fn revoke_all(&self, user_id: Uuid, except: Option<Uuid>) -> Result<(), IdmError> {
        self.inner.revoke_all(user_id, except).await
    }

    async fn revoke_for_member(&self, member: MemberKey) -> Result<(), IdmError> {
        self.inner.revoke_for_member(member).await
    }

    async fn revoke_for_tenant(&self, tenant_id: Uuid) -> Result<(), IdmError> {
        self.inner.revoke_for_tenant(tenant_id).await
    }
}

/// 同一个 refresh token 第二次使用(refresh 或 switch_tenant)→ `Unauthorized`。
/// 顺序重放(普通仓储)和并发窗口(find_active 读到撤销前的快照)两种都要挡住。
#[tokio::test]
async fn reused_refresh_token_cannot_rotate_twice() {
    // ① 顺序重放
    let env = new_env();
    let alice = env.account("alice").await;
    env.members
        .add(key(DEFAULT_TENANT_ID, alice), &[], None)
        .await
        .unwrap();
    let first = env.login("alice").await;
    env.service.refresh(&first.refresh_token).await.unwrap();
    assert!(matches!(
        env.service.refresh(&first.refresh_token).await,
        Err(IdmError::Unauthorized)
    ));
    assert!(matches!(
        env.service
            .switch_tenant(&first.refresh_token, key(DEFAULT_TENANT_ID, alice))
            .await,
        Err(IdmError::Unauthorized)
    ));

    // ② 并发窗口:find_active 仍"看到"已被轮换掉的会话
    let users = InMemoryUserRepo::new();
    let sessions = Arc::new(StaleReadSessions {
        inner: InMemorySessionRepo::new_shared_with(&users),
        seen: Mutex::default(),
        stale_hits: AtomicUsize::new(0),
        created: AtomicUsize::new(0),
    });
    let roles = InMemoryRoleRepo::new_shared_with(&users);
    let members = InMemoryMemberRepo::new_shared_with(&users);
    let service = AuthService::builder(users, Arc::clone(&sessions), roles, members)
        .hs256_secret("secret")
        .unwrap()
        .hasher(FakeHasher)
        .signup_roles(NO_SIGNUP_ROLES)
        .build();
    let registered = service.register(register_input("bob"), None).await.unwrap();
    assert_eq!(registered.tenant_id, Some(DEFAULT_TENANT_ID));
    service.refresh(&registered.refresh_token).await.unwrap();
    assert_eq!(sessions.created.load(Ordering::SeqCst), 2);

    assert!(matches!(
        service.refresh(&registered.refresh_token).await,
        Err(IdmError::Unauthorized)
    ));
    assert!(matches!(
        service
            .switch_tenant(
                &registered.refresh_token,
                key(DEFAULT_TENANT_ID, registered.user.id)
            )
            .await,
        Err(IdmError::Unauthorized)
    ));
    assert_eq!(
        sessions.stale_hits.load(Ordering::SeqCst),
        2,
        "两次重放都确实走进了并发窗口(find_active 读到旧快照)"
    );
    assert_eq!(
        sessions.created.load(Ordering::SeqCst),
        2,
        "重放没有分出新会话"
    );
    // 被并发抢先撤掉的会话登出 → None(没撤到就不报告撤了)
    assert!(
        service
            .logout(&registered.refresh_token)
            .await
            .unwrap()
            .is_none()
    );
}

/// 一套共享存储的内存仓储 + 接好成员仓储的 AuthService(租户模式)。
struct Env {
    service: MemoryAuthService,
    users: Arc<InMemoryUserRepo>,
    roles: Arc<InMemoryRoleRepo>,
    tenants: InMemoryTenantRepo,
    members: Arc<InMemoryMemberRepo>,
}

fn new_env_with(
    configure: impl FnOnce(MemoryAuthServiceBuilder) -> MemoryAuthServiceBuilder,
) -> Env {
    let users = InMemoryUserRepo::new();
    let roles = Arc::new(InMemoryRoleRepo::new_shared_with(&users));
    let tenants = InMemoryTenantRepo::new_shared_with(&users);
    let members = Arc::new(InMemoryMemberRepo::new_shared_with(&users));
    let sessions = Arc::new(InMemorySessionRepo::new_shared_with(&users));
    let users = Arc::new(users);
    let builder = AuthService::builder(
        Arc::clone(&users),
        sessions,
        Arc::clone(&roles),
        Arc::clone(&members),
    )
    .hs256_secret("secret")
    .unwrap()
    .hasher(FakeHasher);
    Env {
        service: configure(builder).build(),
        users,
        roles,
        tenants,
        members,
    }
}

fn new_env() -> Env {
    new_env_with(|builder| builder)
}

impl Env {
    /// 直接经仓储建账号(不走 register → 不自动加入任何租户)。hash 按 FakeHasher 的格式写。
    async fn account(&self, name: &str) -> Uuid {
        let new_user = NewUser {
            username: name,
            password_hash: "fake$password123",
            ..NewUser::default()
        };
        self.users.create(new_user, None).await.unwrap().id
    }

    async fn tenant_role(&self, name: &str) -> Uuid {
        self.role(name, RoleScope::Tenant).await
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

    async fn login(&self, name: &str) -> AuthOutcome {
        self.service
            .login(login_input(name, "password123"))
            .await
            .unwrap_or_else(|e| panic!("login {name} 失败: {e:?}"))
    }

    /// access token 验出来的身份(tenant claim 以 token 为准,不只看 AuthOutcome)。
    fn claims(&self, outcome: &AuthOutcome) -> AuthUser {
        self.service
            .authenticate_token(&outcome.access_token)
            .unwrap()
    }
}

#[tokio::test]
async fn login_picks_last_used_tenant() {
    let env = new_env();
    let admin = env.tenant_role("admin").await;
    let user = env.tenant_role("user").await;
    let alice = env.account("alice").await;
    let acme = env.tenant("acme").await;
    env.members
        .add(key(DEFAULT_TENANT_ID, alice), &[user], None)
        .await
        .unwrap();
    env.members
        .add(key(acme, alice), &[admin], None)
        .await
        .unwrap();

    // 只有 acme 用过 → 进 acme(用过的排在从没用过的前面)
    env.members.touch_last_used(key(acme, alice)).await.unwrap();
    let outcome = env.login("alice").await;
    assert_eq!(outcome.tenant_id, Some(acme));
    assert_eq!(outcome.tenant_roles, vec!["admin".to_owned()]);
    let claims = env.claims(&outcome);
    assert_eq!(claims.tenant_id, Some(acme));
    assert_eq!(claims.tenant_roles, vec!["admin".to_owned()]);

    // 之后用过默认租户 → 下次登录进默认租户
    sleep(StdDuration::from_millis(20)).await;
    env.members
        .touch_last_used(key(DEFAULT_TENANT_ID, alice))
        .await
        .unwrap();
    let outcome = env.login("alice").await;
    assert_eq!(env.claims(&outcome).tenant_id, Some(DEFAULT_TENANT_ID));
    assert_eq!(env.claims(&outcome).tenant_roles, vec!["user".to_owned()]);

    // 登录本身记 last_used_at:进入的租户排到最前
    let memberships = env.service.my_tenants(alice).await.unwrap();
    assert_eq!(memberships[0].tenant.id, DEFAULT_TENANT_ID);
    assert!(memberships[0].last_used_at.is_some());

    // 停用的成员关系不算:默认租户里被停用 → 登录进 acme
    env.members
        .set_status(key(DEFAULT_TENANT_ID, alice), MemberStatus::Inactive, None)
        .await
        .unwrap();
    assert_eq!(env.claims(&env.login("alice").await).tenant_id, Some(acme));
}

/// `login_with`:验密后把平台角色 + 有效成员关系(最近用过的在前)交给消费方挑进哪里 ——
/// 挑中的租户 → 进它(并记 last_used_at);`Platform` → 平台上下文;`None` → `Forbidden` 且不建会话;
/// 挑了不在候选里的租户 → `Forbidden`;密码错照旧 `InvalidCredentials`,挑选函数不被调用。
#[tokio::test]
async fn login_with_lets_caller_choose_entry() {
    let env = new_env();
    let admin = env.tenant_role("admin").await;
    let user = env.tenant_role("user").await;
    let alice = env.account("alice").await;
    let acme = env.tenant("acme").await;
    env.members
        .add(key(DEFAULT_TENANT_ID, alice), &[user], None)
        .await
        .unwrap();
    env.members
        .add(key(acme, alice), &[admin], None)
        .await
        .unwrap();
    // 最近用过的是默认租户
    env.members.touch_last_used(key(acme, alice)).await.unwrap();
    sleep(StdDuration::from_millis(20)).await;
    env.members
        .touch_last_used(key(DEFAULT_TENANT_ID, alice))
        .await
        .unwrap();
    let input = || login_input("alice", "password123");

    // 挑「租户角色里有 admin」的第一个 → acme(跳过最近用过的默认租户)
    let outcome = env
        .service
        .login_with(input(), |candidates| {
            assert_eq!(candidates.user_id, alice);
            assert!(candidates.platform_roles.is_empty());
            let tenant_ids: Vec<Uuid> = candidates
                .memberships
                .iter()
                .map(|membership| membership.tenant.id)
                .collect();
            assert_eq!(tenant_ids, vec![DEFAULT_TENANT_ID, acme], "最近用过的在前");
            candidates
                .memberships
                .iter()
                .find(|membership| membership.roles.iter().any(|role| role == "admin"))
                .map(|membership| LoginEntry::Tenant(membership.tenant.id))
        })
        .await
        .unwrap();
    assert_eq!(outcome.tenant_id, Some(acme));
    assert_eq!(env.claims(&outcome).tenant_roles, vec!["admin".to_owned()]);
    // 进入即记 last_used_at:acme 排到最前,普通登录下次也进它
    assert_eq!(
        env.service.my_tenants(alice).await.unwrap()[0].tenant.id,
        acme
    );

    // 平台上下文
    let outcome = env
        .service
        .login_with(input(), |_| Some(LoginEntry::Platform))
        .await
        .unwrap();
    assert_eq!(outcome.tenant_id, None);
    assert!(env.claims(&outcome).tenant_roles.is_empty());

    // 拒绝 → Forbidden;挑了不在候选里的租户 → Forbidden
    let last_used_before = env.service.my_tenants(alice).await.unwrap()[0].last_used_at;
    assert!(matches!(
        env.service.login_with(input(), |_| None).await,
        Err(IdmError::Forbidden)
    ));
    assert!(matches!(
        env.service
            .login_with(input(), |_| Some(LoginEntry::Tenant(Uuid::now_v7())))
            .await,
        Err(IdmError::Forbidden)
    ));
    assert_eq!(
        env.service.my_tenants(alice).await.unwrap()[0].last_used_at,
        last_used_before,
        "被拒不记 last_used_at"
    );

    // 密码错:挑选函数不被调用
    let bad = env
        .service
        .login_with(login_input("alice", "wrong"), |_| {
            panic!("密码错不该走到挑选")
        })
        .await;
    assert!(matches!(
        bad,
        Err(IdmError::InvalidCredentials(CredentialFailure::BadPassword))
    ));
}

#[tokio::test]
async fn login_without_membership_has_no_tenant() {
    let env = new_env();
    let bob = env.account("bob").await;
    let superadmin = env.role("superadmin", RoleScope::Platform).await;
    let grant = RoleGrant {
        user_id: bob,
        role_id: superadmin,
    };
    env.roles.grant(grant, None).await.unwrap();

    let outcome = env.login("bob").await;
    assert_eq!(outcome.tenant_id, None);
    assert!(outcome.tenant_roles.is_empty());
    let claims = env.claims(&outcome);
    assert_eq!(claims.tenant_id, None);
    assert!(claims.tenant_roles.is_empty());
    assert_eq!(claims.roles, vec!["superadmin".to_owned()]); // 平台角色照常
    assert!(env.service.my_tenants(bob).await.unwrap().is_empty());

    // 唯一的租户被停用 → 同样是平台上下文
    let acme = env.tenant("acme").await;
    env.members.add(key(acme, bob), &[], None).await.unwrap();
    env.tenants
        .set_status(acme, TenantStatus::Suspended, None)
        .await
        .unwrap();
    assert_eq!(env.claims(&env.login("bob").await).tenant_id, None);
}

#[tokio::test]
async fn switch_tenant_reissues_with_new_tenant_roles() {
    let env = new_env();
    let admin = env.tenant_role("admin").await;
    let user = env.tenant_role("user").await;
    let alice = env.account("alice").await;
    let acme = env.tenant("acme").await;
    env.members
        .add(key(DEFAULT_TENANT_ID, alice), &[user], None)
        .await
        .unwrap();
    env.members
        .add(key(acme, alice), &[admin], None)
        .await
        .unwrap();

    // 都没用过 → 按租户 id 取第一个 = 默认租户
    let first = env.login("alice").await;
    assert_eq!(first.tenant_id, Some(DEFAULT_TENANT_ID));

    let switched = env
        .service
        .switch_tenant(&first.refresh_token, key(acme, alice))
        .await
        .unwrap_or_else(|e| panic!("switch 失败: {e:?}"));
    assert_ne!(switched.session_id, first.session_id);
    assert_eq!(switched.tenant_id, Some(acme));
    assert_eq!(switched.tenant_roles, vec!["admin".to_owned()]);
    let claims = env.claims(&switched);
    assert_eq!(claims.tenant_id, Some(acme));
    assert_eq!(claims.tenant_roles, vec!["admin".to_owned()]);

    // 旧会话已吊销
    assert!(matches!(
        env.service.refresh(&first.refresh_token).await,
        Err(IdmError::Unauthorized)
    ));
    // 新会话 refresh 留在 acme
    let refreshed = env.service.refresh(&switched.refresh_token).await.unwrap();
    assert_eq!(env.claims(&refreshed).tenant_id, Some(acme));
    // 切换记了 last_used_at → 下次登录直接进 acme
    let membership = env.members.get(key(acme, alice)).await.unwrap().unwrap();
    assert!(membership.last_used_at.is_some());
    assert_eq!(env.claims(&env.login("alice").await).tenant_id, Some(acme));
}

#[tokio::test]
async fn switch_to_non_member_tenant_is_forbidden() {
    let env = new_env();
    let alice = env.account("alice").await;
    let superadmin = env.role("superadmin", RoleScope::Platform).await;
    // 平台管理员也不能切进非成员租户
    let grant = RoleGrant {
        user_id: alice,
        role_id: superadmin,
    };
    env.roles.grant(grant, None).await.unwrap();
    env.members
        .add(key(DEFAULT_TENANT_ID, alice), &[], None)
        .await
        .unwrap();
    let other = env.tenant("other").await;
    let suspended = env.tenant("susp").await;
    env.members
        .add(key(suspended, alice), &[], None)
        .await
        .unwrap();
    env.tenants
        .set_status(suspended, TenantStatus::Suspended, None)
        .await
        .unwrap();
    let inactive = env.tenant("inact").await;
    env.members
        .add(key(inactive, alice), &[], None)
        .await
        .unwrap();
    env.members
        .set_status(key(inactive, alice), MemberStatus::Inactive, None)
        .await
        .unwrap();

    let outcome = env.login("alice").await;
    assert_eq!(outcome.tenant_id, Some(DEFAULT_TENANT_ID));
    for tenant_id in [other, suspended, inactive, Uuid::now_v7()] {
        assert!(
            matches!(
                env.service
                    .switch_tenant(&outcome.refresh_token, key(tenant_id, alice))
                    .await,
                Err(IdmError::Forbidden)
            ),
            "切到 {tenant_id} 应 Forbidden"
        );
    }
    // 被拒不动原会话:还能 refresh,仍在默认租户
    let refreshed = env.service.refresh(&outcome.refresh_token).await.unwrap();
    assert_eq!(env.claims(&refreshed).tenant_id, Some(DEFAULT_TENANT_ID));
    // 无效 refresh → Unauthorized(不是 Forbidden)
    assert!(matches!(
        env.service
            .switch_tenant("garbage", key(DEFAULT_TENANT_ID, alice))
            .await,
        Err(IdmError::Unauthorized)
    ));
}

/// refresh 会话属于 A、调用方身份是 B → `Unauthorized`,A 的会话不动(不吊销、不记 last_used_at)。
#[tokio::test]
async fn switch_tenant_with_another_users_session_is_unauthorized() {
    let env = new_env();
    let user = env.tenant_role("user").await;
    let alice = env.account("alice").await;
    let bob = env.account("bob").await;
    let acme = env.tenant("acme").await;
    for who in [alice, bob] {
        env.members
            .add(key(DEFAULT_TENANT_ID, who), &[user], None)
            .await
            .unwrap();
        env.members
            .add(key(acme, who), &[user], None)
            .await
            .unwrap();
    }
    let alice_login = env.login("alice").await;
    assert!(matches!(
        env.service
            .switch_tenant(&alice_login.refresh_token, key(acme, bob))
            .await,
        Err(IdmError::Unauthorized)
    ));
    let membership = env.members.get(key(acme, alice)).await.unwrap().unwrap();
    assert!(membership.last_used_at.is_none());
    let refreshed = env
        .service
        .refresh(&alice_login.refresh_token)
        .await
        .unwrap();
    assert_eq!(env.claims(&refreshed).tenant_id, Some(DEFAULT_TENANT_ID));
}

#[tokio::test]
async fn refresh_keeps_tenant() {
    let env = new_env();
    let admin = env.tenant_role("admin").await;
    let user = env.tenant_role("user").await;
    let alice = env.account("alice").await;
    let acme = env.tenant("acme").await;
    env.members
        .add(key(DEFAULT_TENANT_ID, alice), &[user], None)
        .await
        .unwrap();
    env.members
        .add(key(acme, alice), &[user], None)
        .await
        .unwrap();
    let first = env.login("alice").await;
    let switched = env
        .service
        .switch_tenant(&first.refresh_token, key(acme, alice))
        .await
        .unwrap();

    // 默认租户后来被"用过"也不影响:refresh 沿用会话上的租户,不重新挑
    sleep(StdDuration::from_millis(20)).await;
    env.members
        .touch_last_used(key(DEFAULT_TENANT_ID, alice))
        .await
        .unwrap();
    // 租户角色重新读:改了角色,refresh 后 token 带新角色
    env.members
        .set_roles(key(acme, alice), &[admin, user], None)
        .await
        .unwrap();
    let refreshed = env.service.refresh(&switched.refresh_token).await.unwrap();
    assert_eq!(refreshed.tenant_id, Some(acme));
    let claims = env.claims(&refreshed);
    assert_eq!(claims.tenant_id, Some(acme));
    assert_eq!(
        claims.tenant_roles,
        vec!["admin".to_owned(), "user".to_owned()]
    );

    // 平台上下文的会话 refresh 后仍是平台上下文
    env.account("bob").await;
    let bob = env.login("bob").await;
    let bob_refreshed = env.service.refresh(&bob.refresh_token).await.unwrap();
    assert_eq!(env.claims(&bob_refreshed).tenant_id, None);
}

#[tokio::test]
async fn refresh_after_member_removed_is_unauthorized() {
    let env = new_env();
    let alice = env.account("alice").await;
    let acme = env.tenant("acme").await;
    // 另有一个有效租户:失败时绝不能悄悄落到它
    env.members
        .add(key(DEFAULT_TENANT_ID, alice), &[], None)
        .await
        .unwrap();
    env.members.add(key(acme, alice), &[], None).await.unwrap();
    env.members.touch_last_used(key(acme, alice)).await.unwrap();
    let outcome = env.login("alice").await;
    assert_eq!(outcome.tenant_id, Some(acme));

    env.members.remove(key(acme, alice), None).await.unwrap();
    assert!(matches!(
        env.service.refresh(&outcome.refresh_token).await,
        Err(IdmError::Unauthorized)
    ));
    // 会话已作废:再试还是 401
    assert!(matches!(
        env.service.refresh(&outcome.refresh_token).await,
        Err(IdmError::Unauthorized)
    ));

    // 成员被停用同理
    let outcome = env.login("alice").await;
    assert_eq!(outcome.tenant_id, Some(DEFAULT_TENANT_ID));
    env.members
        .set_status(key(DEFAULT_TENANT_ID, alice), MemberStatus::Inactive, None)
        .await
        .unwrap();
    assert!(matches!(
        env.service.refresh(&outcome.refresh_token).await,
        Err(IdmError::Unauthorized)
    ));
}

#[tokio::test]
async fn refresh_after_tenant_suspended_is_unauthorized() {
    let env = new_env();
    let alice = env.account("alice").await;
    let acme = env.tenant("acme").await;
    env.members
        .add(key(DEFAULT_TENANT_ID, alice), &[], None)
        .await
        .unwrap();
    env.members.add(key(acme, alice), &[], None).await.unwrap();
    env.members.touch_last_used(key(acme, alice)).await.unwrap();
    let outcome = env.login("alice").await;
    assert_eq!(outcome.tenant_id, Some(acme));

    env.tenants
        .set_status(acme, TenantStatus::Suspended, None)
        .await
        .unwrap();
    assert!(matches!(
        env.service.refresh(&outcome.refresh_token).await,
        Err(IdmError::Unauthorized)
    ));

    // 软删租户同理
    env.tenants
        .set_status(acme, TenantStatus::Active, None)
        .await
        .unwrap();
    let relogin = env.login("alice").await;
    let outcome = env
        .service
        .switch_tenant(&relogin.refresh_token, key(acme, alice))
        .await
        .unwrap();
    env.tenants.soft_delete(acme, None).await.unwrap();
    assert!(matches!(
        env.service.refresh(&outcome.refresh_token).await,
        Err(IdmError::Unauthorized)
    ));
}

#[tokio::test]
async fn register_joins_default_tenant_as_user() {
    let env = new_env();
    env.tenant_role("user").await;
    env.tenant_role("admin").await; // 不在 signup_roles 里,不授
    let outcome = env
        .service
        .register(register_input("alice"), None)
        .await
        .unwrap();
    assert_eq!(outcome.tenant_id, Some(DEFAULT_TENANT_ID));
    assert_eq!(outcome.tenant_roles, vec!["user".to_owned()]);
    let claims = env.claims(&outcome);
    assert_eq!(claims.tenant_id, Some(DEFAULT_TENANT_ID));
    assert_eq!(claims.tenant_roles, vec!["user".to_owned()]);
    assert!(claims.roles.is_empty()); // 租户角色不进平台角色

    let memberships = env.service.my_tenants(outcome.user.id).await.unwrap();
    assert_eq!(memberships.len(), 1);
    assert_eq!(memberships[0].tenant.id, DEFAULT_TENANT_ID);
    assert_eq!(memberships[0].roles, vec!["user".to_owned()]);

    // 自定义 signup_tenant / signup_roles
    let club_id = Uuid::from_u128(0x77);
    let env = new_env_with(|builder| {
        builder
            .signup_tenant(Some(club_id))
            .signup_roles(["member"])
    });
    let club = NewTenant {
        slug: "club",
        name: "Club",
    };
    env.tenants.upsert_fixed(club_id, club, None).await.unwrap();
    env.tenant_role("member").await;
    let outcome = env
        .service
        .register(register_input("bob"), None)
        .await
        .unwrap();
    assert_eq!(outcome.tenant_id, Some(club_id));
    assert_eq!(outcome.tenant_roles, vec!["member".to_owned()]);
}

#[tokio::test]
async fn register_without_default_tenant_only_creates_account() {
    // 不配注册租户:只建账号,平台上下文
    let env = new_env_with(|builder| builder.signup_tenant(None));
    env.tenant_role("user").await;
    let outcome = env
        .service
        .register(register_input("alice"), None)
        .await
        .unwrap();
    assert_eq!(outcome.tenant_id, None);
    assert!(env.claims(&outcome).tenant_id.is_none());
    assert!(
        env.service
            .my_tenants(outcome.user.id)
            .await
            .unwrap()
            .is_empty()
    );
    let membership = env
        .members
        .get(key(DEFAULT_TENANT_ID, outcome.user.id))
        .await;
    assert!(membership.unwrap().is_none());

    // 默认租户停用:同样只建账号(注册不失败)
    let env = new_env();
    env.tenant_role("user").await;
    env.tenants
        .set_status(DEFAULT_TENANT_ID, TenantStatus::Suspended, None)
        .await
        .unwrap();
    let outcome = env
        .service
        .register(register_input("bob"), None)
        .await
        .unwrap();
    assert_eq!(outcome.tenant_id, None);
    let membership = env
        .members
        .get(key(DEFAULT_TENANT_ID, outcome.user.id))
        .await;
    assert!(membership.unwrap().is_none());
    assert!(env.users.find_by_id(outcome.user.id).await.is_ok());

    // 默认租户已删:同样只建账号
    let env = new_env();
    env.tenant_role("user").await;
    env.tenants
        .soft_delete(DEFAULT_TENANT_ID, None)
        .await
        .unwrap();
    let outcome = env
        .service
        .register(register_input("carol"), None)
        .await
        .unwrap();
    assert_eq!(outcome.tenant_id, None);
}

/// 配置的注册角色不存在 → 注册响亮失败(Internal),**什么都不建**(不留没角色的成员 / 孤儿账号)。
#[tokio::test]
async fn register_with_missing_signup_role_fails_loudly() {
    let env = new_env(); // 默认 signup_roles = ["user"],但目录里没有 user
    let result = env.service.register(register_input("alice"), None).await;
    assert!(matches!(result, Err(IdmError::Internal(_))));
    assert!(
        env.users
            .find_by_identifier("alice")
            .await
            .unwrap()
            .is_none()
    );
}

/// 注册角色只在**租户角色**里找:同名的是平台角色 → 当作不存在(Internal),绝不经注册授出平台角色。
#[tokio::test]
async fn register_never_grants_a_platform_role() {
    let env = new_env_with(|builder| builder.signup_roles(["superadmin"]));
    env.role("superadmin", RoleScope::Platform).await;
    let result = env.service.register(register_input("mallory"), None).await;
    assert!(matches!(result, Err(IdmError::Internal(_))));
    assert!(
        env.users
            .find_by_identifier("mallory")
            .await
            .unwrap()
            .is_none()
    );
}

/// signer 拿到的身份事实带当前租户的 slug / 名称(app 进程据此回答「当前组织」,不查 idm 库);
/// 平台上下文为空。
#[tokio::test]
async fn token_claims_carry_tenant_slug_and_name() {
    /// 记下每次签发拿到的 (tenant_slug, tenant_name)。
    struct Recording {
        tokens: Hs256Tokens,
        seen: Mutex<Vec<(Option<String>, Option<String>)>>,
    }

    impl TokenSigner for Recording {
        fn sign(&self, claims: &TokenClaims) -> Result<String, IdmError> {
            self.seen
                .lock()
                .unwrap()
                .push((claims.tenant_slug.clone(), claims.tenant_name.clone()));
            self.tokens.sign(claims)
        }
    }

    let recording = Arc::new(Recording {
        tokens: Hs256Tokens::try_new("secret").unwrap(),
        seen: Mutex::new(Vec::new()),
    });
    let env = new_env_with(|builder| builder.signer(Arc::clone(&recording)));
    let user = env.tenant_role("user").await;
    let alice = env.account("alice").await;
    env.account("bob").await;
    env.members
        .add(key(DEFAULT_TENANT_ID, alice), &[user], None)
        .await
        .unwrap();
    env.login("alice").await;
    env.login("bob").await; // 不是任何租户的成员 → 平台上下文
    let seen = recording.seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec![
            (Some("default".to_owned()), Some("默认组织".to_owned())),
            (None, None)
        ]
    );
}

// ── 手机号登录 / 注册 / 设初始密码 ──

const PHONE: &str = "+8613800000000";

/// 手机号注册生成的用户名:`u` + 10 位小写字母数字。
fn is_generated_username(username: &str) -> bool {
    username.len() == 11
        && username.starts_with('u')
        && username[1..]
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
}

#[tokio::test]
async fn login_with_unknown_verified_phone_is_not_found() {
    let service = isolated_service();
    let result = service.login_with_verified_phone(PHONE).await;
    assert!(matches!(result, Err(IdmError::NotFound)), "{result:?}");
}

/// 注册:生成用户名、带手机号、像 `register` 一样进注册租户并发 user.created;之后能用手机号登录,
/// 但没有密码,用户名 + 密码登录不了。
#[tokio::test]
async fn register_with_verified_phone_then_log_in_with_it() {
    let env = new_env();
    env.tenant_role("user").await;
    let outbox = InMemoryOutboxRepo::new_shared_with(&env.users);
    let registered = env
        .service
        .register_with_verified_phone(" +8613800000000 ", Some("sms"))
        .await
        .unwrap();
    assert_eq!(
        registered.user.phone.as_deref(),
        Some(PHONE),
        "去掉首尾空白后入库"
    );
    assert!(
        is_generated_username(&registered.user.username),
        "{}",
        registered.user.username
    );
    assert_eq!(registered.tenant_id, Some(DEFAULT_TENANT_ID));
    assert_eq!(registered.tenant_roles, vec!["user".to_owned()]);
    assert_eq!(env.claims(&registered).username, registered.user.username);

    let events = outbox.poll_unpublished(100).await.unwrap();
    let event_types: Vec<&str> = events
        .iter()
        .map(|event| event.event_type.as_str())
        .collect();
    assert_eq!(event_types, vec!["user.created", "tenant.member_added"]);
    assert_eq!(events[0].aggregate_id, registered.user.id);
    assert_eq!(events[0].payload["phone"], PHONE);
    assert_eq!(events[0].payload["username"], registered.user.username);

    let logged_in = env.service.login_with_verified_phone(PHONE).await.unwrap();
    assert_eq!(logged_in.user.id, registered.user.id);
    assert_eq!(logged_in.tenant_id, Some(DEFAULT_TENANT_ID));
    assert_ne!(logged_in.session_id, registered.session_id);

    let by_password = env
        .service
        .login(login_input(&registered.user.username, "password123"))
        .await;
    assert!(
        matches!(by_password, Err(IdmError::InvalidCredentials(_))),
        "没有密码的账号不能用密码登录: {by_password:?}"
    );
}

#[tokio::test]
async fn register_with_verified_phone_without_signup_tenant_only_creates_account() {
    let env = new_env_with(|builder| builder.signup_tenant(None));
    let registered = env
        .service
        .register_with_verified_phone(PHONE, None)
        .await
        .unwrap();
    assert_eq!(registered.tenant_id, None);
    assert!(
        env.service
            .my_tenants(registered.user.id)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn register_with_a_taken_phone_is_conflict() {
    let service = isolated_service();
    let first = service
        .register_with_verified_phone(PHONE, None)
        .await
        .unwrap();
    let second = service.register_with_verified_phone(PHONE, None).await;
    assert!(matches!(second, Err(IdmError::Conflict(_))), "{second:?}");
    // 第一个账号不受影响
    let logged_in = service.login_with_verified_phone(PHONE).await.unwrap();
    assert_eq!(logged_in.user.id, first.user.id);
}

/// 设了初始密码就能用用户名 + 密码登录;再设(或给本来就有密码的账号设)→ `Conflict`。
#[tokio::test]
async fn set_initial_password_enables_password_login_once() {
    let service = isolated_service();
    let registered = service
        .register_with_verified_phone(PHONE, None)
        .await
        .unwrap();
    service
        .set_initial_password(registered.user.id, "password123".to_owned())
        .await
        .unwrap();
    let logged_in = service
        .login(login_input(&registered.user.username, "password123"))
        .await
        .unwrap();
    assert_eq!(logged_in.user.id, registered.user.id);

    let again = service
        .set_initial_password(registered.user.id, "password456".to_owned())
        .await;
    assert!(matches!(again, Err(IdmError::Conflict(_))), "{again:?}");
    // 密码没被换掉
    assert!(
        service
            .login(login_input(&registered.user.username, "password123"))
            .await
            .is_ok()
    );

    let with_password = service
        .register(register_input("alice"), None)
        .await
        .unwrap();
    let result = service
        .set_initial_password(with_password.user.id, "password456".to_owned())
        .await;
    assert!(matches!(result, Err(IdmError::Conflict(_))), "{result:?}");

    let unknown = service
        .set_initial_password(Uuid::now_v7(), "password456".to_owned())
        .await;
    assert!(matches!(unknown, Err(IdmError::NotFound)), "{unknown:?}");
}

const EMAIL: &str = "alice@example.com";

/// 绑定后能用邮箱登录(大小写、空白不计);填了但没验证的邮箱登录不了。
#[tokio::test]
async fn verified_email_logs_in_only_after_binding() {
    let service = isolated_service();
    let alice = service
        .register(register_input("alice"), None)
        .await
        .unwrap()
        .user;
    let input = UpdateMeInput {
        username: "alice".to_owned(),
        email: Some(EMAIL.to_owned()),
    };
    service.update_me(alice.id, input, None).await.unwrap();
    let unverified = service.login_with_verified_email(EMAIL).await;
    assert!(
        matches!(unverified, Err(IdmError::NotFound)),
        "{unverified:?}"
    );

    let bound = service
        .bind_verified_email(alice.id, " Alice@Example.com ", None)
        .await
        .unwrap();
    assert_eq!(bound.email.as_deref(), Some(EMAIL));
    assert!(bound.email_verified);
    let logged_in = service.login_with_verified_email(EMAIL).await.unwrap();
    assert_eq!(logged_in.user.id, alice.id);

    let bob = service
        .register(register_input("bob"), None)
        .await
        .unwrap()
        .user;
    let taken = service.bind_verified_email(bob.id, EMAIL, None).await;
    assert!(matches!(taken, Err(IdmError::Conflict(_))), "{taken:?}");
    for bad in ["", "alice", "@example.com", "alice@", "a@b@c", "a b@c.d"] {
        let result = service.login_with_verified_email(bad).await;
        assert!(
            matches!(result, Err(IdmError::InvalidInput(_))),
            "{bad:?}: {result:?}"
        );
    }
}

/// 重设密码:旧密码和旧会话都失效,新密码能登录;没有密码的账号(手机号注册的)也能这样设上。
/// 手机号 + 密码:设过密码才行;别人把这个号码起成用户名,两个人各登各的。
#[tokio::test]
async fn phone_logs_in_with_its_password() {
    const PHONE: &str = "+8613800000001";
    let service = isolated_service();
    let owner = service
        .register_with_verified_phone(PHONE, None)
        .await
        .unwrap()
        .user;
    let squatter = service
        .register(register_input("13800000001"), None)
        .await
        .unwrap()
        .user;
    let login = async |password: &str| {
        let input = LoginInput {
            phone: Some(PHONE.to_owned()),
            ..login_input("13800000001", password)
        };
        service.login(input).await.map(|outcome| outcome.user.id)
    };
    assert!(login("owner-pass").await.is_err(), "还没设密码");
    let password = "owner-pass".to_owned();
    service
        .set_initial_password(owner.id, password)
        .await
        .unwrap();
    assert_eq!(login("owner-pass").await.unwrap(), owner.id);
    assert_eq!(login("password123").await.unwrap(), squatter.id);
    assert!(login("wrong-pass").await.is_err());
}

/// 已有账号绑定手机号:之后能用它登录、重设密码(换掉自动生成的,撤销别处的会话);别人占用的绑不了。
#[tokio::test]
async fn bound_phone_logs_in_and_resets_the_password() {
    const PHONE: &str = "+8613800000001";
    let service = isolated_service();
    let input = RegisterInput {
        quick_signup: true,
        ..register_input("quick")
    };
    let first = service.register(input, None).await.unwrap();
    let user_id = first.user.id;
    let bad = service
        .bind_verified_phone(user_id, "13800000001", None)
        .await;
    assert!(matches!(bad, Err(IdmError::InvalidInput(_))), "{bad:?}");
    let bound = service.bind_verified_phone(user_id, PHONE, None).await;
    assert_eq!(bound.unwrap().phone.as_deref(), Some(PHONE));
    let logged_in = service.login_with_verified_phone(PHONE).await.unwrap();
    assert_eq!(logged_in.user.id, user_id);

    let password = "my-own-pass".to_owned();
    let reset = service
        .reset_password_with_verified_phone(PHONE, password)
        .await
        .unwrap();
    assert_eq!(reset.user.id, user_id);
    assert!(service.refresh(&first.refresh_token).await.is_err());
    let security = service.account_security(user_id).await.unwrap();
    assert_eq!(security.password, PasswordOrigin::Chosen);
    let unknown = service
        .reset_password_with_verified_phone("+8613800000002", "my-own-pass".to_owned())
        .await;
    assert!(matches!(unknown, Err(IdmError::NotFound)), "不注册账号");

    let other = service
        .register(register_input("other"), None)
        .await
        .unwrap();
    let taken = service
        .bind_verified_phone(other.user.id, PHONE, None)
        .await;
    assert!(matches!(taken, Err(IdmError::Conflict(_))), "{taken:?}");
}

#[tokio::test]
async fn quick_signup_sets_a_password_without_the_old_one_and_renames() {
    let service = isolated_service();
    let input = RegisterInput {
        quick_signup: true,
        ..register_input("quick")
    };
    let user = service.register(input, None).await.unwrap().user;
    let security = service.account_security(user.id).await.unwrap();
    assert_eq!(security.password, PasswordOrigin::Generated);

    let password = "my-own-pass".to_owned();
    service
        .set_initial_password(user.id, password)
        .await
        .unwrap();
    let again = service
        .set_initial_password(user.id, "another-pass".to_owned())
        .await;
    assert!(matches!(again, Err(IdmError::Conflict(_))), "{again:?}");

    let rename = async |name| service.rename_quick_account(user.id, name, 1, None).await;
    assert_eq!(
        rename("QUICK").await.unwrap().username,
        "quick",
        "没变不算次数"
    );
    assert_eq!(rename(" Easy-Name ").await.unwrap().username, "easy-name");
    let used_up = rename("third").await;
    assert!(matches!(used_up, Err(IdmError::Forbidden)), "{used_up:?}");
}

#[tokio::test]
async fn reset_password_with_verified_email_replaces_password_and_sessions() {
    let service = isolated_service();
    let phone_user = service
        .register_with_verified_phone(PHONE, None)
        .await
        .unwrap();
    let user = &phone_user.user;
    service
        .bind_verified_email(user.id, EMAIL, None)
        .await
        .unwrap();
    for password in ["password123", "password456"] {
        let outcome = service
            .reset_password_with_verified_email(EMAIL, password.to_owned())
            .await
            .unwrap();
        assert_eq!(outcome.user.id, user.id);
        assert!(service.refresh(&outcome.refresh_token).await.is_ok());
    }
    assert!(service.refresh(&phone_user.refresh_token).await.is_err());
    let old = service
        .login(login_input(&user.username, "password123"))
        .await;
    assert!(
        matches!(old, Err(IdmError::InvalidCredentials(_))),
        "{old:?}"
    );
    service
        .login(login_input(EMAIL, "password456"))
        .await
        .unwrap();
}

/// 不是 E.164 的号码:登录和注册都 `InvalidInput`,什么都不建;8 位和 15 位是边界内。
#[tokio::test]
async fn phone_methods_reject_numbers_that_are_not_e164() {
    let service = isolated_service();
    let invalid_phones = [
        "",
        "+",
        "13800000000",
        "8613800000000+",
        "+1234567",
        "+1234567890123456",
        "+86 138 0000 0000",
        "+86-13800000000",
        "+86138abc0000",
        "\u{ff0b}8613800000000",
        "+\u{0661}\u{0662}\u{0663}\u{0664}\u{0665}\u{0666}\u{0667}\u{0668}",
    ];
    for phone in invalid_phones {
        let login = service.login_with_verified_phone(phone).await;
        assert!(
            matches!(login, Err(IdmError::InvalidInput(_))),
            "{phone:?}: {login:?}"
        );
        let register = service.register_with_verified_phone(phone, None).await;
        assert!(
            matches!(register, Err(IdmError::InvalidInput(_))),
            "{phone:?}: {register:?}"
        );
    }
    for phone in ["+12345678", "+123456789012345"] {
        let registered = service
            .register_with_verified_phone(phone, None)
            .await
            .unwrap_or_else(|e| panic!("{phone} 应该合法: {e:?}"));
        assert_eq!(registered.user.phone.as_deref(), Some(phone));
    }
}

/// 生成的用户名撞名就换一个再试;一直撞 → 有限次后 `Internal`(不无限重试)。
#[tokio::test]
async fn register_with_verified_phone_retries_a_taken_username() {
    let service = |conflicts: usize| {
        let users = Arc::new(UsernameCollisions {
            inner: InMemoryUserRepo::new(),
            conflicts_left: AtomicUsize::new(conflicts),
            attempts: AtomicUsize::new(0),
        });
        let service = AuthService::builder(
            Arc::clone(&users),
            InMemorySessionRepo::new(),
            InMemoryRoleRepo::new(),
            InMemoryMemberRepo::new(),
        )
        .hs256_secret("secret")
        .unwrap()
        .hasher(FakeHasher)
        .signup_roles(NO_SIGNUP_ROLES)
        .build();
        (service, users)
    };

    let (retrying, users) = service(2);
    let registered = retrying
        .register_with_verified_phone(PHONE, None)
        .await
        .unwrap();
    assert_eq!(users.attempts.load(Ordering::SeqCst), 3);
    assert!(is_generated_username(&registered.user.username));

    let (exhausted, users) = service(usize::MAX);
    let result = exhausted.register_with_verified_phone(PHONE, None).await;
    assert!(matches!(result, Err(IdmError::Internal(_))), "{result:?}");
    assert_eq!(users.attempts.load(Ordering::SeqCst), 5);
}

/// 前 `conflicts_left` 次手机号建号假装用户名撞了(`Conflict`,手机号并没有被占),其余全部转给内存仓储。
struct UsernameCollisions {
    inner: InMemoryUserRepo,
    conflicts_left: AtomicUsize,
    attempts: AtomicUsize,
}

#[async_trait]
impl UserRepo for UsernameCollisions {
    async fn create(&self, user: NewUser<'_>, by: Option<&str>) -> Result<User, IdmError> {
        self.inner.create(user, by).await
    }

    async fn find_by_identifier(&self, identifier: &str) -> Result<Option<UserWithHash>, IdmError> {
        self.inner.find_by_identifier(identifier).await
    }

    async fn find_by_id(&self, id: Uuid) -> Result<User, IdmError> {
        self.inner.find_by_id(id).await
    }

    async fn find_by_ids(&self, ids: &[Uuid]) -> Result<Vec<User>, IdmError> {
        self.inner.find_by_ids(ids).await
    }

    async fn update(
        &self,
        id: Uuid,
        username: &str,
        email: Option<&str>,
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        self.inner.update(id, username, email, by).await
    }

    async fn soft_delete(&self, id: Uuid, by: Option<&str>) -> Result<(), IdmError> {
        self.inner.soft_delete(id, by).await
    }

    async fn update_password(&self, user_id: Uuid, password_hash: &str) -> Result<(), IdmError> {
        self.inner.update_password(user_id, password_hash).await
    }

    async fn password_hash(&self, user_id: Uuid) -> Result<Option<String>, IdmError> {
        self.inner.password_hash(user_id).await
    }

    async fn list(
        &self,
        filter: &UserListFilter,
        sort_by: UserSortBy,
        direction: SortDirection,
        page: &ListPage,
    ) -> Result<ListResult<UserListRow>, IdmError> {
        self.inner.list(filter, sort_by, direction, page).await
    }

    async fn create_with_roles(
        &self,
        user: NewUser<'_>,
        role_ids: &[Uuid],
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        self.inner.create_with_roles(user, role_ids, by).await
    }

    async fn create_with_membership(
        &self,
        user: NewUser<'_>,
        tenant_id: Uuid,
        role_ids: &[Uuid],
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        self.inner
            .create_with_membership(user, tenant_id, role_ids, by)
            .await
    }

    async fn find_by_phone(&self, phone: &str) -> Result<Option<User>, IdmError> {
        self.inner.find_by_phone(phone).await
    }

    async fn find_by_verified_email(&self, email: &str) -> Result<Option<User>, IdmError> {
        self.inner.find_by_verified_email(email).await
    }

    async fn set_verified_email(
        &self,
        id: Uuid,
        email: &str,
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        self.inner.set_verified_email(id, email, by).await
    }

    async fn set_phone(&self, id: Uuid, phone: &str, by: Option<&str>) -> Result<User, IdmError> {
        self.inner.set_phone(id, phone, by).await
    }

    async fn create_phone_user_with_membership(
        &self,
        user: NewPhoneUser<'_>,
        tenant_id: Option<Uuid>,
        role_ids: &[Uuid],
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        // 每个用例只有一个调用方,先读后减不会和别人交错。
        if self.conflicts_left.load(Ordering::SeqCst) > 0 {
            self.conflicts_left.fetch_sub(1, Ordering::SeqCst);
            return Err(IdmError::Conflict(
                "Username or phone already taken".to_owned(),
            ));
        }
        self.inner
            .create_phone_user_with_membership(user, tenant_id, role_ids, by)
            .await
    }

    async fn set_initial_password(
        &self,
        user_id: Uuid,
        password_hash: &str,
    ) -> Result<(), IdmError> {
        self.inner
            .set_initial_password(user_id, password_hash)
            .await
    }

    async fn account_security(&self, id: Uuid) -> Result<AccountSecurity, IdmError> {
        self.inner.account_security(id).await
    }

    async fn rename_quick_account(
        &self,
        id: Uuid,
        username: &str,
        max_changes: u32,
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        self.inner
            .rename_quick_account(id, username, max_changes, by)
            .await
    }
}
