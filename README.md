# idm

[![Listed on ValtersIT IT Projects](https://www.valtersit.com/it-projects/badge.svg)](https://www.valtersit.com/it-projects/)

自包含的**认证 / 身份(IDM)领域与服务库(零 HTTP)**:`AuthService` + 可替换的仓储 / 密码哈希 / 令牌 / 时钟端口 + 自己的 `IdmError`。
作为库嵌进应用使用,HTTP 边界(路由、DTO、校验、cookie)归消费方。

> 从 **baserust** 脚手架里抽出来的,对应 `simple-idm-slim` ↔ 业务应用的关系(业务应用依赖一个可复用的认证库)。

## 里面有什么

- **领域**:`AuthService`(注册 / 登录 / 手机号登录 / 会话轮换 / 切换租户 / 改密码)+ 仓储端口 `UserRepo` / `SessionRepo` / `RoleRepo` /
  `TenantRepo` / `MemberRepo`
  (内存和 Postgres 两种实现)+ 发件箱 `OutboxRepo`(transactional outbox,写事务里顺带记事件)+ JWT
  (HS256 访问令牌 + 轮换的不透明刷新令牌)+ `PasswordHasher` 端口后面的 Argon2 密码哈希。
- **令牌和时钟端口**:`TokenSigner` / `TokenVerifier`(默认 `Hs256Tokens`;拆开是为了独立的 idm 进程只签发、
  app 只验签)+ `Clock` / `SystemClock`(注入固定时钟,确定性地测过期和轮换)。
- **领域类型和错误**:`AuthOutcome` / `UserView` / `AuthUser` / `Tenant` / `Membership`(纯数据),`IdmError` 七种:
  `NotFound` / `Unauthorized` / `InvalidCredentials`(带失败原因,只给审计用,对外仍统一 401)/ `Forbidden`
  (已认证但不是目标租户的有效成员)/ `Conflict` / `InvalidInput`(如手机号不是 E.164)/ `Internal`。
  HTTP 状态码、错误码和响应格式由消费方经 `From<IdmError> for AppError` 决定。
- **迁移**:在 `migrations/`,拷进应用的 `migrations/idm` 跑。

## 怎么用

```toml
[dependencies]
idm = { git = "https://github.com/GGGLHHH/rust-idm", tag = "v0.10.0" }
```

> 发过版的按 tag 钉。要用 master 上还没发版的提交,按提交钉住:
> `idm = { git = "https://github.com/GGGLHHH/rust-idm", rev = "<提交>" }`。

实现仓储端口(或直接用自带的 `InMemory*` / `Pg*`),用 builder 建一个 `AuthService`,在自己的 handler 里调用。
`AuthService` 对四个仓储是泛型的、不实现 `Clone`(库内唯一所有权):要放进 `AppState` 就包一层 `Arc`;
要在运行时二选一实现(内存 / PG),用 `Arc<dyn UserRepo>` 等实例化(每个端口都有 `Arc<T>` / `Box<T>` 转发实现;独占所有权时填 `Box<dyn …>`):

```rust
use std::sync::Arc;
use idm::{AuthService, MemberRepo, RoleRepo, SessionRepo, UserRepo};
use time::Duration;

type DynAuthService =
    AuthService<Arc<dyn UserRepo>, Arc<dyn SessionRepo>, Arc<dyn RoleRepo>, Arc<dyn MemberRepo>>;

let auth: Arc<DynAuthService> = Arc::new(
    AuthService::builder(users, sessions, roles, members) // 成员仓储必填:多租户恒开
        .hs256_secret(&jwt_secret)?                         // 空密钥 → Err;或 .signer(…) + .verifier(…)
        .access_ttl(Duration::minutes(15))                  // 默认就是 15 分钟 / 7 天
        .refresh_ttl(Duration::days(7))
        .build(),
);

let out = auth.register(register_input, Some(actor)).await?; // -> AuthOutcome { user: UserView, access_token, refresh_token, .. }
let who = auth.authenticate_token(&access_token)?;           // -> AuthUser { id, username, roles, tenant_id, tenant_roles }
```

完整可运行的例子见 crate 文档(`src/lib.rs` 顶部,`cargo test` 会跑它)。

## 服务方法

`AuthService`:`register` · `login` · `login_with` · `login_with_verified_phone` · `register_with_verified_phone` ·
`login_with_verified_email` · `bind_verified_email` · `reset_password_with_verified_email` · `bind_verified_phone` · `reset_password_with_verified_phone` · `account_security` · `rename_quick_account` · `refresh` ·
`switch_tenant` · `my_tenants` · `logout` · `logout_all` · `me` · `update_me` · `delete_me` · `change_password` · `set_initial_password` ·
`authenticate_token`。参数是领域的 `*Input` 结构(部分写方法另带 `by: Option<&str>` 做审计),
返回领域数据(`AuthOutcome` / `UserView` / `AuthUser`);路由、httponly cookie、`{code, error}` 响应格式归消费方。

**手机号登录(0.10.0 起)**:本库不发短信、不存验证码,**调用方必须已经验证过手机号的所有权**,再调下面的方法。
手机号一律 E.164(`+` 加 8~15 位数字,如 `+8613800000000`;首尾空白会去掉),不合法 → `IdmError::InvalidInput`。

- `login_with_verified_phone(phone)`:找到存活账号 → 同 `login` 进默认租户、发会话;找不到 → `NotFound`(消费方据此决定要不要注册)。
- `register_with_verified_phone(phone, by)`:用户名自动生成(`u` + 10 位随机小写字母数字,撞名换一个再试),
  没有密码;同 `register` 在一个事务里加入 `signup_tenant` + 授 `signup_roles`、发 `user.created`;手机号已被存活账号占用 → `Conflict`。
- `set_initial_password(user_id, password)`:给还没有密码的账号设第一份密码(之后可用用户名 + 密码登录);已有密码 → `Conflict`。
- 没有密码的账号:`login` 返回 `InvalidCredentials`;`change_password` / `delete_me` 的密码确认返回 `Unauthorized`(没有可验的密码),
  要先 `set_initial_password`。

**已验证的邮箱(0.12.0 起)**:同样不发邮件、不存验证码,**调用方必须已经验证过邮箱的所有权**。邮箱去首尾空白、转小写,
不像邮箱 → `IdmError::InvalidInput`。只认 `email_verified = true` 的邮箱;没验证的(注册、`update_me` 填的)认不出人。

- `bind_verified_email(user_id, email, by)`:绑定或换绑,标记已验证;已被别的存活账号占用(不论验证没有)→ `Conflict`。
- `login_with_verified_email(email)`:没有账号绑定它 → `NotFound`(不自动注册)。
- `reset_password_with_verified_email(email, new_password)`:换密码(原来没有的就是设上)、撤销全部会话、登录。
- `update_me`:邮箱没换时保留 `email_verified`(以前一律重置)。

**一键生成的账号(0.12.0 起)**:`RegisterInput { quick_signup: true, .. }` 表示用户名和密码都是消费方替用户随机生成的。

- `account_security(user_id)`:密码是哪来的(`PasswordOrigin`:没有 / 自动生成 / 自己设的)、是不是一键生成的、改过几次用户名。
- `set_initial_password`:自动生成的密码可以直接换成自己的,不用先验;已经是自己设的 → `Conflict`。
- `rename_quick_account(user_id, username, max_changes, by)`:改用户名,上限由消费方给;用完 / 不是一键生成的 → `Forbidden`。
  `update_me` 不看这个上限,要限制的消费方自己挡。

## 多租户与 token(0.6.0 起)

账号全局一份;租户(`tenants`)、成员关系(`tenant_members`)、租户角色(`member_roles`)由 `TenantRepo` / `MemberRepo` 管。
角色分两类:**平台角色**(`user_roles`,如 superadmin)和**租户角色**(`member_roles`,如 admin、user),由 `roles.scope` 标明。

access token 的 claim(`TokenClaims` / `VerifiedToken` / `AuthUser` 同形):

| claim | 含义 |
|---|---|
| `roles` | **平台角色**(含义从"全部角色"收窄为"平台角色") |
| `tenant_id` | 当前租户;平台上下文时**缺省**(不写 null) |
| `tenant_roles` | 当前租户内的角色 |

只放**一个当前租户**。旧 token(没有 `tenant_id` / `tenant_roles`)靠 `#[serde(default)]` 照样能验,读出来是平台上下文。

`TokenClaims` 另带 `tenant_slug` / `tenant_name`(当前租户的展示信息,平台上下文为 `None`):给只验 JWT、不查 idm 库的
消费方回答「当前组织是哪个」。默认 `Hs256Tokens` 不写它们;要不要写进 token 由消费方的 signer 决定(baserust 写)。

成员仓储是 `AuthService::builder` 的**必填参数**(多租户恒开,没有"单租户 / 关闭租户"开关):

- **登录**:进有效成员关系(成员 active + 租户 active)里 `last_used_at` 最近的那个,并记一次 `last_used_at`;没有 → 平台上下文。
- **`login_with(input, choose)`**:验密同 `login`,但进哪里由消费方挑(本库不认识权限):`choose` 拿到
  `LoginCandidates { user_id, platform_roles, memberships }`(成员关系最近用过的在前),返回 `Some(LoginEntry::Tenant(id))`
  (进该租户并记 `last_used_at`)/ `Some(LoginEntry::Platform)`(平台上下文)/ `None`(→ `Forbidden`,**不建会话、不记 `last_used_at`**)。
  挑了不在候选里的租户,或挑完之后刚好不再是那里的有效成员(并发移出 / 停用、租户停用)→ `Forbidden`(不退回平台上下文)。
  baserust 的后台登录用它挑「有后台权限的租户」。
- **refresh**:沿用会话上的租户,重新读成员关系和租户角色;成员被移出 / 停用、租户停用 / 删除 → `Unauthorized`
  (旧会话同时作废,绝不落到别的租户)。
- **`switch_tenant(refresh_token, MemberKey { tenant_id, user_id })`**:refresh 会话不属于 `user_id`(当前已认证身份)→ `Unauthorized`;非有效成员 → `Forbidden`(平台管理员也一样,原会话不动);成功则吊销旧会话、
  建带新租户的会话、记 `last_used_at`。
- **`my_tenants(user_id)`**:有效成员关系列表,最近用过的在前。
- **注册**:`UserRepo::create_with_membership` 一个事务建账号 + 加入 `signup_tenant`(默认 `Some(DEFAULT_TENANT_ID)`,
  该租户存活且 active 才加)+ 授 `signup_roles`(默认 `["user"]`;**只认存活的租户角色**,目录里没有或同名的是平台角色 → `IdmError::Internal`,
  什么都不建 —— 装配错误要响亮;不想授角色就配空 `Vec`)。
  `.signup_tenant(None)` = 注册只建账号。
- 内存实现要看同一批租户:`InMemory{Role,Tenant,Member,Session,Outbox}Repo::new_shared_with(&users)`。

已发出的 access token 在过期前仍有效(成员被移出 / 租户停用的最长生效延迟 = access TTL);refresh 立即失败。

## 版本变更

### 0.13.1(拿旧密码登录刚好撞上改密码,不再留下会话;**对账号仓储从别处取密码 hash 的是破坏性的**)

升级要做的:没有新迁移。只用自带内存 / PG 仓储、密码就存在 `user_password` 里的,不用改代码。用 PG 会话仓储、但**账号仓储从别处取
密码 hash** 的必须改,否则密码登录会全部被拒,见表后面那一条。

| 变更 | 说明 |
|---|---|
| `login` / `login_with` | **修复(以前的版本都有)**:登录先验密码(几十毫秒)、再建会话;正好在这个空当里改了密码,`revoke_all` 看不见还没建好的会话,拿旧密码登录的人就能一直续期。现在建会话时再核对一次密码:已经不是刚验过的那份、或者账号已注销 → `InvalidCredentials(BadPassword)`,会话不建、`last_used_at` 不记 |
| `NewSession::verified_password` / `with_verified_password` | 新字段(结构体是 `#[non_exhaustive]`):刚验过的那份 hash;不带就不核对。`Debug` 不再输出 `token_hash`,也不输出它 |
| `SessionRepo::enter_platform` | 新方法(有默认实现):登录进平台上下文的原子单元。`login_with` 挑平台上下文时改走它,不再直接调 `create`(span 名从 `pg.sessions.create` 变成 `pg.sessions.enter_platform`) |

- PG 上仍是一条语句、往返次数不变:语句开头给 `user_password` 那一行加共享锁(`for share`)。改密码要等正在建会话的登录提交,反过来也一样。
  滚动升级时,旧版实例全停了才算修好。
- **自己实现 `SessionRepo`、或者给它套了装饰器而没转发 `enter_*` 的**:默认实现会核对,但核对和建会话是两步,仍有很小的空当。
  要堵死就自己覆盖这三个方法。
- **PG 会话仓储拿同库 `user_password` 里的 hash 比**,不经过传给 builder 的账号仓储。账号仓储从别处取密码 hash 的,密码登录会全部被拒:
  要给会话仓储也套一层、不转发 `enter_*`。
- 没堵的:验证码登录、重设密码之后的自动登录没有旧密码可核对,正好和改密码同时发生时,会话仍会留下。
- 账号正好在注销的,PG 上仍可能建出一个会话:它续不了期,最多活到 access token 过期。

### 0.13.0(续期 / 切换租户 / 登录 / `me` 少走往返,撤销全部不再漏掉正在续期的会话;相对 0.12.x **破坏性**:`RoleRepo` 加了一个必须实现的方法)

升级要做的:没有新迁移。只用自带内存 / PG 仓储、也**没给它们套装饰器**的,不用改代码。自己实现 `RoleRepo` 的要补
`roles_for_users`;其余新端口方法都有默认实现(用原有方法一步步组合,行为和 0.12 一样),不用补,想要同样的效果再照下表覆盖;
`UserRepo::list` 要支持新的排序键 `Id`(用到它才要)。套了装饰器的看表后面「不经过另外三个仓储」那一条。

| 变更 | 说明 |
|---|---|
| `SessionRepo::rotate` / `switch_tenant` | 新方法:`AuthService::refresh` / `switch_tenant` 的原子单元。PG 各是一条 SQL:续期 6 次往返、2 次提交 → 1、1;切换 7、3 → 1、1。旧会话照旧只标记撤销、不删 |
| `SessionRepo::enter_latest_tenant` / `enter_tenant` | 新方法:登录的原子单元,记 `last_used_at` + 建会话。PG 各是一条 SQL:`login` 5 次往返、2 次提交 → 2、1;`login_with` 6、2 → 3、1。注册、已验证的手机号 / 邮箱登录、重设密码走同一段 |
| `MemberRepo::access_for_user` | 新方法:平台角色 + 有效成员关系一次读齐,`login_with` 用它;挑租户和签 token 用的是同一次读到的平台角色 |
| `UserRepo::find_with_roles` | 新方法:账号 + 平台角色,`me` 从 2 次往返 → 1 |
| `SessionRepo::revoke_all` | **修复(以前的版本都有)**:改密码、重设密码、登出全部时,正好在续期 / 切换的那个会话会漏掉 —— 撤销返回成功,它换出来的会话却能一直续下去。现在连正在换发的一起撤:PG 用按账号的 advisory lock(键是 `hashtextextended('idm.sessions:' \|\| 账号 id, 0)`),内存用读写锁。代价:PG 上它从 1 次往返变成 4 次,续期 / 切换仍是一条 SQL。滚动升级时,旧版实例全停了才算修好(旧版续期不拿这把锁) |
| `RoleRepo::roles_for_users(user_ids)` | 新方法(**必须实现**):一次查一批人的平台角色名(`HashMap<Uuid, Vec<String>>`)。每人的口径同 `roles_for_user`(不认识的名字也在);没有平台角色的人、已注销的账号都不在里面。给「列表里标出谁持有平台角色」用,不用再按角色名各查一遍账号表。没有默认实现:原有方法看不出账号是否已注销 |
| `UserSortBy::Id` | 新变体(枚举是 `#[non_exhaustive]`):按账号 id 排,和 cursor 是同一个键。顺序读完整张账号表用它:PG 每页一次索引范围扫描,不随翻到多深变慢;一个不漏、一个不重。别的排序键没变 |
| `RoleRepo::roles_for_user` | 固定按名排序。以前 PG 上没有规定顺序、内存实现按授予先后;所以有多个平台角色的人,`UserView.roles` 和 token 的 `roles` 里的先后可能和以前不同 |
| 新类型 | `NewSession`、`AccountRepos`、`IssuedSession`、`RotatedSession`、`AccountAccess`、`UserWithRoles` |
| PG 的变长条件 | `IN ($1, $2, …)` 换成 `= ANY($1)`:SQL 文本不再随个数变,不用每种个数重新预编译。为此打开了 sea-query / sea-query-sqlx 的 `postgres-array`(不多带依赖) |

- 除了上面说的平台角色先后,返回内容、错误码和判断的先后都没变(`tests/idm_repo_conformance/auth_flow_contract.rs` 先在 0.12 上
  跑过,再改的实现)。只有下面几种故障 / 并发情形不一样。比以前严的:
  - PG 上续期、切换、登录中途数据库出错时整条语句回滚,原会话还能用(以前续期撤掉旧会话之后出错,人就被登出了);
  - PG 上登录 / 切换正要进的租户刚好把人停用 → 进不去(`login` 进平台上下文,`login_with` / `switch_tenant` 返回 `Forbidden`,
    和刚好被移出时一样;以前会放进去,到下次续期才挡住);
  - `login_with` 进租户时再确认一次还是有效成员:挑完之后那个租户刚好被停用,也是 `Forbidden`(以前会放进去)。

  比以前松的只有一处:
  - PG 上续期整条语句看的是开始那一刻的数据。它要是得等旧会话的行锁(别的事务占着这一行,最后又没撤它),等的这段时间里
    提交的停用 / 移出 / 注销看不到,照样换出新会话,到**下次续期**才挡住(以前先撤旧会话、再现查,当场就挡)。
- **PG 会话仓储的这几个方法直接读写同库的 `users` / `user_roles` / `tenant_members` 等表,不经过传给 `AuthService::builder` 的另外三个仓储**
  (`find_with_roles` / `access_for_user` 同理,不经过角色仓储)。给其中任何一个套了会改写结果的装饰器的,**三个仓储各套一层**、不转发
  合并过的方法,就会走默认实现、逐个调你的仓储:会话仓储不转发上表的 `rotate` / `switch_tenant` / `enter_latest_tenant` /
  `enter_tenant`,账号仓储不转发 `find_with_roles`,成员仓储不转发 `access_for_user`。这时 `revoke_all` 又会漏掉正在换发的会话
  (默认实现撤旧、建新是两步,不拿锁)。
- 同一个账号同时登录很多次,仍然在它那一行成员关系上排队:`last_used_at` 每次登录都写,行锁要等提交落盘才放。

### 0.12.0(已验证的邮箱、绑定手机号、一键生成的账号;相对 0.11.x **破坏性**:`UserRepo` 加了五个必须实现的方法)

升级要做的:把 `migrations/0006_quick_signup.*` 拷进应用的 `migrations/idm` 跑。只用自带内存 / PG 仓储、用
`..Default::default()` 构造输入的不用改代码;自己实现 `UserRepo` 的,按下表补方法。

| 变更 | 说明 |
|---|---|
| `AuthService::login_with_verified_email` / `bind_verified_email` / `reset_password_with_verified_email` | 新方法,见「服务方法」 |
| `AuthService::bind_verified_phone` / `reset_password_with_verified_phone` | 新方法:已有账号绑定 / 更换已验证的手机号;忘了密码用它重设(不注册账号) |
| `AuthService::account_security` / `rename_quick_account` | 新方法,见「服务方法」 |
| `AuthService::set_initial_password` | 自动生成的密码也能直接换(以前有密码一律 `Conflict`) |
| `update_me` | 邮箱没换时保留 `email_verified`(以前一律重置) |
| `RegisterInput.quick_signup` / `NewUser.quick_signup` | 新字段,默认 `false` |
| `LoginInput.phone` | 新字段(默认 `None`):消费方认出 `identifier` 是手机号时给规整好的 E.164,`login` / `login_with` 先按手机号验密,对不上再当用户名 / 邮箱 |
| `UserRepo::find_by_identifier` | 用户名和别人的邮箱撞了时给邮箱的主人(以前给哪个不一定) |
| `UserRepo::find_by_verified_email` / `set_verified_email` / `set_phone` / `account_security` / `rename_quick_account` | 新方法(**必须实现**) |
| `AccountSecurity` / `PasswordOrigin` | 新类型 |
| 事件 | `user.updated` 的 payload 多 `phone` 和 `created_at` |
| 迁移 `0006_quick_signup` | `users` 加 `quick_signup`、`username_changes`,`user_password` 加 `generated`;老账号一律当自己设的密码 |

### 0.11.0(后台列表按时间排序要的时间字段;相对 0.10.x **破坏性**:`Membership::new` 多一个参数)

升级要做的:没有新迁移(`users.updated_at` 和 `tenant_members.added_at` / `last_used_at` 0001 / 0004 起就有,
`users.updated_at` 一直由触发器维护,这一版只是把它们读出来)。只用自带内存 / PG 仓储的不用改代码;自己构造 `Membership`
(自己实现 `MemberRepo`)的补上 `added_at` 参数;自己实现 `UserRepo` 的,`list` 要支持新的排序键 `UpdatedAt`。

| 变更 | 说明 |
|---|---|
| `User.updated_at` / `UserListRow.updated_at` | 新字段 `OffsetDateTime`:账号行最后一次被改的时刻 —— 用户名 / 邮箱 / 状态(软删)等 `users` 表上的字段;改密码、补设初始密码、改角色、改成员关系都不算。新建时 = `created_at`。两者都是 `#[non_exhaustive]`,不算破坏性;`User::new` 签名不变(`updated_at` 初始 = `created_at`),`UserListRow::new` 从 `User` 照搬 |
| `UserSortBy::UpdatedAt` | 新变体(枚举是 `#[non_exhaustive]`):`UserRepo::list` 按 `updated_at` 排,并列按 id 兜底、cursor 分页按 id keyset,都同 `CreatedAt` |
| `Membership.added_at` | 新字段 `OffsetDateTime`:加入该租户的时刻(`tenant_members.added_at`);停用 / 恢复、改角色、记 `last_used_at` 都不动它,移出后再加回算新的加入。`MemberRepo` 的 `add` / `get` / `list_by_tenant` / `memberships_for_user` 和 `AuthService::my_tenants` 都带上 |
| `Membership::new(tenant, user_id, status, added_at)` | **破坏性**:多了第四个参数 `added_at`(原先三个参数) |
| 事件 | `user.updated` 的 payload 多一个 `updated_at`(改完后的账号行修改时刻);`tenant.member_added` 的 payload 多一个 `added_at`(注册时加入的那条也带)。其余事件不变 |

- 成员的 `last_used_at` 0.6.0 起就在 `Membership` 上(最近一次登录 / 切换进入该租户),这一版没变;它不进事件
  (每次登录都变,`touch_last_used` 本就不发事件),要按它排序就读 `MemberRepo` / `my_tenants`。
- 内存实现照 PG 触发器的语义维护 `updated_at`:`update` / `soft_delete` 刷新它,`update_password` / `set_initial_password` /
  角色 / 成员写操作不动;新建时 `created_at` 和 `updated_at` 取同一时刻(同 PG 两列默认值取同一个 `now()`)。
- 没给 `updated_at` 加索引:`CreatedAt` 排序也没有专门索引,后台用户列表的量级用不上;要加时另出迁移。
- cursor 分页的游标是 id(`ListPage::Cursor { after }`),只在排序键和 id 同序时翻页连贯 —— `CreatedAt` 是(id 是 v7),
  `UpdatedAt` 和 `Username` / `Email` 一样不是:按这几个键排序的列表请用 `ListPage::Offset`。

### 0.10.0(手机号登录;相对 0.9.x **破坏性**:`UserRepo` 加了三个必须实现的方法)

升级要做的:把 `migrations/0005_user_phone.*` 拷进应用的 `migrations/idm` 跑;消费方的 `From<IdmError>` 给新变体
`IdmError::InvalidInput` 加一支(映射成 400 / 422;没加的话会落进通配分支)。只用自带 `InMemoryUserRepo` / `PgUserRepo` 的
不用改别的代码;自己实现 `UserRepo` 的,按下表补方法。

| 变更 | 说明 |
|---|---|
| `AuthService::login_with_verified_phone(phone)` | 新方法:已验证的手机号登录,找不到账号 → `NotFound` |
| `AuthService::register_with_verified_phone(phone, by)` | 新方法:已验证的手机号注册(生成用户名、无密码、加入注册租户),手机号已占用 → `Conflict` |
| `AuthService::set_initial_password(user_id, password)` | 新方法:给没有密码的账号设第一份密码,已有密码 → `Conflict` |
| `UserRepo::find_by_phone(phone)` | 新方法(**必须实现**):按手机号查存活用户 |
| `UserRepo::create_phone_user_with_membership(user, tenant_id, role_ids, by)` | 新方法(**必须实现**):一个事务建手机号账号(不建 `user_password` 行)+ 可选加入租户;`tenant_id: Option<Uuid>`,`None` = 只建账号 |
| `UserRepo::set_initial_password(user_id, password_hash)` | 新方法(**必须实现**):没有密码时写入,已有 → `Conflict`,不存在 / 已软删 → `NotFound` |
| `NewPhoneUser { username, phone }` | 新输入结构(同 `NewUser`,FRU 构造) |
| `User` / `UserView` / `UserListRow` | 新字段 `phone: Option<String>`(三者都是 `#[non_exhaustive]`,不算破坏性);`User::new` 签名不变、`phone` 为 `None`,另有 `User::with_phone` |
| `IdmError::InvalidInput(String)` | 新变体(枚举是 `#[non_exhaustive]`):手机号不是 E.164 |
| 事件 | `user.created` 的 payload 多一个 `phone` 字段(没有手机号为 `null`) |
| 迁移 `0005_user_phone` | `users` 加可空的 `phone text` + 部分唯一索引 `users_phone_alive_uidx`(`phone is not null and deleted_at is null`,软删后可复用)。down 只删列和索引 |

- 没有密码的账号(手机号注册、还没设密码)在 `user_password` 里没有行:`find_by_identifier` / `password_hash` 查不到它,
  `update_password` 对它什么都不写(内存实现也照 PG 改成这样);密码登录返回 `InvalidCredentials`。
- 内存实现的手机号建号只在租户可加入时校验 `role_ids`(和 PG 一样只在插 `member_roles` 时撞外键)。

### 0.9.0(领域类型不再实现 `sqlx::FromRow`;相对 0.8.x **破坏性**)

不兼容的只有一处:`User`、`UserListRow`、`Role`、`Session`、`Tenant`、`OutboxRecord` 不再 derive `sqlx::FromRow`。
领域类型、端口、服务、内存实现从此不认识数据库:PG 仓储改用 `repo/pg_*.rs` 里私有的行结构体读出再转换,
分层由新加的 `tests/architecture.rs` 守(随 `just test` 跑)。

- 只经仓储端口拿这些类型的消费方(如 baserust)不用改代码。
- 自己写 SQL、直接 `query_as` 成这些类型的,改成读进自己的行结构体,再用各类型的构造函数建出来。
- 公开方法签名、行为、迁移都没变;库里出现闭集外的 `status` / `scope` 值时,错误仍是 `IdmError::Internal`
  (source 链和以前一样是 `sqlx::Error::ColumnDecode`)。

### 0.8.0(jsonwebtoken 12、HS256 密钥为空时装配报错;相对 0.7.x **破坏性**)

不兼容的只有默认的 HS256 签验端口这一处。自己实现 `TokenSigner` / `TokenVerifier` 的消费方(如 baserust,用 EdDSA)不用改代码。

| 0.7.x | 0.8.0 |
|---|---|
| `Hs256Tokens::new(secret) -> Self` | `Hs256Tokens::try_new(secret) -> Result<Self, IdmError>`;空密钥 → `IdmError::Internal` |
| `AuthServiceBuilder::hs256_secret(secret) -> Self` | 返回 `Result<Self, IdmError>`,链式调用里加 `?`:`.hs256_secret(&secret)?.build()` |

- **jsonwebtoken 9 → 12**。12 拒绝空的 HMAC 密钥(空密钥签的 token 谁都能伪造),所以上面两处改成可失败,装配时就报错。
  token 的格式没变:同一组 claim 两个版本签出来的 token 逐字节相同,9 签的照常验得过(`hs256_tokens` 里有一条 9.3.1 签的
  固定 token 做回归测试)—— 升级不会让在线会话失效。
- **加密后端固定为 aws-lc-rs**(jsonwebtoken 10 起必须用 feature 选后端)。下游会感知到的:
  - 自己也依赖 jsonwebtoken 的,要选同一个后端(`features = ["aws_lc_rs"]`)。同一份 jsonwebtoken 的 feature 会合并,
    `aws_lc_rs` 和 `rust_crypto` 同时打开时没有默认后端,签发 / 验签会 panic(除非自己先调 `CryptoProvider::install_default`)。
  - Windows x86-64 上 aws-lc 的汇编要 NASM。本库打开了 aws-lc-rs 的 `prebuilt-nasm`:机器上没装 NASM 时用上游随包发布的
    预编译目标文件(装了就仍用 NASM);不想用预编译文件,装 NASM 或设环境变量 `AWS_LC_SYS_PREBUILT_NASM=0`。
  - 不再打开 jsonwebtoken 的 `use_pem`(本库只用对称密钥)。靠 feature 合并间接用到 PEM 读取的,要在自己的 `Cargo.toml` 里显式打开。
- 依赖升大版本:sha2 0.10 → 0.11、base64 0.22 → 0.23、rand 0.8 → 0.10、argon2 0.5 → 0.6。它们都不出现在公开 API 里,
  行为不变;下游的依赖树里会少几份重复版本。
- argon2 0.6 的哈希格式和默认参数(argon2id、m=19456、t=2、p=1、16 字节盐、32 字节摘要)与 0.5 相同:库里已有的
  哈希照常验得过,两个版本生成的哈希可以互相验证(`password_hasher` 里有一条用 0.5.3 生成的固定哈希做回归测试)。
  盐由 `password-hash` 取操作系统随机数,取不到时 `hash` 返回 `IdmError::Internal`。
- rand 只开 `sys_rng`:refresh token 直接取操作系统随机数(`SysRng`)。

### 0.7.1(工程化:edition 2024、依赖 feature 收窄、仓储实现按文件拆分;公开 API 与行为不变)

公开 API(类型、方法签名、导出路径)和行为都没变,从 0.7.0 升上来不用改代码。下游可能感知到的只有三处:

- **`rust-version` 1.88 → 1.94**。原先声明的 1.88 实际编不过 —— sqlx 0.9 / sea-query-sqlx 0.9 自己声明的 `rust-version` 就是 1.94,
  更低的工具链 cargo 直接拒绝解析。现在写的是真实下限,由 CI 的 MSRV job 守着。
- **edition 2021 → 2024**;开发 / CI 用的工具链(`rust-toolchain.toml`)1.94 → 1.100。
- **不再替下游打开依赖的额外 feature**:sqlx 关掉默认 feature,`macros` / `migrate` 只留在 dev-dependencies;sea-query 关掉默认
  feature(只留 `derive`、`backend-postgres`);sea-query-sqlx 不再重复声明运行时 / TLS。下游如果靠 feature 合并间接用到了
  sqlx 的 `macros` / `migrate` / `any`,或 sea-query 的 mysql / sqlite 后端,要在自己的 `Cargo.toml` 里显式打开。

内部结构(不影响下游):

- 仓储实现按「一个仓储一个文件」拆开:`repo/memory.rs` → `repo/in_memory_<端口>_repo.rs` + `in_memory_support.rs`,
  `repo/postgres.rs` → `repo/pg_<端口>_repo.rs` + `pg_support.rs`;`auth_service.rs` 的单元测试挪到 `auth_service_tests.rs`,
  三个纯数据类型拆到 `user_view.rs` / `auth_outcome.rs` / `login_candidates.rs`。
- 工程:`deny.toml` + CI 的 cargo-deny job(依赖的漏洞公告 / 许可证 / 来源)、`.github/dependabot.yml`、MSRV job、
  `.github/workflows/release.yml`(推 tag 即校验版本、跑测试、建 release)。`Cargo.lock` 里有公告的传递依赖已升到修复版本。

### 0.7.0(按 Google Rust 风格指南修正 API;相对 0.6.x **破坏性**)

0.6.0 没有打 tag,baserust 一直钉在提交 `00f4e4d`(0.6.0 + 多租户复审修复)上;下表把 `00f4e4d` 里已经带上的
不兼容变更(`SessionRepo::revoke` 改返回 `bool` 等)也一并列出,从 `00f4e4d` 升上来的照着改即可。

除「行为变化」一节外只改 API 形状。逐条对照:

| 0.6.x | 0.7.0 |
|---|---|
| `AuthService`(内部 `Arc<dyn …>`,`Clone`) | `AuthService<U, S, R, M>` 对四个仓储泛型、不 `Clone`;共享时包 `Arc`,运行时二选一用 `AuthService<Arc<dyn UserRepo>, …>` |
| `AuthService::new(users, sessions, roles, members, hasher, secret, access_secs, refresh_secs)` | 删除,用 `AuthService::builder(..).hasher(h).hs256_secret(s).access_ttl(d).refresh_ttl(d).build()` |
| `AuthServiceBuilder`(非泛型) | `AuthServiceBuilder<U, S, R, M>`(跟 `AuthService` 同参) |
| builder 收 `Arc<dyn …>`:`.hasher(Arc<dyn PwHasher>)` / `.signer(..)` / `.verifier(..)` / `.clock(..)` | 收 `impl Trait + 'static`(`Arc<T>` 也行,有转发实现) |
| `.access_ttl_secs(i64)` / `.refresh_ttl_secs(i64)`;`AuthOutcome.access_max_age_secs` / `refresh_max_age_secs: i64` | `.access_ttl(Duration)` / `.refresh_ttl(Duration)`;`AuthOutcome.access_max_age` / `refresh_max_age: time::Duration` |
| `.signup_roles(Vec<String>)` | `.signup_roles(impl IntoIterator<Item: Into<String>>)`(空集合要写明元素类型,如 `let no_roles: [&str; 0] = [];`) |
| `switch_tenant(token, user_id, tenant_id)` | `switch_tenant(token, MemberKey { tenant_id, user_id })` |
| `PwHasher`(`hash(plain)` / `verify(plain, phc)`) | `PasswordHasher`(参数名 `password` / `phc_string`) |
| 公开模块 `idm::password`(`idm::password::{Argon2Hasher, FakeHasher, PwHasher}`) | 模块改私有,一律从 crate 根导入:`idm::{Argon2Hasher, FakeHasher, PasswordHasher}` |
| `SortDir::{Asc, Desc}`;`UserRepo::list(.., dir: SortDir, ..)` | `SortDirection::{Ascending, Descending}`;参数名 `direction` |
| `UserListResult` | `ListResult<UserListRow>` |
| `UserRepo::create(username, email, hash, by)` / `create_with_roles(username, email, hash, role_ids, by)` / `create_with_membership(username, email, hash, tenant_id, role_ids, by)` | 前三个参数合成 `NewUser { username, email, password_hash }` |
| `RoleRepo::upsert(name, display_name, scope, by)` / `grant(user_id, role_id, by)` | `upsert(NewRole { name, display_name, scope }, by)` / `grant(RoleGrant { user_id, role_id }, by)` |
| `TenantRepo::create(slug, name, by)` / `upsert_fixed(id, slug, name, by)` | `create(NewTenant { slug, name }, by)` / `upsert_fixed(id, NewTenant { slug, name }, by)` |
| `MemberRepo::{add, remove, set_status, set_roles, get, touch_last_used}(tenant_id, user_id, …)`、`SessionRepo::revoke_for_member(tenant_id, user_id)` | 前两个参数合成 `MemberKey { tenant_id, user_id }` |
| 写方法的审计主体 `by: Option<String>`(`AuthService::register` / `update_me` / `delete_me` 和五个仓储 trait 的全部写方法) | `by: Option<&str>`(和 rust-content 0.5.0 一致);调用方传 `Some("…")` / `.as_deref()`,不再 `clone` 出 `String`。自己实现了仓储端口的照改签名 |
| `SessionRepo::revoke(id) -> Result<(), IdmError>`(`00f4e4d` 起) | `-> Result<bool, IdmError>`:条件更新,真撤掉一行 → `true`,已撤销 / 不存在 → `false`。自己实现了 `SessionRepo` 的要照此返回(refresh / 切换租户靠它做轮换闸) |
| `InMemory*Repo::sharing_with(&users)` | `InMemory*Repo::new_shared_with(&users)` |
| 公开结构体 / 枚举可穷尽 | 加了 `#[non_exhaustive]`(见下);库外构造用新增的构造函数:`AuthUser::new(..).in_tenant(..)` / `AuthUser::from_verified_token`、`VerifiedToken::new(..).in_tenant(..)`、`TokenClaims::new(&session, username, issued_at, ttl)`、`User::new`、`UserWithHash::new`、`UserListRow::new`、`Role::new`、`Session::new`、`Tenant::new`、`Membership::new`、`OutboxRecord::new`、`ListResult::new`;`match` 这些枚举要加通配分支 |
| `UnknownValue(pub String)` | 字段私有,用 `.value()` |
| `RegisterInput` / `LoginInput` / `ChangePasswordInput` 派生 `Debug`(**明文密码会进日志**) | 手写 `Debug`,密码打成 `<redacted>`(安全修正);`AuthOutcome` / `UserWithHash` / `NewUser` / `Hs256Tokens` 的 `Debug` 同样不输出令牌 / 密码 hash / 密钥 |

`#[non_exhaustive]` 的:`IdmError`、`CredentialFailure`、`UserSortBy`、`ListPage`、`LoginEntry`、`AuthUser`、`VerifiedToken`、
`TokenClaims`、`UserView`、`AuthOutcome`、`LoginCandidates`、`User`、`UserWithHash`、`UserListRow`、`Role`、`Session`、
`OutboxRecord`、`Tenant`、`Membership`、`ListResult`。没加的(指南条款例外):两态枚举 `TenantStatus` / `MemberStatus` /
`RoleScope` / `SortDirection`;靠 FRU(`..Default::default()`)构造的输入结构体 `RegisterInput` / `LoginInput` /
`UpdateMeInput` / `ChangePasswordInput` / `NewUser` / `NewRole` / `NewTenant` / `UserListFilter`;复合主键 `MemberKey` / `RoleGrant`。

新增(不破坏):每个端口(五个仓储 + `OutboxRepo`、`PasswordHasher`、`TokenSigner` / `TokenVerifier`、`Clock`)都有
`impl<T: Trait + ?Sized> Trait for Arc<T>` 和 `… for Box<T>` 转发实现(全部方法都转发);`AuthServiceBuilder` 类型上加了
`#[must_use]`(builder 各 setter 原先逐个标的 `#[must_use]` 随之去掉,效果不变);`From<VerifiedToken> for AuthUser`;`Membership::key()` / `is_effective()`;
`TenantStatus` / `MemberStatus` / `RoleScope` 实现 `Display`(= 库里的文本)。

**依赖 feature 收窄**(只影响靠 idm 顺带打开 feature 的下游):`tokio` 只开 `rt`(去掉 `rt-multi-thread` / `macros`)、
`uuid` 去掉 `v4`、`time` 由 `serde-well-known` 改为 `serde`、`argon2` 去掉 `std` —— 这些 idm 自己都用不到。
下游用到 `#[tokio::main]` / 多线程运行时、`Uuid::new_v4`、`time::serde::rfc3339` 等的,要在自己的 `Cargo.toml` 里显式开
(baserust 已经自己声明了)。

**行为变化**(都是 bug 修正,`00f4e4d` 起已生效,升级时核对消费方的错误映射):

- `change_password` / `delete_me` 密码确认错:`Unauthorized` → `InvalidCredentials(CredentialFailure::BadPassword)`(凭据错、会话仍有效;
  账号已不在仍是 `Unauthorized`)。消费方的 `From<IdmError>` 要把两者分成不同的机器码。
- refresh / `switch_tenant` 原子地用掉 refresh 会话:同一个 refresh token 并发使用只有一个成功,其余 `Unauthorized`
  (以前可能分出两个活会话);`logout` 被并发抢先撤掉时返回 `None`。
- `MemberRepo::add` 加已软删账号 → `NotFound`;成员列表和总数不含已软删账号。
- `UserRepo::list` 的 `roles` 列和 `roles_any` / `roles_none` 过滤只看**平台**角色(迁移 0004 复制进默认租户后
  `user_roles` 里残留的租户作用域行不再算)。
- 迁移 `0004_tenants.down.sql` 回滚前先按默认租户的有效成员关系对齐 `user_roles`(up 没变,已跑过 0004 的库不用重跑)。

### 0.6.0(多租户;相对 0.5.x **破坏性**)

升级要做的:把 `migrations/0004_tenants.*` 拷进应用的 `migrations/idm` 跑;`AuthService` 装配多传一个成员仓储;
自己实现了仓储端口的,按下表补方法 / 改签名。

| 变更 | 说明 |
|---|---|
| `AuthService::new(users, sessions, roles, members, hasher, …)` / `AuthService::builder(users, sessions, roles, members)` | 新增**必填**参数 `Arc<dyn MemberRepo>`(多租户恒开,没有关闭开关)。builder 新增 `.signup_tenant(Option<Uuid>)`(默认 `Some(DEFAULT_TENANT_ID)`)、`.signup_roles(Vec<String>)`(默认 `["user"]`,只认租户角色) |
| `AuthService::switch_tenant(refresh_token, user_id, tenant_id)` | 新方法。`user_id` = 当前已认证身份,refresh 会话不属于他 → `Unauthorized`;非有效成员 → `Forbidden` |
| `AuthService::login_with(input, choose)` | 新方法:验密同 `login`,进哪个租户由消费方的 `choose(LoginCandidates) -> Option<LoginEntry>` 决定 |
| `AuthService::my_tenants(user_id)` | 新方法:有效成员关系,最近用过的在前 |
| `AuthService::login` / `refresh` | 行为变化:登录进最近用过的有效租户(没有 → 平台上下文);refresh 沿用会话租户并重新校验,失效 → `Unauthorized` |
| `TokenClaims` | 新字段 `tenant_id: Option<Uuid>`、`tenant_roles: Vec<String>`、`tenant_slug` / `tenant_name: Option<String>`;`roles` 含义收窄为**平台角色**。自定义 `TokenSigner` 要写这些 claim |
| `VerifiedToken` / `AuthUser` | 新字段 `tenant_id: Option<Uuid>`、`tenant_roles: Vec<String>`(旧 token 没有这两个 claim 仍能验,读出来是平台上下文) |
| `RoleRepo::upsert(name, display_name, scope, by)` | 新增 `scope: RoleScope`(`Platform` / `Tenant`);`Role` 带 `scope` |
| `SessionRepo::create(user_id, tenant_id, token_hash, expires_at, by)` | 新增 `tenant_id: Option<Uuid>`;`Session` 带 `tenant_id`;新方法 `revoke_for_member` / `revoke_for_tenant` |
| `UserRepo::create_with_membership(…)` | 新方法:注册时一个事务建账号 + 加入租户 + 授租户角色 |
| `TenantRepo` / `MemberRepo` | 新端口(内存 `InMemoryTenantRepo` / `InMemoryMemberRepo`,PG `PgTenantRepo` / `PgMemberRepo`) |
| 新类型 | `Tenant`、`TenantStatus`、`Membership`、`MemberStatus`、`RoleScope`、`LoginCandidates`、`LoginEntry`、`ListResult`、常量 `DEFAULT_TENANT_ID`(`00000000-0000-0000-0000-000000000001`) |
| `IdmError::Forbidden` | 新变体:已认证但不是目标租户的有效成员。消费方的 `From<IdmError>` 要加一支(穷尽 match 会编译报错提醒) |
| 内存仓储 | 要看同一批数据时用 `InMemory{Role,Tenant,Member,Session,Outbox}Repo::sharing_with(&users)` |
| 事件 | outbox 新增 `tenant.created` / `tenant.updated` / `tenant.deleted` / `tenant.member_added` / `tenant.member_updated` / `tenant.member_roles_set` / `tenant.member_removed` |
| 迁移 `0004_tenants` | 建 `tenants` / `tenant_members` / `member_roles`,`roles.scope`、`sessions.tenant_id`;建默认租户,把存活账号加为它的成员、`user_roles` **复制**进默认租户的 `member_roles`;`superadmin` 标为平台角色并在默认租户兼任 `admin`(升级后老超管照样进后台);未吊销的旧会话(账号是默认租户 active 成员)回填 `tenant_id` = 默认租户(刷新后直接进默认租户) |

## 测试

```sh
just test       # 单元测试 + 内存仓储的一致性契约(不要数据库)
just test-pg    # + 内存↔Postgres 仓储对拍(要有在跑的 pg;默认连 baserust 本地 compose 的 pg,idm role)
just lint       # rustfmt 检查(稳定版 + nightly)+ clippy -D warnings(和 CI 一样)
just deny       # 依赖变了才跑:cargo-deny 查漏洞公告 / 许可证 / 来源(配置在 deny.toml;要联网,CI 每次都跑)
```

`just lint` / `just fmt` 另外要 nightly 的 rustfmt(Google Rust 风格指南要求的三项格式化配置
`imports_granularity=Module`、`hex_literal_case=Lower`、`format_macro_matchers=true` 只有 nightly 支持):
`rustup toolchain install nightly --profile minimal --component rustfmt`。

工具、lint 配置和约定与 baserust 一致,见 `AGENTS.md`。

## 许可

MIT,见 [LICENSE](LICENSE)。
