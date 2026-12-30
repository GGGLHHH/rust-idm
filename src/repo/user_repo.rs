//! 用户仓储端口 [`UserRepo`] 及其数据类型。

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::list_page::{ListPage, ListResult, SortDirection};
use super::role_repo::RoleRepo;
use crate::idm_error::IdmError;

/// 建号所需的字段(`create` / `create_with_roles` / `create_with_membership` 共用;手机号建号见 [`NewPhoneUser`])。
#[derive(Clone, Copy, Default, PartialEq)]
#[allow(
    clippy::exhaustive_structs,
    reason = "指南 non_exhaustive 结构体条款的 FRU 例外:调用方用 ..Default::default() 构造"
)]
pub struct NewUser<'fields> {
    /// 用户名(调用方已归一;存活用户里唯一)。
    pub username: &'fields str,
    /// 邮箱,可选(存活用户里唯一)。
    pub email: Option<&'fields str>,
    /// 密码的 PHC 串(已哈希)。
    pub password_hash: &'fields str,
    /// 一键生成的账号:用户名和密码都是替用户随机生成的。
    pub quick_signup: bool,
}

/// 手写 `Debug`:密码 hash 不进日志。
impl fmt::Debug for NewUser<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewUser")
            .field("username", &self.username)
            .field("email", &self.email)
            .field("quick_signup", &self.quick_signup)
            .finish_non_exhaustive()
    }
}

/// 手机号建号所需的字段(`create_phone_user_with_membership` 用)。**没有密码**:手机号注册的账号不建
/// `user_password` 行,之后经 [`UserRepo::set_initial_password`] 补设。
#[derive(Clone, Copy, Debug, Default, PartialEq)]
#[allow(
    clippy::exhaustive_structs,
    reason = "指南 non_exhaustive 结构体条款的 FRU 例外:调用方用 ..Default::default() 构造"
)]
pub struct NewPhoneUser<'fields> {
    /// 用户名(调用方已归一;存活用户里唯一)。
    pub username: &'fields str,
    /// 手机号(E.164,调用方已校验;存活用户里唯一)。
    pub phone: &'fields str,
}

/// 用户内部实体。读模型 `UserView` 由 service 转,审计字段不进 `UserView`(对外 DTO 归 app)。
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct User {
    /// 账号 id(uuid v7)。
    pub id: Uuid,
    /// 用户名。
    pub username: String,
    /// 邮箱。
    pub email: Option<String>,
    /// 邮箱是否已验证(换邮箱即重置)。
    pub email_verified: bool,
    /// 手机号(E.164,如 `+8613800000000`);没绑定为 `None`。
    pub phone: Option<String>,
    /// 建号时刻。
    pub created_at: OffsetDateTime,
    /// 账号行最后一次被改的时刻 —— 用户名 / 邮箱 / 状态等 `users` 表上的字段;改密码、改角色不算。
    /// 新建时等于 `created_at`(PG 由 `users` 表的触发器维护)。
    pub updated_at: OffsetDateTime,
}

impl User {
    /// 新账号:没有邮箱、未验证、没有手机号,`updated_at` = `created_at`;按需再改公开字段
    /// (或接 [`Self::with_phone`])。给自己实现 [`UserRepo`] 的调用方用。
    #[must_use]
    pub fn new(id: Uuid, username: String, created_at: OffsetDateTime) -> Self {
        Self {
            id,
            username,
            email: None,
            email_verified: false,
            phone: None,
            created_at,
            updated_at: created_at,
        }
    }

    /// 带上手机号(E.164)。
    #[must_use]
    pub fn with_phone(self, phone: String) -> Self {
        Self {
            phone: Some(phone),
            ..self
        }
    }
}

/// 账号现在的密码是哪来的。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PasswordOrigin {
    /// 没有密码(手机号注册、还没设)。
    Missing,
    /// 一键注册时替用户随机生成的,还没换过。
    Generated,
    /// 自己设的(管理员重置的也算)。
    Chosen,
}

/// 账号的安全状况([`UserRepo::account_security`])。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AccountSecurity {
    /// 现在的密码是哪来的。
    pub password: PasswordOrigin,
    /// 一键生成的账号。
    pub quick_signup: bool,
    /// 一键生成的账号经 [`UserRepo::rename_quick_account`] 改过几次用户名。
    pub username_changes: u32,
}

impl AccountSecurity {
    /// 组装(给自己实现 [`UserRepo`] 的调用方用)。
    #[must_use]
    pub fn new(password: PasswordOrigin, quick_signup: bool, username_changes: u32) -> Self {
        Self {
            password,
            quick_signup,
            username_changes,
        }
    }
}

/// 用户 + 密码 hash —— **仅** `find_by_identifier` 返回(登录验密用)。绝不进 DTO / 日志 / 响应。
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub struct UserWithHash {
    /// 用户。
    pub user: User,
    /// 密码的 PHC 串。
    pub password_hash: String,
}

impl UserWithHash {
    /// 组装(给自己实现 [`UserRepo`] 的调用方用)。
    #[must_use]
    pub fn new(user: User, password_hash: String) -> Self {
        Self {
            user,
            password_hash,
        }
    }
}

/// 手写 `Debug`:密码 hash 不进日志。
impl fmt::Debug for UserWithHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserWithHash")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

/// 用户 + 平台角色名([`UserRepo::find_with_roles`],`/me` 用)。
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct UserWithRoles {
    /// 用户。
    pub user: User,
    /// 存活的**平台**角色名(按名排序)。
    pub roles: Vec<String>,
}

impl UserWithRoles {
    /// 组装(给自己实现 [`UserRepo`] 的调用方用)。
    #[must_use]
    pub fn new(user: User, roles: Vec<String>) -> Self {
        Self { user, roles }
    }
}

/// admin 用户列表读模型。比 `User` 多 `roles`(平台角色名),不含审计写字段。
/// `roles` 映射 PG `text[]`(相关子查询聚合、按名排序);内存实现同样按名排序以保 parity。
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct UserListRow {
    /// 账号 id。
    pub id: Uuid,
    /// 用户名。
    pub username: String,
    /// 邮箱。
    pub email: Option<String>,
    /// 邮箱是否已验证。
    pub email_verified: bool,
    /// 手机号(E.164);没绑定为 `None`。
    pub phone: Option<String>,
    /// 建号时刻。
    pub created_at: OffsetDateTime,
    /// 账号行最后一次被改的时刻(同 [`User::updated_at`]:改密码、改角色不算)。
    pub updated_at: OffsetDateTime,
    /// 存活的**平台**角色名(按名排序)。
    pub roles: Vec<String>,
}

impl UserListRow {
    /// 由用户和它的平台角色名组装(给自己实现 [`UserRepo`] 的调用方用)。
    #[must_use]
    pub fn new(user: User, roles: Vec<String>) -> Self {
        Self {
            id: user.id,
            username: user.username,
            email: user.email,
            email_verified: user.email_verified,
            phone: user.phone,
            created_at: user.created_at,
            updated_at: user.updated_at,
            roles,
        }
    }
}

/// 列表过滤。`None` / 空 `Vec` = 不过滤该维度。
#[derive(Clone, Debug, Default, PartialEq)]
#[allow(
    clippy::exhaustive_structs,
    reason = "指南 non_exhaustive 结构体条款的 FRU 例外(也是「Options structs should implement \
              Default」说的选项结构体):调用方用 ..Default::default() 构造"
)]
pub struct UserListFilter {
    /// username 子串模糊(大小写不敏感)。
    pub username: Option<String>,
    /// 平台角色名有交集。
    pub roles_any: Vec<String>,
    /// 平台角色名无交集。
    pub roles_none: Vec<String>,
    /// 建号时刻下界(含)。
    pub created_from: Option<OffsetDateTime>,
    /// 建号时刻上界(含)。
    pub created_to: Option<OffsetDateTime>,
}

/// 列表排序键。
#[derive(Clone, Copy, Debug, PartialEq)]
#[non_exhaustive]
pub enum UserSortBy {
    /// 建号时刻。
    CreatedAt,
    /// 账号行最后修改时刻([`User::updated_at`])。并列时按 id 兜底、cursor 分页按 id keyset,都同 `CreatedAt`;
    /// 但 id 和 `updated_at` 不同序,按它排序的列表翻页请用 [`ListPage::Offset`]。
    UpdatedAt,
    /// 用户名(字节序)。
    Username,
    /// 邮箱(字节序,没有邮箱的排最后)。
    Email,
    /// 账号 id(v7,先建的在前)。cursor 分页的游标就是 id,只有按它排序时翻页才保证一个不漏、一个不重,
    /// 所以顺序读完整张表(如重建投影)用它:PG 上每页是一次索引范围扫描,翻到多深都一样快。
    Id,
}

/// 用户仓储端口。写操作的 `by` = 审计主体(created_by / updated_by),由调用方(app)传入。
///
/// 只遍历的参数(`ids` / `role_ids`)用切片而非 `impl IntoIterator`:trait 要保持 dyn 兼容
/// (`Arc<dyn UserRepo>` 运行时二选一实现),泛型方法会破坏 dyn 兼容(指南「Generics versus dyn Trait」);
/// 返回 `Vec`:实现天然从数据库取回成 `Vec`(指南「Iterators vs. owned collections」例外)。
#[async_trait]
pub trait UserRepo: Send + Sync {
    /// 同事务建 user + user_password(凭据分表)。username 或 email 已被存活用户占用 → `Conflict`。
    async fn create(&self, user: NewUser<'_>, by: Option<&str>) -> Result<User, IdmError>;

    /// 按 identifier(username 或 email)查存活用户 + 密码 hash(登录用)。
    /// 一个人的用户名恰好是另一个人的邮箱时给邮箱的主人:不能靠起名挡住别人用邮箱登录。
    /// 不存在 → `None`(防枚举,由 service 统一成 401)。
    async fn find_by_identifier(&self, identifier: &str) -> Result<Option<UserWithHash>, IdmError>;

    /// 按 id 查存活用户。不存在 / 已软删 → `NotFound`。
    async fn find_by_id(&self, id: Uuid) -> Result<User, IdmError>;

    /// 按 id 查存活用户,连同他的平台角色名(口径同 [`RoleRepo::roles_for_user`])。不存在 / 已软删 → `NotFound`。
    ///
    /// `roles` 给默认实现用(先 [`Self::find_by_id`] 再查角色);PG 实现覆盖成一条 SQL,直接读同库的角色表。
    async fn find_with_roles(
        &self,
        id: Uuid,
        roles: &dyn RoleRepo,
    ) -> Result<UserWithRoles, IdmError> {
        let user = self.find_by_id(id).await?;
        let roles = roles.roles_for_user(id).await?;
        Ok(UserWithRoles::new(user, roles))
    }

    /// 按 id **批量**查存活用户(跨模块富化的根原语:如 widget 列表补 created_by 的 username)。
    /// 一条 SQL(`WHERE id = ANY($1)`)解 N+1;查不到的 id 不在结果里(交调用方降级)。
    async fn find_by_ids(&self, ids: &[Uuid]) -> Result<Vec<User>, IdmError>;

    /// **全量更新** username / email(PUT 语义:都替换;`email = None` 即清空)。
    /// 邮箱换了(或清空)会把 email_verified 置 false;和原来一样则保留验证状态。冲突 → `Conflict`;已软删 → `NotFound`。
    async fn update(
        &self,
        id: Uuid,
        username: &str,
        email: Option<&str>,
        by: Option<&str>,
    ) -> Result<User, IdmError>;

    /// 软删用户(注销)。已删 / 不存在 → `NotFound`。
    async fn soft_delete(&self, id: Uuid, by: Option<&str>) -> Result<(), IdmError>;

    /// 更新密码 hash(改密);之后就不再是自动生成的密码。
    async fn update_password(&self, user_id: Uuid, password_hash: &str) -> Result<(), IdmError>;

    /// 取存活用户的密码 hash(改密 / 删号验密用)。
    async fn password_hash(&self, user_id: Uuid) -> Result<Option<String>, IdmError>;

    /// admin 列表:过滤(username 模糊 / roles_any / roles_none / created 区间)+ 排序
    /// (`sort_by` × `direction`,email `NULLS LAST`,id 兜底;[`UserSortBy::Id`] 只按 id)+ 分页(offset +
    /// 可选总数 或 cursor keyset)。
    /// **只见存活用户**;`roles` 列 = 该用户存活的**平台**角色名(按名排序);`roles_any` / `roles_none`
    /// 也只按平台角色判定。`user_roles` 里租户作用域的行(迁移 0004 复制进默认租户后的残留)一概不看。
    async fn list(
        &self,
        filter: &UserListFilter,
        sort_by: UserSortBy,
        direction: SortDirection,
        page: &ListPage,
    ) -> Result<ListResult<UserListRow>, IdmError>;

    /// 原子建号 + 授平台角色(**一个事务**:users + user_password + user_roles)。
    /// username / email 已被存活用户占用 → `Conflict`;任一 role_id 不存在 → `NotFound`;失败整体回滚。
    async fn create_with_roles(
        &self,
        user: NewUser<'_>,
        role_ids: &[Uuid],
        by: Option<&str>,
    ) -> Result<User, IdmError>;

    /// **注册的原子单元**(一个事务:users + user_password + tenant_members + member_roles)。
    /// 租户存活且 active → 建号并把账号加为该租户 active 成员、授 `role_ids`(发 `user.created` +
    /// `tenant.member_added`);租户不存在 / 已软删 / 停用 → **只建账号**(只发 `user.created`,不报错)。
    /// username / email 已被占用 → `Conflict`;任一 role_id 不存在 → `NotFound`;失败整体回滚(不留账号)。
    async fn create_with_membership(
        &self,
        user: NewUser<'_>,
        tenant_id: Uuid,
        role_ids: &[Uuid],
        by: Option<&str>,
    ) -> Result<User, IdmError>;

    /// 按手机号(E.164,调用方已校验)查存活用户。不存在 / 已软删 → `None`。
    /// **不做所有权校验**:手机号是否属于调用者由消费方(短信验证码等)先确认。
    async fn find_by_phone(&self, phone: &str) -> Result<Option<User>, IdmError>;

    /// 按**已验证的**邮箱(小写,调用方已归一)查存活用户,没有密码的账号也查得到。
    /// 不存在 / 已软删 / 邮箱还没验证 → `None`(没验证的邮箱谁都能填,不能拿来认人)。
    async fn find_by_verified_email(&self, email: &str) -> Result<Option<User>, IdmError>;

    /// 把存活用户的邮箱设成 `email` 并标记为已验证(别的列不动),发 `user.updated`。
    /// 邮箱已被别的存活用户占用(不论验证没有)→ `Conflict`;不存在 / 已软删 → `NotFound`。
    /// **不做所有权校验**:邮箱是否属于调用者由消费方(邮件验证码等)先确认。
    async fn set_verified_email(
        &self,
        id: Uuid,
        email: &str,
        by: Option<&str>,
    ) -> Result<User, IdmError>;

    /// 把存活用户的手机号设成 `phone`(E.164,别的列不动),发 `user.updated`。
    /// 号码已被别的存活用户占用 → `Conflict`;不存在 / 已软删 → `NotFound`。**不做所有权校验**(同 [`Self::find_by_phone`])。
    async fn set_phone(&self, id: Uuid, phone: &str, by: Option<&str>) -> Result<User, IdmError>;

    /// **手机号注册的原子单元**(一个事务:users +(租户可加入时)tenant_members + member_roles),**不建密码**
    /// (没有 `user_password` 行:`find_by_identifier` / `password_hash` 查不到它的密码,之后经
    /// [`Self::set_initial_password`] 补设)。`tenant_id` 为 `Some` 且该租户存活、active → 把账号加为 active 成员、
    /// 授 `role_ids`(发 `user.created` + `tenant.member_added`,同 [`Self::create_with_membership`]);
    /// `None` / 租户不存在 / 已软删 / 停用 → **只建账号**(只发 `user.created`,`role_ids` 不看)。
    /// username 或 phone 已被存活用户占用 → `Conflict`;要加入租户时任一 role_id 不存在 → `NotFound`;
    /// 失败整体回滚(不留账号)。
    async fn create_phone_user_with_membership(
        &self,
        user: NewPhoneUser<'_>,
        tenant_id: Option<Uuid>,
        role_ids: &[Uuid],
        by: Option<&str>,
    ) -> Result<User, IdmError>;

    /// 给**还没有自己的密码**的存活用户写入密码 hash:没有密码的(手机号注册)补上,自动生成的(一键注册)换掉。
    /// 不发事件(同 `update_password`)。已有自己设的密码 → `Conflict`(改密走 `update_password`,要先验旧密码);不存在 / 已软删 → `NotFound`。
    /// 并发设置只有一个成功,其余 `Conflict`。
    async fn set_initial_password(
        &self,
        user_id: Uuid,
        password_hash: &str,
    ) -> Result<(), IdmError>;

    /// 存活用户的安全状况(密码是哪来的、是不是一键生成的、改过几次用户名)。不存在 / 已软删 → `NotFound`。
    async fn account_security(&self, id: Uuid) -> Result<AccountSecurity, IdmError>;

    /// 给一键生成的存活用户改用户名(别的列不动),改名次数 +1,发 `user.updated`;判断和改动是原子的。
    /// 不是一键生成的 / 已经改满 `max_changes` 次 → `Forbidden`;用户名已被别的存活用户占用 → `Conflict`;
    /// 不存在 / 已软删 → `NotFound`。
    async fn rename_quick_account(
        &self,
        id: Uuid,
        username: &str,
        max_changes: u32,
        by: Option<&str>,
    ) -> Result<User, IdmError>;
}

/// 转发实现:`Arc<dyn UserRepo>` / `Arc<具体仓储>` 也是 `UserRepo`(下游运行时二选一实现时用)。
#[async_trait]
impl<T: UserRepo + ?Sized> UserRepo for Arc<T> {
    async fn create(&self, user: NewUser<'_>, by: Option<&str>) -> Result<User, IdmError> {
        (**self).create(user, by).await
    }

    async fn find_by_identifier(&self, identifier: &str) -> Result<Option<UserWithHash>, IdmError> {
        (**self).find_by_identifier(identifier).await
    }

    async fn find_by_id(&self, id: Uuid) -> Result<User, IdmError> {
        (**self).find_by_id(id).await
    }

    async fn find_with_roles(
        &self,
        id: Uuid,
        roles: &dyn RoleRepo,
    ) -> Result<UserWithRoles, IdmError> {
        (**self).find_with_roles(id, roles).await
    }

    async fn find_by_ids(&self, ids: &[Uuid]) -> Result<Vec<User>, IdmError> {
        (**self).find_by_ids(ids).await
    }

    async fn update(
        &self,
        id: Uuid,
        username: &str,
        email: Option<&str>,
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        (**self).update(id, username, email, by).await
    }

    async fn soft_delete(&self, id: Uuid, by: Option<&str>) -> Result<(), IdmError> {
        (**self).soft_delete(id, by).await
    }

    async fn update_password(&self, user_id: Uuid, password_hash: &str) -> Result<(), IdmError> {
        (**self).update_password(user_id, password_hash).await
    }

    async fn password_hash(&self, user_id: Uuid) -> Result<Option<String>, IdmError> {
        (**self).password_hash(user_id).await
    }

    async fn list(
        &self,
        filter: &UserListFilter,
        sort_by: UserSortBy,
        direction: SortDirection,
        page: &ListPage,
    ) -> Result<ListResult<UserListRow>, IdmError> {
        (**self).list(filter, sort_by, direction, page).await
    }

    async fn create_with_roles(
        &self,
        user: NewUser<'_>,
        role_ids: &[Uuid],
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        (**self).create_with_roles(user, role_ids, by).await
    }

    async fn create_with_membership(
        &self,
        user: NewUser<'_>,
        tenant_id: Uuid,
        role_ids: &[Uuid],
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        (**self)
            .create_with_membership(user, tenant_id, role_ids, by)
            .await
    }
    async fn find_by_phone(&self, phone: &str) -> Result<Option<User>, IdmError> {
        (**self).find_by_phone(phone).await
    }

    async fn find_by_verified_email(&self, email: &str) -> Result<Option<User>, IdmError> {
        (**self).find_by_verified_email(email).await
    }

    async fn set_verified_email(
        &self,
        id: Uuid,
        email: &str,
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        (**self).set_verified_email(id, email, by).await
    }

    async fn set_phone(&self, id: Uuid, phone: &str, by: Option<&str>) -> Result<User, IdmError> {
        (**self).set_phone(id, phone, by).await
    }

    async fn create_phone_user_with_membership(
        &self,
        user: NewPhoneUser<'_>,
        tenant_id: Option<Uuid>,
        role_ids: &[Uuid],
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        (**self)
            .create_phone_user_with_membership(user, tenant_id, role_ids, by)
            .await
    }

    async fn set_initial_password(
        &self,
        user_id: Uuid,
        password_hash: &str,
    ) -> Result<(), IdmError> {
        (**self).set_initial_password(user_id, password_hash).await
    }

    async fn account_security(&self, id: Uuid) -> Result<AccountSecurity, IdmError> {
        (**self).account_security(id).await
    }

    async fn rename_quick_account(
        &self,
        id: Uuid,
        username: &str,
        max_changes: u32,
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        (**self)
            .rename_quick_account(id, username, max_changes, by)
            .await
    }
}

/// 转发实现:同 `Arc<T>`,给独占所有权的 `Box<dyn UserRepo>` / `Box<具体实现>` 用。**每个方法都转发**。
#[async_trait]
impl<T: UserRepo + ?Sized> UserRepo for Box<T> {
    async fn create(&self, user: NewUser<'_>, by: Option<&str>) -> Result<User, IdmError> {
        (**self).create(user, by).await
    }

    async fn find_by_identifier(&self, identifier: &str) -> Result<Option<UserWithHash>, IdmError> {
        (**self).find_by_identifier(identifier).await
    }

    async fn find_by_id(&self, id: Uuid) -> Result<User, IdmError> {
        (**self).find_by_id(id).await
    }

    async fn find_with_roles(
        &self,
        id: Uuid,
        roles: &dyn RoleRepo,
    ) -> Result<UserWithRoles, IdmError> {
        (**self).find_with_roles(id, roles).await
    }

    async fn find_by_ids(&self, ids: &[Uuid]) -> Result<Vec<User>, IdmError> {
        (**self).find_by_ids(ids).await
    }

    async fn update(
        &self,
        id: Uuid,
        username: &str,
        email: Option<&str>,
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        (**self).update(id, username, email, by).await
    }

    async fn soft_delete(&self, id: Uuid, by: Option<&str>) -> Result<(), IdmError> {
        (**self).soft_delete(id, by).await
    }

    async fn update_password(&self, user_id: Uuid, password_hash: &str) -> Result<(), IdmError> {
        (**self).update_password(user_id, password_hash).await
    }

    async fn password_hash(&self, user_id: Uuid) -> Result<Option<String>, IdmError> {
        (**self).password_hash(user_id).await
    }

    async fn list(
        &self,
        filter: &UserListFilter,
        sort_by: UserSortBy,
        direction: SortDirection,
        page: &ListPage,
    ) -> Result<ListResult<UserListRow>, IdmError> {
        (**self).list(filter, sort_by, direction, page).await
    }

    async fn create_with_roles(
        &self,
        user: NewUser<'_>,
        role_ids: &[Uuid],
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        (**self).create_with_roles(user, role_ids, by).await
    }

    async fn create_with_membership(
        &self,
        user: NewUser<'_>,
        tenant_id: Uuid,
        role_ids: &[Uuid],
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        (**self)
            .create_with_membership(user, tenant_id, role_ids, by)
            .await
    }
    async fn find_by_phone(&self, phone: &str) -> Result<Option<User>, IdmError> {
        (**self).find_by_phone(phone).await
    }

    async fn find_by_verified_email(&self, email: &str) -> Result<Option<User>, IdmError> {
        (**self).find_by_verified_email(email).await
    }

    async fn set_verified_email(
        &self,
        id: Uuid,
        email: &str,
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        (**self).set_verified_email(id, email, by).await
    }

    async fn set_phone(&self, id: Uuid, phone: &str, by: Option<&str>) -> Result<User, IdmError> {
        (**self).set_phone(id, phone, by).await
    }

    async fn create_phone_user_with_membership(
        &self,
        user: NewPhoneUser<'_>,
        tenant_id: Option<Uuid>,
        role_ids: &[Uuid],
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        (**self)
            .create_phone_user_with_membership(user, tenant_id, role_ids, by)
            .await
    }

    async fn set_initial_password(
        &self,
        user_id: Uuid,
        password_hash: &str,
    ) -> Result<(), IdmError> {
        (**self).set_initial_password(user_id, password_hash).await
    }

    async fn account_security(&self, id: Uuid) -> Result<AccountSecurity, IdmError> {
        (**self).account_security(id).await
    }

    async fn rename_quick_account(
        &self,
        id: Uuid,
        username: &str,
        max_changes: u32,
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        (**self)
            .rename_quick_account(id, username, max_changes, by)
            .await
    }
}

#[cfg(test)]
mod tests {
    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::{User, UserListRow};

    #[test]
    fn new_user_starts_with_updated_at_equal_to_created_at() {
        let created_at = OffsetDateTime::now_utc();
        let user = User::new(Uuid::from_u128(1), "alice".to_owned(), created_at)
            .with_phone("+8613800000000".to_owned());
        assert_eq!(
            user.updated_at, created_at,
            "新账号 updated_at = created_at"
        );

        let mut edited = user;
        edited.updated_at = created_at + time::Duration::seconds(5);
        let row = UserListRow::new(edited, vec!["admin".to_owned()]);
        assert_eq!(row.created_at, created_at);
        assert_eq!(
            row.updated_at,
            created_at + time::Duration::seconds(5),
            "列表行照搬 updated_at"
        );
    }
}
