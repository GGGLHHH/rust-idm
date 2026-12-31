//! [`UserRepo`] 的 Postgres 实现(users + user_password)—— sea-query 构建 + sqlx 执行。
//! 约定(连接、事务、outbox)与共用的件见 [`pg_support`](super::pg_support)。

use async_trait::async_trait;
use sea_query::extension::postgres::PgExpr;
use sea_query::{
    Alias, Condition, Expr, ExprTrait, NullOrdering, OnConflict, Order, PostgresQueryBuilder,
    Query, SelectStatement,
};
use sea_query_sqlx::SqlxBinder;
use serde_json::json;
use sqlx::{AssertSqlSafe, PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use super::list_page::{ListPage, ListResult, SortDirection};
use super::pg_schema::{Roles, TenantMembers, UserPassword, UserRoles, Users};
use super::role_repo::RoleRepo;
use super::user_repo::{
    AccountSecurity, NewPhoneUser, NewUser, PasswordOrigin, User, UserListFilter, UserListRow,
    UserRepo, UserSortBy, UserWithHash, UserWithRoles,
};
use super::{event_payload, pg_support};
use crate::idm_error::IdmError;
use crate::tenant::MemberKey;

/// 用户名 / 邮箱撞存活唯一索引时的冲突消息(与内存实现同文)。
const USER_TAKEN: &str = "Username or email already taken";
/// 绑定的手机号已被别的存活用户占用的冲突消息(与内存实现同文)。
const PHONE_TAKEN: &str = "Phone already taken";
/// 手机号建号时用户名 / 手机号撞存活唯一索引的冲突消息(与内存实现同文)。
const PHONE_USER_TAKEN: &str = "Username or phone already taken";
/// 绑定的邮箱已被别的存活用户占用的冲突消息(与内存实现同文)。
const EMAIL_TAKEN: &str = "Email already taken";
/// 改用户名时撞存活唯一索引的冲突消息(与内存实现同文)。
const USERNAME_TAKEN: &str = "Username already taken";
/// 设初始密码时已有密码的冲突消息(与内存实现同文)。
const PASSWORD_ALREADY_SET: &str = "Password already set";

/// `users` 表的读回行(id / username / email / email_verified / phone / created_at / updated_at),转 [`User`]。
#[derive(sqlx::FromRow)]
struct UserRow {
    id: Uuid,
    username: String,
    email: Option<String>,
    email_verified: bool,
    phone: Option<String>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

impl From<UserRow> for User {
    fn from(row: UserRow) -> Self {
        User {
            id: row.id,
            username: row.username,
            email: row.email,
            email_verified: row.email_verified,
            phone: row.phone,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// `account_security` 的读回行;没有 `user_password` 行时 `password_generated` 为空。
#[derive(sqlx::FromRow)]
struct SecurityRow {
    password_generated: Option<bool>,
    quick_signup: bool,
    username_changes: i32,
}

/// 建 `users` 行要写的列:`NewUser` 和 `NewPhoneUser` 归一成它(密码另插 `user_password`)。
struct UserFields<'fields> {
    username: &'fields str,
    email: Option<&'fields str>,
    phone: Option<&'fields str>,
    quick_signup: bool,
    /// 撞唯一时的冲突消息。
    taken: &'static str,
}

/// 用户列 + `roles`(平台角色名 `text[]`)的读回行:admin 列表转 [`UserListRow`],`find_with_roles` 转 [`UserWithRoles`]。
#[derive(sqlx::FromRow)]
struct UserWithRolesRow {
    #[sqlx(flatten)]
    user: UserRow,
    roles: Vec<String>,
}

impl From<UserWithRolesRow> for UserListRow {
    fn from(row: UserWithRolesRow) -> Self {
        UserListRow::new(User::from(row.user), row.roles)
    }
}

impl From<UserWithRolesRow> for UserWithRoles {
    fn from(row: UserWithRolesRow) -> Self {
        UserWithRoles::new(User::from(row.user), row.roles)
    }
}

/// EXISTS/NOT EXISTS 子查询:该 user 拥有名在 `names` 里的存活**平台**角色。相关子查询(引用外层 `users.id`)。
fn user_has_role_subquery(names: &[String]) -> SelectStatement {
    let mut subquery = Query::select();
    subquery
        .expr(Expr::val(1))
        .from(UserRoles::Table)
        .inner_join(
            Roles::Table,
            Expr::col((Roles::Table, Roles::Id)).equals((UserRoles::Table, UserRoles::RoleId)),
        )
        .and_where(
            Expr::col((UserRoles::Table, UserRoles::UserId)).equals((Users::Table, Users::Id)),
        )
        .and_where(Expr::col((Roles::Table, Roles::DeletedAt)).is_null())
        // 只看平台角色:迁移 0004 把 user_roles **复制**进默认租户后,老账号的 user_roles 里还留着
        // 租户作用域的行(admin / user),它们不是平台角色,不能被平台账号列表的角色筛选命中。
        .and_where(Expr::col((Roles::Table, Roles::Scope)).eq("platform"))
        .and_where(Expr::col((Roles::Table, Roles::Name)).eq_any(names.iter().cloned()));
    subquery
}

/// 把 list 过滤条件(存活 + username 模糊 + created 区间 + roles_any/none)套到 select 上。
/// 主查询与 COUNT 查询共用,保证 total 与 rows 同一过滤口径。
fn apply_user_filters(query: &mut SelectStatement, filter: &UserListFilter) {
    query.and_where(Expr::col((Users::Table, Users::DeletedAt)).is_null());
    if let Some(username) = &filter.username {
        // 转义 LIKE 元字符(\ % _),让用户输入按字面子串匹配,与内存 `contains` 对齐。
        // PG 默认 LIKE 转义符是 \,故 \% \_ 即字面百分号/下划线。
        let escaped = username
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        query.and_where(Expr::col((Users::Table, Users::Username)).ilike(format!("%{escaped}%")));
    }
    if let Some(from) = filter.created_from {
        query.and_where(Expr::col((Users::Table, Users::CreatedAt)).gte(from));
    }
    if let Some(to) = filter.created_to {
        query.and_where(Expr::col((Users::Table, Users::CreatedAt)).lte(to));
    }
    if !filter.roles_any.is_empty() {
        query.and_where(Expr::exists(user_has_role_subquery(&filter.roles_any)));
    }
    if !filter.roles_none.is_empty() {
        query.and_where(Expr::not_exists(user_has_role_subquery(&filter.roles_none)));
    }
}

/// 建号四处共用:在调用方事务里插一行 users,返回新用户。username / email / phone 撞存活唯一索引 → `Conflict`
/// (消息取 `fields.taken`)。
async fn insert_user(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    fields: UserFields<'_>,
    by: Option<&str>,
) -> Result<User, IdmError> {
    let (users_sql, users_values) = Query::insert()
        .into_table(Users::Table)
        .columns([
            Users::Id,
            Users::Username,
            Users::Email,
            Users::Phone,
            Users::QuickSignup,
            Users::CreatedBy,
            Users::UpdatedBy,
        ])
        .values_panic([
            id.into(),
            fields.username.to_owned().into(),
            fields.email.map(str::to_owned).into(),
            fields.phone.map(str::to_owned).into(),
            fields.quick_signup.into(),
            by.into(),
            by.into(),
        ])
        .returning(Query::returning().columns([
            Users::Id,
            Users::Username,
            Users::Email,
            Users::EmailVerified,
            Users::Phone,
            Users::CreatedAt,
            Users::UpdatedAt,
        ]))
        .build_sqlx(PostgresQueryBuilder);
    let row: UserRow = sqlx::query_as_with(AssertSqlSafe(users_sql), users_values)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| pg_support::map_unique(e, fields.taken))?;
    Ok(User::from(row))
}

/// 带密码建号三处(create / create_with_roles / create_with_membership)共用:在调用方事务里插 users +
/// user_password(凭据分表),返回新用户。username / email 撞存活唯一索引 → `Conflict`。
async fn insert_user_with_password(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    new_user: NewUser<'_>,
    by: Option<&str>,
) -> Result<User, IdmError> {
    let fields = UserFields {
        username: new_user.username,
        email: new_user.email,
        phone: None,
        quick_signup: new_user.quick_signup,
        taken: USER_TAKEN,
    };
    let user = insert_user(tx, id, fields, by).await?;

    let (password_sql, password_values) = Query::insert()
        .into_table(UserPassword::Table)
        .columns([
            UserPassword::UserId,
            UserPassword::PasswordHash,
            UserPassword::Generated,
        ])
        .values_panic([
            id.into(),
            new_user.password_hash.to_owned().into(),
            new_user.quick_signup.into(),
        ])
        .build_sqlx(PostgresQueryBuilder);
    sqlx::query_with(AssertSqlSafe(password_sql), password_values)
        .execute(&mut **tx)
        .await
        .map_err(|e| IdmError::Internal(e.into()))?;
    Ok(user)
}

/// 注册时在调用方事务里把刚建的账号加入 `tenant_id`:租户存活且 active(`FOR SHARE` 挡住同时进行的软删 /
/// 停用)→ 插 tenant_members + member_roles、发 `tenant.member_added`,返回 `true`;否则什么都不写,返回 `false`
/// (只建账号)。任一 role_id 不存在 → FK → `NotFound`。
async fn join_signup_tenant(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    user_id: Uuid,
    role_ids: &[Uuid],
    by: Option<&str>,
) -> Result<bool, IdmError> {
    let joinable: Option<i32> = sqlx::query_scalar(
        "select 1 from tenants where id = $1 and deleted_at is null and status = 'active' for share",
    )
    .bind(tenant_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(pg_support::internal)?;
    if joinable.is_none() {
        return Ok(false);
    }
    let (member_sql, member_values) = Query::insert()
        .into_table(TenantMembers::Table)
        .columns([
            TenantMembers::TenantId,
            TenantMembers::UserId,
            TenantMembers::AddedBy,
        ])
        .values_panic([tenant_id.into(), user_id.into(), by.into()])
        .build_sqlx(PostgresQueryBuilder);
    sqlx::query_with(AssertSqlSafe(member_sql), member_values)
        .execute(&mut **tx)
        .await
        .map_err(pg_support::internal)?;
    let member = MemberKey { tenant_id, user_id };
    pg_support::insert_member_roles(tx, member, role_ids, by).await?;
    let membership = pg_support::fetch_membership(&mut **tx, member)
        .await?
        .ok_or_else(|| IdmError::Internal(anyhow::anyhow!("刚插入的成员读不回")))?;
    pg_support::emit_outbox(
        tx,
        "tenant.member_added",
        tenant_id,
        event_payload::member_added(
            tenant_id,
            user_id,
            membership.status,
            &membership.roles,
            membership.added_at,
        ),
    )
    .await?;
    Ok(true)
}

/// 用户仓储的 Postgres 实现。连接池的 role 须以 idm schema 为 search_path。
#[derive(Clone, Debug)]
pub struct PgUserRepo {
    pool: PgPool,
}

impl PgUserRepo {
    /// 用 idm 的连接池建仓储。
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

/// find_by_identifier 的 join 行(users + user_password 扁平),转 `UserWithHash`。
#[derive(sqlx::FromRow)]
struct UserHashRow {
    id: Uuid,
    username: String,
    email: Option<String>,
    email_verified: bool,
    phone: Option<String>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
    password_hash: String,
}

#[async_trait]
impl UserRepo for PgUserRepo {
    #[tracing::instrument(name = "pg.users.create", skip_all)]
    async fn create(&self, new_user: NewUser<'_>, by: Option<&str>) -> Result<User, IdmError> {
        let id = Uuid::now_v7();
        // 同事务:users + user_password,任一失败回滚(凭据分表不会半截)。
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;

        let user = insert_user_with_password(&mut tx, id, new_user, by).await?;

        pg_support::emit_outbox(
            &mut tx,
            "user.created",
            user.id,
            event_payload::user_created(&user, &[]),
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;
        Ok(user)
    }

    #[tracing::instrument(name = "pg.users.find_by_identifier", skip_all)]
    async fn find_by_identifier(&self, identifier: &str) -> Result<Option<UserWithHash>, IdmError> {
        // WHERE (username = $ OR email = $) AND deleted_at IS NULL ORDER BY email = $ DESC NULLS LAST LIMIT 1
        let (sql, values) = Query::select()
            .column((Users::Table, Users::Id))
            .column((Users::Table, Users::Username))
            .column((Users::Table, Users::Email))
            .column((Users::Table, Users::EmailVerified))
            .column((Users::Table, Users::Phone))
            .column((Users::Table, Users::CreatedAt))
            .column((Users::Table, Users::UpdatedAt))
            .column((UserPassword::Table, UserPassword::PasswordHash))
            .from(Users::Table)
            .inner_join(
                UserPassword::Table,
                Expr::col((UserPassword::Table, UserPassword::UserId))
                    .equals((Users::Table, Users::Id)),
            )
            .cond_where(
                Condition::any()
                    .add(Expr::col((Users::Table, Users::Username)).eq(identifier))
                    .add(Expr::col((Users::Table, Users::Email)).eq(identifier)),
            )
            .and_where(Expr::col((Users::Table, Users::DeletedAt)).is_null())
            .order_by_expr_with_nulls(
                Expr::col((Users::Table, Users::Email)).eq(identifier),
                Order::Desc,
                NullOrdering::Last,
            )
            .limit(1)
            .build_sqlx(PostgresQueryBuilder);
        let row: Option<UserHashRow> = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;
        Ok(row.map(|row| UserWithHash {
            user: User {
                id: row.id,
                username: row.username,
                email: row.email,
                email_verified: row.email_verified,
                phone: row.phone,
                created_at: row.created_at,
                updated_at: row.updated_at,
            },
            password_hash: row.password_hash,
        }))
    }

    #[tracing::instrument(name = "pg.users.find_by_phone", skip_all)]
    async fn find_by_phone(&self, phone: &str) -> Result<Option<User>, IdmError> {
        let (sql, values) = Query::select()
            .columns([
                Users::Id,
                Users::Username,
                Users::Email,
                Users::EmailVerified,
                Users::Phone,
                Users::CreatedAt,
                Users::UpdatedAt,
            ])
            .from(Users::Table)
            .and_where(Expr::col(Users::Phone).eq(phone))
            .and_where(Expr::col(Users::DeletedAt).is_null())
            .build_sqlx(PostgresQueryBuilder);
        let row: Option<UserRow> = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_optional(&self.pool)
            .await
            .map_err(pg_support::internal)?;
        Ok(row.map(User::from))
    }

    #[tracing::instrument(name = "pg.users.find_by_verified_email", skip_all)]
    async fn find_by_verified_email(&self, email: &str) -> Result<Option<User>, IdmError> {
        let (sql, values) = Query::select()
            .columns([
                Users::Id,
                Users::Username,
                Users::Email,
                Users::EmailVerified,
                Users::Phone,
                Users::CreatedAt,
                Users::UpdatedAt,
            ])
            .from(Users::Table)
            .and_where(Expr::col(Users::Email).eq(email))
            .and_where(Expr::col(Users::EmailVerified).eq(true))
            .and_where(Expr::col(Users::DeletedAt).is_null())
            .build_sqlx(PostgresQueryBuilder);
        let row: Option<UserRow> = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_optional(&self.pool)
            .await
            .map_err(pg_support::internal)?;
        Ok(row.map(User::from))
    }

    #[tracing::instrument(name = "pg.users.set_verified_email", skip_all)]
    async fn set_verified_email(
        &self,
        id: Uuid,
        email: &str,
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        // 事务:UPDATE + emit outbox 同提交(同 update)。
        let mut tx = self.pool.begin().await.map_err(pg_support::internal)?;
        let (sql, values) = Query::update()
            .table(Users::Table)
            .value(Users::Email, email.to_owned())
            .value(Users::EmailVerified, true)
            .value(Users::UpdatedBy, by)
            .and_where(Expr::col(Users::Id).eq(id))
            .and_where(Expr::col(Users::DeletedAt).is_null())
            .returning(Query::returning().columns([
                Users::Id,
                Users::Username,
                Users::Email,
                Users::EmailVerified,
                Users::Phone,
                Users::CreatedAt,
                Users::UpdatedAt,
            ]))
            .build_sqlx(PostgresQueryBuilder);
        let row: UserRow = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| pg_support::map_unique(e, EMAIL_TAKEN))?
            .ok_or(IdmError::NotFound)?;
        let user = User::from(row);
        pg_support::emit_outbox(
            &mut tx,
            "user.updated",
            user.id,
            event_payload::user_updated(&user),
        )
        .await?;
        tx.commit().await.map_err(pg_support::internal)?;
        Ok(user)
    }

    #[tracing::instrument(name = "pg.users.set_phone", skip_all)]
    async fn set_phone(&self, id: Uuid, phone: &str, by: Option<&str>) -> Result<User, IdmError> {
        // 事务:UPDATE + emit outbox 同提交(同 update)。
        let mut tx = self.pool.begin().await.map_err(pg_support::internal)?;
        let row: UserRow = sqlx::query_as(
            "update users set phone = $2, updated_by = $3 where id = $1 and deleted_at is null \
             returning id, username, email, email_verified, phone, created_at, updated_at",
        )
        .bind(id)
        .bind(phone)
        .bind(by)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| pg_support::map_unique(e, PHONE_TAKEN))?
        .ok_or(IdmError::NotFound)?;
        let user = User::from(row);
        pg_support::emit_outbox(
            &mut tx,
            "user.updated",
            user.id,
            event_payload::user_updated(&user),
        )
        .await?;
        tx.commit().await.map_err(pg_support::internal)?;
        Ok(user)
    }

    #[tracing::instrument(name = "pg.users.find_by_id", skip_all)]
    async fn find_by_id(&self, id: Uuid) -> Result<User, IdmError> {
        let (sql, values) = Query::select()
            .columns([
                Users::Id,
                Users::Username,
                Users::Email,
                Users::EmailVerified,
                Users::Phone,
                Users::CreatedAt,
                Users::UpdatedAt,
            ])
            .from(Users::Table)
            .and_where(Expr::col(Users::Id).eq(id))
            .and_where(Expr::col(Users::DeletedAt).is_null())
            .build_sqlx(PostgresQueryBuilder);
        let row: UserRow = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| IdmError::Internal(e.into()))?
            .ok_or(IdmError::NotFound)?;
        Ok(User::from(row))
    }

    #[tracing::instrument(name = "pg.users.find_with_roles", skip_all)]
    async fn find_with_roles(
        &self,
        id: Uuid,
        _roles: &dyn RoleRepo,
    ) -> Result<UserWithRoles, IdmError> {
        // user_roles / roles 和 users 同库:子查询一起读,不经角色仓储。
        const SQL: &str = concat!(
            "select users.id, users.username, users.email, users.email_verified, users.phone, \
                    users.created_at, users.updated_at, ",
            pg_support::platform_roles!("users.id"),
            " as roles from users where users.id = $1 and users.deleted_at is null"
        );
        let row: UserWithRolesRow = sqlx::query_as(SQL)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(pg_support::internal)?
            .ok_or(IdmError::NotFound)?;
        Ok(UserWithRoles::from(row))
    }

    #[tracing::instrument(name = "pg.users.find_by_ids", skip_all)]
    async fn find_by_ids(&self, ids: &[Uuid]) -> Result<Vec<User>, IdmError> {
        if ids.is_empty() {
            return Ok(Vec::new()); // 空集省一次查询
        }
        let (sql, values) = Query::select()
            .columns([
                Users::Id,
                Users::Username,
                Users::Email,
                Users::EmailVerified,
                Users::Phone,
                Users::CreatedAt,
                Users::UpdatedAt,
            ])
            .from(Users::Table)
            .and_where(Expr::col(Users::Id).eq_any(ids.iter().copied()))
            .and_where(Expr::col(Users::DeletedAt).is_null())
            .build_sqlx(PostgresQueryBuilder);
        let rows: Vec<UserRow> = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;
        let users: Vec<User> = rows.into_iter().map(User::from).collect();
        Ok(users)
    }

    #[tracing::instrument(name = "pg.users.update", skip_all)]
    async fn update(
        &self,
        id: Uuid,
        username: &str,
        email: Option<&str>,
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        // 事务:UPDATE + emit outbox 同提交(镜像 create/soft_delete)。
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;

        // PUT 全量替换:username/email 都 set(email 含清空 null)。邮箱换了就重置 email_verified,没换则保留
        // (SET 右边读到的是旧行;清空时 `is not distinct from` 不成立于有值的旧行,照样重置)。
        let (sql, values) = Query::update()
            .table(Users::Table)
            .value(Users::Username, username.to_owned())
            .value(Users::Email, email.map(str::to_owned))
            .value(
                Users::EmailVerified,
                Expr::cust_with_values(
                    r#""email_verified" and "email" is not distinct from $1"#,
                    [email.map(str::to_owned)],
                ),
            )
            .value(Users::UpdatedBy, by)
            .and_where(Expr::col(Users::Id).eq(id))
            .and_where(Expr::col(Users::DeletedAt).is_null())
            .returning(Query::returning().columns([
                Users::Id,
                Users::Username,
                Users::Email,
                Users::EmailVerified,
                Users::Phone,
                Users::CreatedAt,
                Users::UpdatedAt,
            ]))
            .build_sqlx(PostgresQueryBuilder);
        let row: UserRow = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| pg_support::map_unique(e, USER_TAKEN))?
            .ok_or(IdmError::NotFound)?;
        let user = User::from(row);

        pg_support::emit_outbox(
            &mut tx,
            "user.updated",
            user.id,
            event_payload::user_updated(&user),
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;
        Ok(user)
    }

    #[tracing::instrument(name = "pg.users.soft_delete", skip_all)]
    async fn soft_delete(&self, id: Uuid, by: Option<&str>) -> Result<(), IdmError> {
        // 事务:UPDATE + emit outbox 同提交。
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;

        let (sql, values) = Query::update()
            .table(Users::Table)
            .value(Users::DeletedAt, OffsetDateTime::now_utc())
            .value(Users::UpdatedBy, by)
            .and_where(Expr::col(Users::Id).eq(id))
            .and_where(Expr::col(Users::DeletedAt).is_null())
            .build_sqlx(PostgresQueryBuilder);
        let result = sqlx::query_with(AssertSqlSafe(sql), values)
            .execute(&mut *tx)
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;
        if result.rows_affected() == 0 {
            return Err(IdmError::NotFound);
        }

        pg_support::emit_outbox(&mut tx, "user.deleted", id, json!({ "user_id": id })).await?;

        tx.commit()
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;
        Ok(())
    }

    #[tracing::instrument(name = "pg.users.update_password", skip_all)]
    async fn update_password(&self, user_id: Uuid, password_hash: &str) -> Result<(), IdmError> {
        let (sql, values) = Query::update()
            .table(UserPassword::Table)
            .value(UserPassword::PasswordHash, password_hash.to_owned())
            .value(UserPassword::PasswordUpdatedAt, OffsetDateTime::now_utc())
            .value(UserPassword::Generated, false)
            .and_where(Expr::col(UserPassword::UserId).eq(user_id))
            .build_sqlx(PostgresQueryBuilder);
        sqlx::query_with(AssertSqlSafe(sql), values)
            .execute(&self.pool)
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;
        Ok(())
    }

    #[tracing::instrument(name = "pg.users.password_hash", skip_all)]
    async fn password_hash(&self, user_id: Uuid) -> Result<Option<String>, IdmError> {
        // 仅存活用户:join users 过滤 deleted_at
        let (sql, values) = Query::select()
            .column((UserPassword::Table, UserPassword::PasswordHash))
            .from(UserPassword::Table)
            .inner_join(
                Users::Table,
                Expr::col((Users::Table, Users::Id))
                    .equals((UserPassword::Table, UserPassword::UserId)),
            )
            .and_where(Expr::col((Users::Table, Users::Id)).eq(user_id))
            .and_where(Expr::col((Users::Table, Users::DeletedAt)).is_null())
            .build_sqlx(PostgresQueryBuilder);
        sqlx::query_scalar_with(AssertSqlSafe(sql), values)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| IdmError::Internal(e.into()))
    }

    #[tracing::instrument(name = "pg.users.set_initial_password", skip_all)]
    async fn set_initial_password(
        &self,
        user_id: Uuid,
        password_hash: &str,
    ) -> Result<(), IdmError> {
        // 一个事务:锁住存活用户行(FOR SHARE:挡住同时进行的软删)→ 写 user_password,已有自己设的密码即冲突。
        let mut tx = self.pool.begin().await.map_err(pg_support::internal)?;
        let alive: Option<i32> = sqlx::query_scalar(
            "select 1 from users where id = $1 and deleted_at is null for share",
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(pg_support::internal)?;
        if alive.is_none() {
            return Err(IdmError::NotFound);
        }
        // 已有行只在密码是自动生成的时候才换:并发的两次设置,后提交的那个写到 0 行 → Conflict。
        let written = sqlx::query(
            "insert into user_password (user_id, password_hash) values ($1, $2) \
             on conflict (user_id) do update \
             set password_hash = excluded.password_hash, password_updated_at = $3, generated = false \
             where user_password.generated",
        )
        .bind(user_id)
        .bind(password_hash)
        .bind(OffsetDateTime::now_utc())
        .execute(&mut *tx)
        .await
        .map_err(pg_support::internal)?;
        if written.rows_affected() == 0 {
            return Err(IdmError::Conflict(PASSWORD_ALREADY_SET.to_owned()));
        }
        tx.commit().await.map_err(pg_support::internal)?;
        Ok(())
    }

    #[tracing::instrument(name = "pg.users.account_security", skip_all)]
    async fn account_security(&self, id: Uuid) -> Result<AccountSecurity, IdmError> {
        let row: SecurityRow = sqlx::query_as(
            "select p.generated as password_generated, u.quick_signup, u.username_changes \
             from users u left join user_password p on p.user_id = u.id \
             where u.id = $1 and u.deleted_at is null",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(pg_support::internal)?
        .ok_or(IdmError::NotFound)?;
        let password = match row.password_generated {
            None => PasswordOrigin::Missing,
            Some(true) => PasswordOrigin::Generated,
            Some(false) => PasswordOrigin::Chosen,
        };
        let username_changes = u32::try_from(row.username_changes).unwrap_or(0);
        Ok(AccountSecurity::new(
            password,
            row.quick_signup,
            username_changes,
        ))
    }

    #[tracing::instrument(name = "pg.users.rename_quick_account", skip_all)]
    async fn rename_quick_account(
        &self,
        id: Uuid,
        username: &str,
        max_changes: u32,
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        // 事务:UPDATE + emit outbox 同提交(同 update)。次数在 WHERE 里判:并发改名不会超。
        let mut tx = self.pool.begin().await.map_err(pg_support::internal)?;
        let renamed: Option<UserRow> = sqlx::query_as(
            "update users \
             set username = $2, username_changes = username_changes + 1, updated_by = $4 \
             where id = $1 and deleted_at is null and quick_signup and username_changes < $3 \
             returning id, username, email, email_verified, phone, created_at, updated_at",
        )
        .bind(id)
        .bind(username)
        .bind(i64::from(max_changes))
        .bind(by)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| pg_support::map_unique(e, USERNAME_TAKEN))?;
        let Some(row) = renamed else {
            tx.rollback().await.map_err(pg_support::internal)?;
            // 账号不在 → NotFound;在,就是不能改(不是一键生成的 / 次数用完)。
            self.find_by_id(id).await?;
            return Err(IdmError::Forbidden);
        };
        let user = User::from(row);
        pg_support::emit_outbox(
            &mut tx,
            "user.updated",
            user.id,
            event_payload::user_updated(&user),
        )
        .await?;
        tx.commit().await.map_err(pg_support::internal)?;
        Ok(user)
    }

    #[tracing::instrument(name = "pg.users.create_with_roles", skip_all)]
    async fn create_with_roles(
        &self,
        new_user: NewUser<'_>,
        role_ids: &[Uuid],
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        let id = Uuid::now_v7();
        // 一个事务:users + user_password + user_roles,任一步失败整体回滚。
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;

        let user = insert_user_with_password(&mut tx, id, new_user, by).await?;

        if !role_ids.is_empty() {
            let mut query = Query::insert();
            query.into_table(UserRoles::Table).columns([
                UserRoles::UserId,
                UserRoles::RoleId,
                UserRoles::GrantedBy,
            ]);
            for role_id in role_ids {
                query.values_panic([id.into(), (*role_id).into(), by.into()]);
            }
            query.on_conflict(
                OnConflict::columns([UserRoles::UserId, UserRoles::RoleId])
                    .do_nothing()
                    .to_owned(),
            );
            let (roles_sql, roles_values) = query.build_sqlx(PostgresQueryBuilder);
            sqlx::query_with(AssertSqlSafe(roles_sql), roles_values)
                .execute(&mut *tx)
                .await
                .map_err(pg_support::map_fk_not_found)?;
        }

        let role_names = pg_support::resolve_role_names(&mut tx, role_ids).await?;
        pg_support::emit_outbox(
            &mut tx,
            "user.created",
            user.id,
            event_payload::user_created(&user, &role_names),
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;
        Ok(user)
    }

    #[tracing::instrument(name = "pg.users.create_with_membership", skip_all)]
    async fn create_with_membership(
        &self,
        new_user: NewUser<'_>,
        tenant_id: Uuid,
        role_ids: &[Uuid],
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        let id = Uuid::now_v7();
        // 一个事务:users + user_password +(租户可加入时)tenant_members + member_roles,任一步失败整体回滚。
        let mut tx = self.pool.begin().await.map_err(pg_support::internal)?;

        let user = insert_user_with_password(&mut tx, id, new_user, by).await?;

        pg_support::emit_outbox(
            &mut tx,
            "user.created",
            user.id,
            event_payload::user_created(&user, &[]),
        )
        .await?;

        // 租户须存活且 active;否则只建账号。
        join_signup_tenant(&mut tx, tenant_id, id, role_ids, by).await?;

        tx.commit().await.map_err(pg_support::internal)?;
        Ok(user)
    }

    #[tracing::instrument(name = "pg.users.create_phone_user_with_membership", skip_all)]
    async fn create_phone_user_with_membership(
        &self,
        new_user: NewPhoneUser<'_>,
        tenant_id: Option<Uuid>,
        role_ids: &[Uuid],
        by: Option<&str>,
    ) -> Result<User, IdmError> {
        let id = Uuid::now_v7();
        // 一个事务:users(不插 user_password)+(租户可加入时)tenant_members + member_roles。
        let mut tx = self.pool.begin().await.map_err(pg_support::internal)?;

        let fields = UserFields {
            username: new_user.username,
            email: None,
            phone: Some(new_user.phone),
            quick_signup: false,
            taken: PHONE_USER_TAKEN,
        };
        let user = insert_user(&mut tx, id, fields, by).await?;

        pg_support::emit_outbox(
            &mut tx,
            "user.created",
            user.id,
            event_payload::user_created(&user, &[]),
        )
        .await?;

        if let Some(tenant_id) = tenant_id {
            join_signup_tenant(&mut tx, tenant_id, id, role_ids, by).await?;
        }

        tx.commit().await.map_err(pg_support::internal)?;
        Ok(user)
    }

    #[tracing::instrument(name = "pg.users.list", skip_all)]
    async fn list(
        &self,
        filter: &UserListFilter,
        sort_by: UserSortBy,
        direction: SortDirection,
        page: &ListPage,
    ) -> Result<ListResult<UserListRow>, IdmError> {
        let order = match direction {
            SortDirection::Ascending => Order::Asc,
            SortDirection::Descending => Order::Desc,
        };
        // 排在 id 之前的排序键:字符串列(username/email)加 COLLATE "C" 强制字节序,与内存 str Ord parity
        // (否则 PG 按列 collation 可能大小写混排漂移)。created_at / updated_at 是时间戳,无 collation。
        // 按 id 排就只剩兜底的那个 id:ORDER BY 和 keyset 条件是同一个键,走索引顺序扫描,不用排序。
        let sort_expr = match sort_by {
            UserSortBy::Id => None,
            UserSortBy::CreatedAt => Some(Expr::col((Users::Table, Users::CreatedAt))),
            UserSortBy::UpdatedAt => Some(Expr::col((Users::Table, Users::UpdatedAt))),
            UserSortBy::Username => Some(Expr::cust(r#""users"."username" COLLATE "C""#)),
            UserSortBy::Email => Some(Expr::cust(r#""users"."email" COLLATE "C""#)),
        };

        let mut query = Query::select();
        query
            .column((Users::Table, Users::Id))
            .column((Users::Table, Users::Username))
            .column((Users::Table, Users::Email))
            .column((Users::Table, Users::EmailVerified))
            .column((Users::Table, Users::Phone))
            .column((Users::Table, Users::CreatedAt))
            .column((Users::Table, Users::UpdatedAt))
            .expr_as(
                Expr::cust(pg_support::platform_roles!("users.id")),
                Alias::new("roles"),
            )
            .from(Users::Table);
        apply_user_filters(&mut query, filter);

        // cursor keyset:id 相对 after(direction 决定方向)。
        if let ListPage::Cursor {
            after: Some(after), ..
        } = page
        {
            let keyset = match direction {
                SortDirection::Ascending => Expr::col((Users::Table, Users::Id)).gt(*after),
                SortDirection::Descending => Expr::col((Users::Table, Users::Id)).lt(*after),
            };
            query.and_where(keyset);
        }

        if let Some(sort_expr) = sort_expr {
            query.order_by_expr_with_nulls(sort_expr, order.clone(), NullOrdering::Last);
        }
        // 不写 NULLS LAST:主键没有空值,而倒序写了它就和 users_alive_id_idx (id desc) 对不上。
        query.order_by((Users::Table, Users::Id), order);

        match page {
            ListPage::Offset { offset, limit, .. } => {
                query.limit(*limit).offset(*offset);
            }
            ListPage::Cursor { limit, .. } => {
                query.limit(*limit + 1);
            }
        }

        let (sql, values) = query.build_sqlx(PostgresQueryBuilder);
        let rows: Vec<UserWithRolesRow> = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;
        let rows: Vec<UserListRow> = rows.into_iter().map(UserListRow::from).collect();

        match page {
            ListPage::Offset { with_total, .. } => {
                let total = if *with_total {
                    let mut count_query = Query::select();
                    count_query
                        .expr(Expr::col((Users::Table, Users::Id)).count())
                        .from(Users::Table);
                    apply_user_filters(&mut count_query, filter);
                    let (count_sql, count_values) = count_query.build_sqlx(PostgresQueryBuilder);
                    let count: i64 =
                        sqlx::query_scalar_with(AssertSqlSafe(count_sql), count_values)
                            .fetch_one(&self.pool)
                            .await
                            .map_err(|e| IdmError::Internal(e.into()))?;
                    Some(count as u64)
                } else {
                    None
                };
                Ok(ListResult::new(rows, total, None))
            }
            ListPage::Cursor { limit, .. } => {
                Ok(ListResult::from_cursor_rows(rows, *limit, |row| row.id))
            }
        }
    }
}
