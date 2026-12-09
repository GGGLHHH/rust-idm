//! [`UserRepo`] 的 Postgres 实现(users + user_password)—— sea-query 构建 + sqlx 执行。
//! 约定(连接、事务、outbox)与共用的件见 [`pg_support`](super::pg_support)。

use async_trait::async_trait;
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
use super::user_repo::{
    NewUser, User, UserListFilter, UserListRow, UserRepo, UserSortBy, UserWithHash,
};
use super::{event_payload, pg_support};
use crate::idm_error::IdmError;
use crate::tenant::MemberKey;

/// 用户名 / 邮箱撞存活唯一索引时的冲突消息(与内存实现同文)。
const USER_TAKEN: &str = "Username or email already taken";

/// `users` 表的读回行(id / username / email / email_verified / created_at),转 [`User`]。
#[derive(sqlx::FromRow)]
struct UserRow {
    id: Uuid,
    username: String,
    email: Option<String>,
    email_verified: bool,
    created_at: OffsetDateTime,
}

impl From<UserRow> for User {
    fn from(row: UserRow) -> Self {
        User {
            id: row.id,
            username: row.username,
            email: row.email,
            email_verified: row.email_verified,
            created_at: row.created_at,
        }
    }
}

/// admin 列表的读回行:用户列 + `roles`(平台角色名 `text[]`),转 [`UserListRow`]。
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
        .and_where(Expr::col((Roles::Table, Roles::Name)).is_in(names.iter().cloned()));
    subquery
}

/// 把 list 过滤条件(存活 + username 模糊 + created 区间 + roles_any/none)套到 select 上。
/// 主查询与 COUNT 查询共用,保证 total 与 rows 同一过滤口径。
fn apply_user_filters(query: &mut SelectStatement, filter: &UserListFilter) {
    use sea_query::extension::postgres::PgExpr as _;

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

/// 建号三处(create / create_with_roles / create_with_membership)共用:在调用方事务里插 users + user_password
/// (凭据分表),返回新用户。username / email 撞存活唯一索引 → `Conflict`。
async fn insert_user_with_password(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    new_user: NewUser<'_>,
    by: Option<&str>,
) -> Result<User, IdmError> {
    let (users_sql, users_values) = Query::insert()
        .into_table(Users::Table)
        .columns([
            Users::Id,
            Users::Username,
            Users::Email,
            Users::CreatedBy,
            Users::UpdatedBy,
        ])
        .values_panic([
            id.into(),
            new_user.username.to_owned().into(),
            new_user.email.map(str::to_owned).into(),
            by.into(),
            by.into(),
        ])
        .returning(Query::returning().columns([
            Users::Id,
            Users::Username,
            Users::Email,
            Users::EmailVerified,
            Users::CreatedAt,
        ]))
        .build_sqlx(PostgresQueryBuilder);
    let row: UserRow = sqlx::query_as_with(AssertSqlSafe(users_sql), users_values)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| pg_support::map_unique(e, USER_TAKEN))?;

    let (password_sql, password_values) = Query::insert()
        .into_table(UserPassword::Table)
        .columns([UserPassword::UserId, UserPassword::PasswordHash])
        .values_panic([id.into(), new_user.password_hash.to_owned().into()])
        .build_sqlx(PostgresQueryBuilder);
    sqlx::query_with(AssertSqlSafe(password_sql), password_values)
        .execute(&mut **tx)
        .await
        .map_err(|e| IdmError::Internal(e.into()))?;
    Ok(User::from(row))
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
    created_at: OffsetDateTime,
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
        // WHERE (username = $ OR email = $) AND deleted_at IS NULL
        let (sql, values) = Query::select()
            .column((Users::Table, Users::Id))
            .column((Users::Table, Users::Username))
            .column((Users::Table, Users::Email))
            .column((Users::Table, Users::EmailVerified))
            .column((Users::Table, Users::CreatedAt))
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
                created_at: row.created_at,
            },
            password_hash: row.password_hash,
        }))
    }

    #[tracing::instrument(name = "pg.users.find_by_id", skip_all)]
    async fn find_by_id(&self, id: Uuid) -> Result<User, IdmError> {
        let (sql, values) = Query::select()
            .columns([
                Users::Id,
                Users::Username,
                Users::Email,
                Users::EmailVerified,
                Users::CreatedAt,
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

    #[tracing::instrument(name = "pg.users.find_by_ids", skip_all)]
    async fn find_by_ids(&self, ids: &[Uuid]) -> Result<Vec<User>, IdmError> {
        if ids.is_empty() {
            return Ok(Vec::new()); // 空集省一次查询,也避开空 IN ()
        }
        let (sql, values) = Query::select()
            .columns([
                Users::Id,
                Users::Username,
                Users::Email,
                Users::EmailVerified,
                Users::CreatedAt,
            ])
            .from(Users::Table)
            .and_where(Expr::col(Users::Id).is_in(ids.iter().copied()))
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

        // PUT 全量替换:username/email 都 set(email 含清空 null),替换 email 即重置 email_verified。
        let (sql, values) = Query::update()
            .table(Users::Table)
            .value(Users::Username, username.to_owned())
            .value(Users::Email, email.map(str::to_owned))
            .value(Users::EmailVerified, false)
            .value(Users::UpdatedBy, by)
            .and_where(Expr::col(Users::Id).eq(id))
            .and_where(Expr::col(Users::DeletedAt).is_null())
            .returning(Query::returning().columns([
                Users::Id,
                Users::Username,
                Users::Email,
                Users::EmailVerified,
                Users::CreatedAt,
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

        // 租户须存活且 active(FOR SHARE:挡住同时进行的软删 / 停用);否则只建账号。
        let joinable: Option<i32> = sqlx::query_scalar(
            "select 1 from tenants where id = $1 and deleted_at is null and status = 'active' for share",
        )
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(pg_support::internal)?;
        if joinable.is_some() {
            let (member_sql, member_values) = Query::insert()
                .into_table(TenantMembers::Table)
                .columns([
                    TenantMembers::TenantId,
                    TenantMembers::UserId,
                    TenantMembers::AddedBy,
                ])
                .values_panic([tenant_id.into(), id.into(), by.into()])
                .build_sqlx(PostgresQueryBuilder);
            sqlx::query_with(AssertSqlSafe(member_sql), member_values)
                .execute(&mut *tx)
                .await
                .map_err(pg_support::internal)?;
            let member = MemberKey {
                tenant_id,
                user_id: id,
            };
            pg_support::insert_member_roles(&mut tx, member, role_ids, by).await?;
            let membership = pg_support::fetch_membership(&mut *tx, member)
                .await?
                .ok_or_else(|| IdmError::Internal(anyhow::anyhow!("刚插入的成员读不回")))?;
            pg_support::emit_outbox(
                &mut tx,
                "tenant.member_added",
                tenant_id,
                event_payload::member(
                    tenant_id,
                    id,
                    Some(membership.status),
                    Some(&membership.roles),
                ),
            )
            .await?;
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
        // 排序主键表达式:字符串列(username/email)加 COLLATE "C" 强制字节序,与内存 str Ord parity
        // (否则 PG 按列 collation 可能大小写混排漂移)。created_at 是时间戳,无 collation。
        let sort_expr = match sort_by {
            UserSortBy::CreatedAt => Expr::col((Users::Table, Users::CreatedAt)),
            UserSortBy::Username => Expr::cust(r#""users"."username" COLLATE "C""#),
            UserSortBy::Email => Expr::cust(r#""users"."email" COLLATE "C""#),
        };

        let mut query = Query::select();
        query
            .column((Users::Table, Users::Id))
            .column((Users::Table, Users::Username))
            .column((Users::Table, Users::Email))
            .column((Users::Table, Users::EmailVerified))
            .column((Users::Table, Users::CreatedAt))
            // roles 列:相关子查询聚合成 text[](按名排序,parity with 内存)。只取平台角色
            // (user_roles 里迁移残留的租户作用域行不显示,同 user_has_role_subquery)。
            .expr_as(
                Expr::cust(
                    "array(SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id \
                     WHERE ur.user_id = users.id AND r.deleted_at IS NULL AND r.scope = 'platform' \
                     ORDER BY r.name COLLATE \"C\")",
                ),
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

        query
            .order_by_expr_with_nulls(sort_expr, order.clone(), NullOrdering::Last)
            .order_by((Users::Table, Users::Id), order);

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
