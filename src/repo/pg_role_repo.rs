//! [`RoleRepo`] 的 Postgres 实现(roles + user_roles)—— sea-query 构建 + sqlx 执行。
//! 约定(连接、事务、outbox)与共用的件见 [`pg_support`](super::pg_support)。

use std::collections::HashMap;

use async_trait::async_trait;
use sea_query::{Expr, ExprTrait, OnConflict, Order, PostgresQueryBuilder, Query};
use sea_query_sqlx::SqlxBinder;
use serde_json::json;
use sqlx::{AssertSqlSafe, PgPool};
use uuid::Uuid;

use super::pg_schema::{Roles, UserRoles};
use super::pg_support;
use super::role_repo::{NewRole, Role, RoleGrant, RoleRepo};
use crate::idm_error::IdmError;
use crate::tenant::RoleScope;

/// `roles` 表的读回行(`list` 用)。`scope` 取 String,转 [`Role`] 时解析成枚举。
#[derive(sqlx::FromRow)]
struct RoleRow {
    id: Uuid,
    name: String,
    display_name: String,
    scope: String,
}

impl TryFrom<RoleRow> for Role {
    type Error = IdmError;

    fn try_from(row: RoleRow) -> Result<Self, Self::Error> {
        Ok(Role {
            id: row.id,
            name: row.name,
            display_name: row.display_name,
            scope: pg_support::parse_closed_set("scope", row.scope)?,
        })
    }
}

/// 角色仓储的 Postgres 实现。连接池的 role 须以 idm schema 为 search_path。
#[derive(Clone, Debug)]
pub struct PgRoleRepo {
    pool: PgPool,
}

impl PgRoleRepo {
    /// 用 idm 的连接池建仓储。
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl RoleRepo for PgRoleRepo {
    #[tracing::instrument(name = "pg.roles.upsert", skip_all)]
    async fn upsert(&self, role: NewRole<'_>, by: Option<&str>) -> Result<Uuid, IdmError> {
        let NewRole {
            name,
            display_name,
            scope,
        } = role;
        // 幂等:先查存活同名(seed 单次串行跑,并发竞态可忽略;真要强一致再加 ON CONFLICT)。
        let (select_sql, select_values) = Query::select()
            .columns([Roles::Id, Roles::Scope])
            .from(Roles::Table)
            .and_where(Expr::col(Roles::Name).eq(name))
            .and_where(Expr::col(Roles::DeletedAt).is_null())
            .build_sqlx(PostgresQueryBuilder);
        let existing: Option<(Uuid, String)> =
            sqlx::query_as_with(AssertSqlSafe(select_sql), select_values)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| IdmError::Internal(e.into()))?;
        if let Some((id, current)) = existing {
            // scope 以调用方代码闭集为准:迁移出来的默认 'tenant' 由此收敛
            if current != scope.as_str() {
                let (update_sql, update_values) = Query::update()
                    .table(Roles::Table)
                    .value(Roles::Scope, scope.as_str())
                    .value(Roles::UpdatedBy, by)
                    .and_where(Expr::col(Roles::Id).eq(id))
                    .build_sqlx(PostgresQueryBuilder);
                sqlx::query_with(AssertSqlSafe(update_sql), update_values)
                    .execute(&self.pool)
                    .await
                    .map_err(|e| IdmError::Internal(e.into()))?;
            }
            return Ok(id);
        }
        let id = Uuid::now_v7();
        let (insert_sql, insert_values) = Query::insert()
            .into_table(Roles::Table)
            .columns([
                Roles::Id,
                Roles::Name,
                Roles::DisplayName,
                Roles::Scope,
                Roles::CreatedBy,
                Roles::UpdatedBy,
            ])
            .values_panic([
                id.into(),
                name.to_owned().into(),
                display_name.to_owned().into(),
                scope.as_str().into(),
                by.into(),
                by.into(),
            ])
            .build_sqlx(PostgresQueryBuilder);
        sqlx::query_with(AssertSqlSafe(insert_sql), insert_values)
            .execute(&self.pool)
            .await
            .map_err(|e| pg_support::map_unique(e, "Role name already exists"))?;
        Ok(id)
    }

    #[tracing::instrument(name = "pg.roles.grant", skip_all)]
    async fn grant(&self, grant: RoleGrant, by: Option<&str>) -> Result<(), IdmError> {
        let (sql, values) = Query::insert()
            .into_table(UserRoles::Table)
            .columns([UserRoles::UserId, UserRoles::RoleId, UserRoles::GrantedBy])
            .values_panic([grant.user_id.into(), grant.role_id.into(), by.into()])
            .on_conflict(
                OnConflict::columns([UserRoles::UserId, UserRoles::RoleId])
                    .do_nothing()
                    .to_owned(),
            )
            .build_sqlx(PostgresQueryBuilder);
        sqlx::query_with(AssertSqlSafe(sql), values)
            .execute(&self.pool)
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;
        Ok(())
    }

    #[tracing::instrument(name = "pg.roles.roles_for_user", skip_all)]
    async fn roles_for_user(&self, user_id: Uuid) -> Result<Vec<String>, IdmError> {
        // SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id
        //   WHERE ur.user_id = $ AND r.deleted_at IS NULL AND r.scope = 'platform'(只回平台角色)
        //   ORDER BY r.name COLLATE "C"(字节序,parity 内存 sort)
        let (sql, values) = Query::select()
            .column((Roles::Table, Roles::Name))
            .from(UserRoles::Table)
            .inner_join(
                Roles::Table,
                Expr::col((Roles::Table, Roles::Id)).equals((UserRoles::Table, UserRoles::RoleId)),
            )
            .and_where(Expr::col((UserRoles::Table, UserRoles::UserId)).eq(user_id))
            .and_where(Expr::col((Roles::Table, Roles::DeletedAt)).is_null())
            .and_where(Expr::col((Roles::Table, Roles::Scope)).eq(RoleScope::Platform.as_str()))
            .order_by_expr(Expr::cust(r#""roles"."name" COLLATE "C""#), Order::Asc)
            .build_sqlx(PostgresQueryBuilder);
        sqlx::query_scalar_with(AssertSqlSafe(sql), values)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| IdmError::Internal(e.into()))
    }

    #[tracing::instrument(name = "pg.roles.roles_for_users", skip_all)]
    async fn roles_for_users(
        &self,
        user_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, Vec<String>>, IdmError> {
        if user_ids.is_empty() {
            return Ok(HashMap::new()); // 空集省一次查询
        }
        // 走 user_roles 主键的前缀(user_id),只碰这一批人的授予行;再按主键看持有者注销没有。
        let rows: Vec<(Uuid, Vec<String>)> = sqlx::query_as(
            "select ur.user_id, array_agg(r.name order by r.name collate \"C\") \
             from user_roles ur join roles r on r.id = ur.role_id \
             join users u on u.id = ur.user_id and u.deleted_at is null \
             where ur.user_id = any($1) and r.deleted_at is null and r.scope = 'platform' \
             group by ur.user_id",
        )
        .bind(user_ids)
        .fetch_all(&self.pool)
        .await
        .map_err(pg_support::internal)?;
        Ok(rows.into_iter().collect())
    }

    #[tracing::instrument(name = "pg.roles.list", skip_all)]
    async fn list(&self) -> Result<Vec<Role>, IdmError> {
        // SELECT id, name, display_name, scope FROM roles WHERE deleted_at IS NULL ORDER BY name
        let (sql, values) = Query::select()
            .columns([Roles::Id, Roles::Name, Roles::DisplayName, Roles::Scope])
            .from(Roles::Table)
            .and_where(Expr::col(Roles::DeletedAt).is_null())
            .order_by(Roles::Name, Order::Asc)
            .build_sqlx(PostgresQueryBuilder);
        let rows: Vec<RoleRow> = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;
        pg_support::convert_rows(rows)
    }

    #[tracing::instrument(name = "pg.roles.set_roles", skip_all)]
    async fn set_roles(
        &self,
        user_id: Uuid,
        role_ids: &[Uuid],
        by: Option<&str>,
    ) -> Result<(), IdmError> {
        // 一个事务:清该 user 全部授予,再批量加新(role_ids 空则只删)。幂等全量替换。
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;

        let (delete_sql, delete_values) = Query::delete()
            .from_table(UserRoles::Table)
            .and_where(Expr::col(UserRoles::UserId).eq(user_id))
            .build_sqlx(PostgresQueryBuilder);
        sqlx::query_with(AssertSqlSafe(delete_sql), delete_values)
            .execute(&mut *tx)
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;

        if !role_ids.is_empty() {
            let mut query = Query::insert();
            query.into_table(UserRoles::Table).columns([
                UserRoles::UserId,
                UserRoles::RoleId,
                UserRoles::GrantedBy,
            ]);
            for role_id in role_ids {
                query.values_panic([user_id.into(), (*role_id).into(), by.into()]);
            }
            query.on_conflict(
                OnConflict::columns([UserRoles::UserId, UserRoles::RoleId])
                    .do_nothing()
                    .to_owned(),
            );
            let (insert_sql, insert_values) = query.build_sqlx(PostgresQueryBuilder);
            sqlx::query_with(AssertSqlSafe(insert_sql), insert_values)
                .execute(&mut *tx)
                .await
                .map_err(pg_support::map_fk_not_found)?;
        }

        let role_names = pg_support::resolve_role_names(&mut tx, role_ids).await?;
        pg_support::emit_outbox(
            &mut tx,
            "user.roles_set",
            user_id,
            json!({ "user_id": user_id, "roles": role_names }),
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;
        Ok(())
    }
}
