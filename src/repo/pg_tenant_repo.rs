//! [`TenantRepo`] 的 Postgres 实现(tenants)—— sea-query 构建 + sqlx 执行。
//! 约定(连接、事务、outbox)与共用的件见 [`pg_support`](super::pg_support)。

use async_trait::async_trait;
use sea_query::{
    Expr, ExprTrait, OnConflict, Order, PostgresQueryBuilder, Query, SimpleExpr, Value as SqlValue,
};
use sea_query_sqlx::SqlxBinder;
use serde_json::json;
use sqlx::{AssertSqlSafe, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::list_page::{ListPage, ListResult};
use super::pg_schema::Tenants;
use super::pg_support::TenantRow;
use super::tenant_repo::{NewTenant, TenantRepo};
use super::{event_payload, pg_support};
use crate::idm_error::IdmError;
use crate::tenant::{Tenant, TenantStatus};

const SLUG_TAKEN: &str = "Tenant slug already taken";

/// 租户读回的列(与 [`TenantRow`] 的字段一一对应)。
fn tenant_columns() -> [Tenants; 7] {
    [
        Tenants::Id,
        Tenants::Slug,
        Tenants::Name,
        Tenants::Status,
        Tenants::CreatedAt,
        Tenants::UpdatedAt,
        Tenants::DeletedAt,
    ]
}

/// 租户仓储的 Postgres 实现。连接池的 role 须以 idm schema 为 search_path。
#[derive(Clone, Debug)]
pub struct PgTenantRepo {
    pool: PgPool,
}

impl PgTenantRepo {
    /// 用 idm 的连接池建仓储。
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// 改一个存活租户(UPDATE ... RETURNING)+ 同事务发 `tenant.updated`。不存在 / 已软删 → `NotFound`。
    async fn update_alive(
        &self,
        id: Uuid,
        column: Tenants,
        value: SqlValue,
        by: Option<&str>,
    ) -> Result<Tenant, IdmError> {
        let mut tx = self.pool.begin().await.map_err(pg_support::internal)?;
        let (sql, values) = Query::update()
            .table(Tenants::Table)
            .value(column, value)
            .value(Tenants::UpdatedBy, by)
            .and_where(Expr::col(Tenants::Id).eq(id))
            .and_where(Expr::col(Tenants::DeletedAt).is_null())
            .returning(Query::returning().columns(tenant_columns()))
            .build_sqlx(PostgresQueryBuilder);
        let row: TenantRow = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_optional(&mut *tx)
            .await
            .map_err(pg_support::internal)?
            .ok_or(IdmError::NotFound)?;
        let tenant = Tenant::try_from(row)?;
        pg_support::emit_outbox(
            &mut tx,
            "tenant.updated",
            tenant.id,
            event_payload::tenant(&tenant),
        )
        .await?;
        tx.commit().await.map_err(pg_support::internal)?;
        Ok(tenant)
    }

    /// 按单列等值查存活租户。
    async fn get_alive_by(&self, condition: SimpleExpr) -> Result<Tenant, IdmError> {
        let (sql, values) = Query::select()
            .columns(tenant_columns())
            .from(Tenants::Table)
            .and_where(condition)
            .and_where(Expr::col(Tenants::DeletedAt).is_null())
            .build_sqlx(PostgresQueryBuilder);
        let row: TenantRow = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_optional(&self.pool)
            .await
            .map_err(pg_support::internal)?
            .ok_or(IdmError::NotFound)?;
        Tenant::try_from(row)
    }
}

#[async_trait]
impl TenantRepo for PgTenantRepo {
    #[tracing::instrument(name = "pg.tenants.create", skip_all)]
    async fn create(&self, tenant: NewTenant<'_>, by: Option<&str>) -> Result<Tenant, IdmError> {
        let NewTenant { slug, name } = tenant;
        let mut tx = self.pool.begin().await.map_err(pg_support::internal)?;
        let (sql, values) = Query::insert()
            .into_table(Tenants::Table)
            .columns([
                Tenants::Id,
                Tenants::Slug,
                Tenants::Name,
                Tenants::CreatedBy,
                Tenants::UpdatedBy,
            ])
            .values_panic([
                Uuid::now_v7().into(),
                slug.to_owned().into(),
                name.to_owned().into(),
                by.into(),
                by.into(),
            ])
            .returning(Query::returning().columns(tenant_columns()))
            .build_sqlx(PostgresQueryBuilder);
        let row: TenantRow = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| pg_support::map_unique(e, SLUG_TAKEN))?;
        let created = Tenant::try_from(row)?;
        pg_support::emit_outbox(
            &mut tx,
            "tenant.created",
            created.id,
            event_payload::tenant(&created),
        )
        .await?;
        tx.commit().await.map_err(pg_support::internal)?;
        Ok(created)
    }

    #[tracing::instrument(name = "pg.tenants.upsert_fixed", skip_all)]
    async fn upsert_fixed(
        &self,
        id: Uuid,
        tenant: NewTenant<'_>,
        by: Option<&str>,
    ) -> Result<Tenant, IdmError> {
        let NewTenant { slug, name } = tenant;
        let mut tx = self.pool.begin().await.map_err(pg_support::internal)?;
        // ON CONFLICT (id) DO NOTHING:并发 seed 也只建一次;slug 被别的 id 占 → 唯一冲突 → Conflict。
        let (sql, values) = Query::insert()
            .into_table(Tenants::Table)
            .columns([
                Tenants::Id,
                Tenants::Slug,
                Tenants::Name,
                Tenants::CreatedBy,
                Tenants::UpdatedBy,
            ])
            .values_panic([
                id.into(),
                slug.to_owned().into(),
                name.to_owned().into(),
                by.into(),
                by.into(),
            ])
            .on_conflict(OnConflict::column(Tenants::Id).do_nothing().to_owned())
            .returning(Query::returning().columns(tenant_columns()))
            .build_sqlx(PostgresQueryBuilder);
        let inserted: Option<TenantRow> = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| pg_support::map_unique(e, SLUG_TAKEN))?;
        let inserted = inserted.map(Tenant::try_from).transpose()?;
        let upserted = match inserted {
            Some(created) => {
                pg_support::emit_outbox(
                    &mut tx,
                    "tenant.created",
                    created.id,
                    event_payload::tenant(&created),
                )
                .await?;
                created
            }
            None => {
                // 已在(含已软删):原样返回,不改名、不发事件
                let (select_sql, select_values) = Query::select()
                    .columns(tenant_columns())
                    .from(Tenants::Table)
                    .and_where(Expr::col(Tenants::Id).eq(id))
                    .build_sqlx(PostgresQueryBuilder);
                let row: TenantRow = sqlx::query_as_with(AssertSqlSafe(select_sql), select_values)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(pg_support::internal)?;
                Tenant::try_from(row)?
            }
        };
        tx.commit().await.map_err(pg_support::internal)?;
        Ok(upserted)
    }

    #[tracing::instrument(name = "pg.tenants.get", skip_all)]
    async fn get(&self, id: Uuid) -> Result<Tenant, IdmError> {
        self.get_alive_by(Expr::col(Tenants::Id).eq(id)).await
    }

    #[tracing::instrument(name = "pg.tenants.get_by_slug", skip_all)]
    async fn get_by_slug(&self, slug: &str) -> Result<Tenant, IdmError> {
        self.get_alive_by(Expr::col(Tenants::Slug).eq(slug)).await
    }

    #[tracing::instrument(name = "pg.tenants.list", skip_all)]
    async fn list(&self, page: &ListPage) -> Result<ListResult<Tenant>, IdmError> {
        let mut query = Query::select();
        query
            .columns(tenant_columns())
            .from(Tenants::Table)
            .and_where(Expr::col(Tenants::DeletedAt).is_null())
            .order_by(Tenants::Id, Order::Asc);
        match *page {
            ListPage::Offset {
                offset,
                limit,
                with_total,
            } => {
                query.limit(limit).offset(offset);
                let (sql, values) = query.build_sqlx(PostgresQueryBuilder);
                let rows: Vec<TenantRow> = sqlx::query_as_with(AssertSqlSafe(sql), values)
                    .fetch_all(&self.pool)
                    .await
                    .map_err(pg_support::internal)?;
                let tenants: Vec<Tenant> = pg_support::convert_rows(rows)?;
                let total = if with_total {
                    let (count_sql, count_values) = Query::select()
                        .expr(Expr::col(Tenants::Id).count())
                        .from(Tenants::Table)
                        .and_where(Expr::col(Tenants::DeletedAt).is_null())
                        .build_sqlx(PostgresQueryBuilder);
                    let count: i64 =
                        sqlx::query_scalar_with(AssertSqlSafe(count_sql), count_values)
                            .fetch_one(&self.pool)
                            .await
                            .map_err(pg_support::internal)?;
                    Some(count as u64)
                } else {
                    None
                };
                Ok(ListResult::new(tenants, total, None))
            }
            ListPage::Cursor { after, limit } => {
                if let Some(after) = after {
                    query.and_where(Expr::col(Tenants::Id).gt(after));
                }
                query.limit(limit + 1);
                let (sql, values) = query.build_sqlx(PostgresQueryBuilder);
                let rows: Vec<TenantRow> = sqlx::query_as_with(AssertSqlSafe(sql), values)
                    .fetch_all(&self.pool)
                    .await
                    .map_err(pg_support::internal)?;
                let tenants: Vec<Tenant> = pg_support::convert_rows(rows)?;
                Ok(ListResult::from_cursor_rows(tenants, limit, |tenant| {
                    tenant.id
                }))
            }
        }
    }

    #[tracing::instrument(name = "pg.tenants.update_name", skip_all)]
    async fn update_name(
        &self,
        id: Uuid,
        name: &str,
        by: Option<&str>,
    ) -> Result<Tenant, IdmError> {
        self.update_alive(id, Tenants::Name, name.to_owned().into(), by)
            .await
    }

    #[tracing::instrument(name = "pg.tenants.set_status", skip_all)]
    async fn set_status(
        &self,
        id: Uuid,
        status: TenantStatus,
        by: Option<&str>,
    ) -> Result<Tenant, IdmError> {
        self.update_alive(id, Tenants::Status, status.as_str().into(), by)
            .await
    }

    #[tracing::instrument(name = "pg.tenants.soft_delete", skip_all)]
    async fn soft_delete(&self, id: Uuid, by: Option<&str>) -> Result<(), IdmError> {
        let mut tx = self.pool.begin().await.map_err(pg_support::internal)?;
        let (sql, values) = Query::update()
            .table(Tenants::Table)
            .value(Tenants::DeletedAt, OffsetDateTime::now_utc())
            .value(Tenants::UpdatedBy, by)
            .and_where(Expr::col(Tenants::Id).eq(id))
            .and_where(Expr::col(Tenants::DeletedAt).is_null())
            .returning(Query::returning().column(Tenants::Slug))
            .build_sqlx(PostgresQueryBuilder);
        let slug: String = sqlx::query_scalar_with(AssertSqlSafe(sql), values)
            .fetch_optional(&mut *tx)
            .await
            .map_err(pg_support::internal)?
            .ok_or(IdmError::NotFound)?;
        pg_support::emit_outbox(
            &mut tx,
            "tenant.deleted",
            id,
            json!({ "tenant_id": id, "slug": slug }),
        )
        .await?;
        tx.commit().await.map_err(pg_support::internal)?;
        Ok(())
    }
}
