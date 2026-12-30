//! [`OutboxRepo`] 的 Postgres 实现(outbox:轮询 / 标记已发布 / 非事务的公开 emit)—— sea-query 构建 + sqlx 执行。
//! 各仓储写方法在自己的事务里写 outbox 走的是 `pg_support::emit_outbox`,不经本仓储。

use std::cmp;

use async_trait::async_trait;
use sea_query::{Expr, ExprTrait, Order, PostgresQueryBuilder, Query};
use sea_query_sqlx::SqlxBinder;
use serde_json::Value;
use sqlx::{AssertSqlSafe, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::outbox_repo::{OutboxRecord, OutboxRepo};
use super::pg_schema::Outbox;
use crate::idm_error::IdmError;

/// `outbox` 表的读回行(`poll_unpublished` 用),转 [`OutboxRecord`]。
#[derive(sqlx::FromRow)]
struct OutboxRow {
    id: i64,
    event_type: String,
    aggregate_id: Uuid,
    payload: Value,
    created_at: OffsetDateTime,
}

impl From<OutboxRow> for OutboxRecord {
    fn from(row: OutboxRow) -> Self {
        OutboxRecord {
            id: row.id,
            event_type: row.event_type,
            aggregate_id: row.aggregate_id,
            payload: row.payload,
            created_at: row.created_at,
        }
    }
}

/// 发件箱仓储的 Postgres 实现。连接池的 role 须以 idm schema 为 search_path。
#[derive(Clone, Debug)]
pub struct PgOutboxRepo {
    pool: PgPool,
}

impl PgOutboxRepo {
    /// 用 idm 的连接池建仓储。
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl OutboxRepo for PgOutboxRepo {
    async fn poll_unpublished(&self, limit: i64) -> Result<Vec<OutboxRecord>, IdmError> {
        // 走部分索引 outbox_unpublished_idx(WHERE published_at IS NULL),按 id 升序 FIFO。
        let (sql, values) = Query::select()
            .columns([
                Outbox::Id,
                Outbox::EventType,
                Outbox::AggregateId,
                Outbox::Payload,
                Outbox::CreatedAt,
            ])
            .from(Outbox::Table)
            .and_where(Expr::col(Outbox::PublishedAt).is_null())
            .order_by(Outbox::Id, Order::Asc)
            .limit(cmp::max(limit, 0) as u64)
            .build_sqlx(PostgresQueryBuilder);
        let rows: Vec<OutboxRow> = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;
        let records: Vec<OutboxRecord> = rows.into_iter().map(OutboxRecord::from).collect();
        Ok(records)
    }

    #[tracing::instrument(name = "pg.outbox.mark_published", skip_all)]
    async fn mark_published(&self, ids: &[i64]) -> Result<(), IdmError> {
        use sea_query::extension::postgres::PgExpr as _;

        if ids.is_empty() {
            return Ok(()); // 空集省一次 UPDATE(同 find_by_ids 的空集短路)
        }
        let (sql, values) = Query::update()
            .table(Outbox::Table)
            .value(Outbox::PublishedAt, OffsetDateTime::now_utc())
            .and_where(Expr::col(Outbox::Id).eq_any(ids.iter().copied()))
            .build_sqlx(PostgresQueryBuilder);
        sqlx::query_with(AssertSqlSafe(sql), values)
            .execute(&self.pool)
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;
        Ok(())
    }

    #[tracing::instrument(name = "pg.outbox.emit", skip_all)]
    async fn emit(
        &self,
        event_type: &str,
        aggregate_id: Uuid,
        payload: Value,
    ) -> Result<(), IdmError> {
        // 与内部 `emit_outbox` 同一插入形状,但走本 repo 自己的连接池(非事务、单条)。
        let (sql, values) = Query::insert()
            .into_table(Outbox::Table)
            .columns([Outbox::EventType, Outbox::AggregateId, Outbox::Payload])
            .values_panic([
                event_type.to_owned().into(),
                aggregate_id.into(),
                payload.into(),
            ])
            .build_sqlx(PostgresQueryBuilder);
        sqlx::query_with(AssertSqlSafe(sql), values)
            .execute(&self.pool)
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;
        Ok(())
    }
}
