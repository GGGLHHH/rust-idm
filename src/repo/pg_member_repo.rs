//! [`MemberRepo`] 的 Postgres 实现(tenant_members + member_roles)—— sea-query 构建 + sqlx 执行。
//! 约定(连接、事务、outbox)与共用的件见 [`pg_support`](super::pg_support)。

use async_trait::async_trait;
use sea_query::{Expr, ExprTrait, PostgresQueryBuilder, Query};
use sea_query_sqlx::SqlxBinder;
use sqlx::{AssertSqlSafe, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::list_page::{ListPage, ListResult};
use super::member_repo::{AccountAccess, MemberRepo};
use super::pg_schema::{MemberRoles, TenantMembers};
use super::pg_support::{AccessRow, MembershipRow};
use super::role_repo::RoleRepo;
use super::{event_payload, pg_support};
use crate::idm_error::IdmError;
use crate::tenant::{MemberKey, MemberStatus, Membership};

/// 成员列表(及其计数)的附加条件:账号未软删 —— 注销的账号不再出现在成员列表和 total 里。
/// 宏:同 `membership_select!`,要在 `concat!` 里拼 'static SQL。
macro_rules! member_user_alive {
    () => {
        "exists (select 1 from users u where u.id = m.user_id and u.deleted_at is null)"
    };
}

/// 成员写操作的附加条件:成员所在租户未软删(已删租户的成员关系对写一律 `NotFound`,和读看不见一致)。
const MEMBER_TENANT_ALIVE: &str = "exists (select 1 from tenants t where t.id = tenant_members.tenant_id and t.deleted_at is null)";

/// 成员仓储的 Postgres 实现。连接池的 role 须以 idm schema 为 search_path。
#[derive(Clone, Debug)]
pub struct PgMemberRepo {
    pool: PgPool,
}

impl PgMemberRepo {
    /// 用 idm 的连接池建仓储。
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl MemberRepo for PgMemberRepo {
    #[tracing::instrument(name = "pg.tenant_members.add", skip_all)]
    async fn add(
        &self,
        member: MemberKey,
        role_ids: &[Uuid],
        by: Option<&str>,
    ) -> Result<Membership, IdmError> {
        let MemberKey { tenant_id, user_id } = member;
        let mut tx = self.pool.begin().await.map_err(pg_support::internal)?;
        // 租户须存活(FOR SHARE:挡住同时进行的软删)。
        let alive: Option<i32> = sqlx::query_scalar(
            "select 1 from tenants where id = $1 and deleted_at is null for share",
        )
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(pg_support::internal)?;
        if alive.is_none() {
            return Err(IdmError::NotFound);
        }
        // 用户须存活(FOR SHARE:挡住同时进行的软删)。外键只拦"行不存在",软删的行还在,得自己查。
        let user_alive: Option<i32> = sqlx::query_scalar(
            "select 1 from users where id = $1 and deleted_at is null for share",
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(pg_support::internal)?;
        if user_alive.is_none() {
            return Err(IdmError::NotFound);
        }
        let (sql, values) = Query::insert()
            .into_table(TenantMembers::Table)
            .columns([
                TenantMembers::TenantId,
                TenantMembers::UserId,
                TenantMembers::AddedBy,
            ])
            .values_panic([tenant_id.into(), user_id.into(), by.into()])
            .build_sqlx(PostgresQueryBuilder);
        sqlx::query_with(AssertSqlSafe(sql), values)
            .execute(&mut *tx)
            .await
            .map_err(|e| match &e {
                sqlx::Error::Database(database_error) if database_error.is_unique_violation() => {
                    IdmError::Conflict("Already a member of this tenant".to_owned())
                }
                _ => pg_support::map_fk_not_found(e), // 用户不存在
            })?;
        pg_support::insert_member_roles(&mut tx, member, role_ids, by).await?;
        let membership = pg_support::fetch_membership(&mut *tx, member)
            .await?
            .ok_or_else(|| IdmError::Internal(anyhow::anyhow!("刚插入的成员读不回")))?;
        pg_support::emit_outbox(
            &mut tx,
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
        tx.commit().await.map_err(pg_support::internal)?;
        Ok(membership)
    }

    #[tracing::instrument(name = "pg.tenant_members.remove", skip_all)]
    async fn remove(&self, member: MemberKey, _by: Option<&str>) -> Result<(), IdmError> {
        let MemberKey { tenant_id, user_id } = member;
        let mut tx = self.pool.begin().await.map_err(pg_support::internal)?;
        // member_roles 经复合 FK ON DELETE CASCADE 一并删
        let (sql, values) = Query::delete()
            .from_table(TenantMembers::Table)
            .and_where(Expr::col(TenantMembers::TenantId).eq(tenant_id))
            .and_where(Expr::col(TenantMembers::UserId).eq(user_id))
            .and_where(Expr::cust(MEMBER_TENANT_ALIVE))
            .build_sqlx(PostgresQueryBuilder);
        let result = sqlx::query_with(AssertSqlSafe(sql), values)
            .execute(&mut *tx)
            .await
            .map_err(pg_support::internal)?;
        if result.rows_affected() == 0 {
            return Err(IdmError::NotFound);
        }
        pg_support::emit_outbox(
            &mut tx,
            "tenant.member_removed",
            tenant_id,
            event_payload::member(tenant_id, user_id, None, None),
        )
        .await?;
        tx.commit().await.map_err(pg_support::internal)?;
        Ok(())
    }

    #[tracing::instrument(name = "pg.tenant_members.set_status", skip_all)]
    async fn set_status(
        &self,
        member: MemberKey,
        status: MemberStatus,
        _by: Option<&str>,
    ) -> Result<(), IdmError> {
        let MemberKey { tenant_id, user_id } = member;
        let mut tx = self.pool.begin().await.map_err(pg_support::internal)?;
        let (sql, values) = Query::update()
            .table(TenantMembers::Table)
            .value(TenantMembers::Status, status.as_str())
            .and_where(Expr::col(TenantMembers::TenantId).eq(tenant_id))
            .and_where(Expr::col(TenantMembers::UserId).eq(user_id))
            .and_where(Expr::cust(MEMBER_TENANT_ALIVE))
            .build_sqlx(PostgresQueryBuilder);
        let result = sqlx::query_with(AssertSqlSafe(sql), values)
            .execute(&mut *tx)
            .await
            .map_err(pg_support::internal)?;
        if result.rows_affected() == 0 {
            return Err(IdmError::NotFound);
        }
        pg_support::emit_outbox(
            &mut tx,
            "tenant.member_updated",
            tenant_id,
            event_payload::member(tenant_id, user_id, Some(status), None),
        )
        .await?;
        tx.commit().await.map_err(pg_support::internal)?;
        Ok(())
    }

    #[tracing::instrument(name = "pg.tenant_members.set_roles", skip_all)]
    async fn set_roles(
        &self,
        member: MemberKey,
        role_ids: &[Uuid],
        by: Option<&str>,
    ) -> Result<(), IdmError> {
        let MemberKey { tenant_id, user_id } = member;
        let mut tx = self.pool.begin().await.map_err(pg_support::internal)?;
        // 成员须存在且租户未软删(FOR UPDATE:与并发 remove / set_roles 串行)
        let exists: Option<i32> = sqlx::query_scalar(
            "select 1 from tenant_members where tenant_id = $1 and user_id = $2 \
             and exists (select 1 from tenants t where t.id = tenant_members.tenant_id and t.deleted_at is null) \
             for update",
        )
        .bind(tenant_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(pg_support::internal)?;
        if exists.is_none() {
            return Err(IdmError::NotFound);
        }
        let (delete_sql, delete_values) = Query::delete()
            .from_table(MemberRoles::Table)
            .and_where(Expr::col(MemberRoles::TenantId).eq(tenant_id))
            .and_where(Expr::col(MemberRoles::UserId).eq(user_id))
            .build_sqlx(PostgresQueryBuilder);
        sqlx::query_with(AssertSqlSafe(delete_sql), delete_values)
            .execute(&mut *tx)
            .await
            .map_err(pg_support::internal)?;
        pg_support::insert_member_roles(&mut tx, member, role_ids, by).await?;
        let roles: Vec<String> = pg_support::fetch_membership(&mut *tx, member)
            .await?
            .map(|membership| membership.roles)
            .unwrap_or_default();
        pg_support::emit_outbox(
            &mut tx,
            "tenant.member_roles_set",
            tenant_id,
            event_payload::member(tenant_id, user_id, None, Some(&roles)),
        )
        .await?;
        tx.commit().await.map_err(pg_support::internal)?;
        Ok(())
    }

    #[tracing::instrument(name = "pg.tenant_members.get", skip_all)]
    async fn get(&self, member: MemberKey) -> Result<Option<Membership>, IdmError> {
        pg_support::fetch_membership(&self.pool, member).await
    }

    #[tracing::instrument(name = "pg.tenant_members.list_by_tenant", skip_all)]
    async fn list_by_tenant(
        &self,
        tenant_id: Uuid,
        page: &ListPage,
    ) -> Result<ListResult<Membership>, IdmError> {
        match *page {
            ListPage::Offset {
                offset,
                limit,
                with_total,
            } => {
                const SQL: &str = concat!(
                    pg_support::membership_select!(),
                    " and m.tenant_id = $1 and ",
                    member_user_alive!(),
                    " order by m.user_id limit $2 offset $3"
                );
                let rows: Vec<MembershipRow> = sqlx::query_as(SQL)
                    .bind(tenant_id)
                    .bind(limit as i64)
                    .bind(offset as i64)
                    .fetch_all(&self.pool)
                    .await
                    .map_err(pg_support::internal)?;
                let total = if with_total {
                    const COUNT: &str = concat!(
                        "select count(*) from tenant_members m join tenants t on t.id = m.tenant_id \
                         where t.deleted_at is null and m.tenant_id = $1 and ",
                        member_user_alive!()
                    );
                    let count: i64 = sqlx::query_scalar(COUNT)
                        .bind(tenant_id)
                        .fetch_one(&self.pool)
                        .await
                        .map_err(pg_support::internal)?;
                    Some(count as u64)
                } else {
                    None
                };
                let memberships: Vec<Membership> = pg_support::convert_rows(rows)?;
                Ok(ListResult::new(memberships, total, None))
            }
            ListPage::Cursor { after, limit } => {
                // after 为空时用 nil UUID 作下界(user_id 不会是 nil)
                const SQL: &str = concat!(
                    pg_support::membership_select!(),
                    " and m.tenant_id = $1 and m.user_id > $2 and ",
                    member_user_alive!(),
                    " order by m.user_id limit $3"
                );
                let rows: Vec<MembershipRow> = sqlx::query_as(SQL)
                    .bind(tenant_id)
                    .bind(after.unwrap_or(Uuid::nil()))
                    .bind(limit as i64 + 1)
                    .fetch_all(&self.pool)
                    .await
                    .map_err(pg_support::internal)?;
                let memberships: Vec<Membership> = pg_support::convert_rows(rows)?;
                Ok(ListResult::from_cursor_rows(
                    memberships,
                    limit,
                    |membership| membership.user_id,
                ))
            }
        }
    }

    #[tracing::instrument(name = "pg.tenant_members.memberships_for_user", skip_all)]
    async fn memberships_for_user(&self, user_id: Uuid) -> Result<Vec<Membership>, IdmError> {
        const SQL: &str = concat!(
            pg_support::effective_memberships!(),
            pg_support::latest_first!()
        );
        let rows: Vec<MembershipRow> = sqlx::query_as(SQL)
            .bind(user_id)
            .fetch_all(&self.pool)
            .await
            .map_err(pg_support::internal)?;
        pg_support::convert_rows(rows)
    }

    #[tracing::instrument(name = "pg.tenant_members.access_for_user", skip_all)]
    async fn access_for_user(
        &self,
        user_id: Uuid,
        _roles: &dyn RoleRepo,
    ) -> Result<AccountAccess, IdmError> {
        // 左连:一个有效成员关系都没有也要回一行,平台角色照样给。
        const SQL: &str = concat!(
            "select ",
            pg_support::platform_roles!("$1"),
            " as platform_roles, memberships.* from (select 1) as always left join (",
            pg_support::effective_memberships!(),
            ") as memberships on true",
            pg_support::latest_first!()
        );
        let rows: Vec<AccessRow> = sqlx::query_as(SQL)
            .bind(user_id)
            .fetch_all(&self.pool)
            .await
            .map_err(pg_support::internal)?;
        let mut platform_roles: Vec<String> = Vec::new();
        let mut memberships: Vec<Membership> = Vec::with_capacity(rows.len());
        for row in rows {
            platform_roles = row.platform_roles; // 每行都一样
            if let Some(membership) = row.membership {
                memberships.push(Membership::try_from(membership)?);
            }
        }
        Ok(AccountAccess::new(platform_roles, memberships))
    }

    #[tracing::instrument(name = "pg.tenant_members.touch_last_used", skip_all)]
    async fn touch_last_used(&self, member: MemberKey) -> Result<(), IdmError> {
        let MemberKey { tenant_id, user_id } = member;
        let (sql, values) = Query::update()
            .table(TenantMembers::Table)
            .value(TenantMembers::LastUsedAt, OffsetDateTime::now_utc())
            .and_where(Expr::col(TenantMembers::TenantId).eq(tenant_id))
            .and_where(Expr::col(TenantMembers::UserId).eq(user_id))
            .and_where(Expr::cust(MEMBER_TENANT_ALIVE))
            .build_sqlx(PostgresQueryBuilder);
        let result = sqlx::query_with(AssertSqlSafe(sql), values)
            .execute(&self.pool)
            .await
            .map_err(pg_support::internal)?;
        if result.rows_affected() == 0 {
            return Err(IdmError::NotFound);
        }
        Ok(())
    }
}
