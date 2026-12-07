//! PG 仓储共用的件:库错误映射、事务内写 outbox、角色名解析、成员关系的读回 / 角色插入。
//!
//! PG 实现一律 sea-query 构建 + sqlx 执行(idm role 连接,search_path=idm)。
//! 每个写方法自己开事务(一个原子单元 = 一个 trait 方法),领域写和 outbox 事件同事务提交。

use sea_query::{Expr, ExprTrait, OnConflict, Order, PostgresQueryBuilder, Query};
use sea_query_sqlx::SqlxBinder;
use serde_json::Value;
use sqlx::{AssertSqlSafe, PgExecutor, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use super::schema::{MemberRoles, Outbox, Roles};
use crate::idm_error::IdmError;
use crate::tenant::{MemberKey, MemberStatus, Membership, Tenant};

/// 库错误 → `Internal`(原始错误进 source chain,由消费方落日志)。
pub(super) fn internal(error: sqlx::Error) -> IdmError {
    IdmError::Internal(error.into())
}

/// 唯一冲突(撞存活唯一索引)→ `Conflict`;其它库错误 → `Internal`(原始进日志)。
pub(super) fn map_unique(error: sqlx::Error, message: &str) -> IdmError {
    if let sqlx::Error::Database(database_error) = &error
        && database_error.is_unique_violation()
    {
        return IdmError::Conflict(message.to_owned());
    }
    IdmError::Internal(error.into())
}

/// 外键冲突(引用的角色 / 租户 / 用户不存在,如 `user_roles.role_id`)→ `NotFound`,镜像内存
/// `resolve_role_names` 对非法 role_id 的语义;其它库错误 → `Internal`(原始进日志)。
pub(super) fn map_fk_not_found(error: sqlx::Error) -> IdmError {
    if let sqlx::Error::Database(database_error) = &error
        && database_error.is_foreign_key_violation()
    {
        return IdmError::NotFound;
    }
    IdmError::Internal(error.into())
}

/// 内部 emit 助手,由各 repo 写方法在其**已有事务**上调用:在给定 `&mut Transaction` 上插一行
/// outbox。`PgOutboxRepo`(poll / mark / 非事务的公开 `emit`)走自己的连接池,不进这些写事务。
pub(super) async fn emit_outbox(
    tx: &mut Transaction<'_, Postgres>,
    event_type: &str,
    aggregate_id: Uuid,
    payload: Value,
) -> Result<(), IdmError> {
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
        .execute(&mut **tx)
        .await
        .map_err(|e| IdmError::Internal(e.into()))?;
    Ok(())
}

/// 在给定事务上把 role_ids 解到存活角色名(按名排序,parity 内存侧 sort)——供 `create_with_roles`/
/// `set_roles` 的 outbox payload 用。非法(不存在的)role_id 在插 `user_roles` 时已被 FK 挡住、
/// 整个写方法提前 `?` 返回,故走到这里的 role_ids 必定已全部实际存在(可能含已软删角色,不强求"存活")。
pub(super) async fn resolve_role_names(
    tx: &mut Transaction<'_, Postgres>,
    role_ids: &[Uuid],
) -> Result<Vec<String>, IdmError> {
    if role_ids.is_empty() {
        return Ok(Vec::new());
    }
    // 按名排序须 COLLATE "C" 强制字节序,与内存 `.sort()` parity(同 `list()` 的排序理由)。
    let (sql, values) = Query::select()
        .column(Roles::Name)
        .from(Roles::Table)
        .and_where(Expr::col(Roles::Id).is_in(role_ids.iter().copied()))
        .and_where(Expr::col(Roles::DeletedAt).is_null())
        .order_by_expr(Expr::cust(r#""roles"."name" COLLATE "C""#), Order::Asc)
        .build_sqlx(PostgresQueryBuilder);
    sqlx::query_scalar_with(AssertSqlSafe(sql), values)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| IdmError::Internal(e.into()))
}

/// 成员关系读回的公共 SELECT(tenant_members m JOIN 存活 tenants t)。`roles` = 相关子查询聚合
/// 该成员在该租户的**存活租户角色**(scope = 'tenant',按字节序排序,parity 内存 sort)。
/// 宏而非 const:要在 `concat!` 里拼出各查询的 'static SQL(免 AssertSqlSafe)。调用方接 `and ...` 与 ORDER BY。
macro_rules! membership_select {
    () => {
        r#"select t.id, t.slug, t.name, t.status, t.created_at, t.updated_at, t.deleted_at,
       m.user_id, m.status as member_status, m.last_used_at,
       array(select r.name from member_roles mr join roles r on r.id = mr.role_id
             where mr.tenant_id = m.tenant_id and mr.user_id = m.user_id
               and r.deleted_at is null and r.scope = 'tenant'
             order by r.name collate "C") as roles
from tenant_members m
join tenants t on t.id = m.tenant_id
where t.deleted_at is null"#
    };
}
// `macro_rules!` 按文本顺序可见、跨不了模块;重新导出成路径才能让 `pg_member_repo` 写 `pg_support::membership_select!()`。
pub(super) use membership_select;

#[derive(sqlx::FromRow)]
pub(super) struct MembershipRow {
    #[sqlx(flatten)]
    tenant: Tenant,
    user_id: Uuid,
    #[sqlx(try_from = "String")]
    member_status: MemberStatus,
    last_used_at: Option<OffsetDateTime>,
    roles: Vec<String>,
}

impl From<MembershipRow> for Membership {
    fn from(row: MembershipRow) -> Self {
        Membership {
            tenant: row.tenant,
            user_id: row.user_id,
            status: row.member_status,
            roles: row.roles,
            last_used_at: row.last_used_at,
        }
    }
}

/// 查单个成员关系(任何状态)。在事务里也能用(add 读回)。
pub(super) async fn fetch_membership<'executor, E: PgExecutor<'executor>>(
    executor: E,
    member: MemberKey,
) -> Result<Option<Membership>, IdmError> {
    const SQL: &str = concat!(
        membership_select!(),
        " and m.tenant_id = $1 and m.user_id = $2"
    );
    let row: Option<MembershipRow> = sqlx::query_as(SQL)
        .bind(member.tenant_id)
        .bind(member.user_id)
        .fetch_optional(executor)
        .await
        .map_err(internal)?;
    Ok(row.map(Membership::from))
}

/// 往 member_roles 批量插(去重靠主键冲突跳过)。role_id 不存在 → FK → `NotFound`。
pub(super) async fn insert_member_roles(
    tx: &mut Transaction<'_, Postgres>,
    member: MemberKey,
    role_ids: &[Uuid],
    by: Option<&str>,
) -> Result<(), IdmError> {
    if role_ids.is_empty() {
        return Ok(());
    }
    let mut query = Query::insert();
    query.into_table(MemberRoles::Table).columns([
        MemberRoles::TenantId,
        MemberRoles::UserId,
        MemberRoles::RoleId,
        MemberRoles::GrantedBy,
    ]);
    for role_id in role_ids {
        query.values_panic([
            member.tenant_id.into(),
            member.user_id.into(),
            (*role_id).into(),
            by.into(),
        ]);
    }
    query.on_conflict(
        OnConflict::columns([
            MemberRoles::TenantId,
            MemberRoles::UserId,
            MemberRoles::RoleId,
        ])
        .do_nothing()
        .to_owned(),
    );
    let (sql, values) = query.build_sqlx(PostgresQueryBuilder);
    sqlx::query_with(AssertSqlSafe(sql), values)
        .execute(&mut **tx)
        .await
        .map_err(map_fk_not_found)?;
    Ok(())
}
