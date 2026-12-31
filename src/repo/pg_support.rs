//! PG 仓储共用的件:库错误映射、闭集列解析、事务内写 outbox、角色名解析、租户 / 成员关系的读回行与角色插入。
//!
//! PG 实现一律 sea-query 构建 + sqlx 执行(idm role 连接,search_path=idm)。
//! 每个写方法自己开事务(一个原子单元 = 一个 trait 方法),领域写和 outbox 事件同事务提交。
//! 变长的条件一律整个绑成一个数组参数(`= ANY($1)`,即 `eq_any`),不用 `IN ($1, $2, …)`:后者的 SQL 文本随个数变,
//! 每种个数在每条连接上都要重新预编译(多一次往返),还挤占连接的语句缓存。
//! 查询结果先读成本模块 / 各 `pg_*_repo.rs` 里私有的行结构体(`*Row`,derive `sqlx::FromRow`),再转成领域类型 ——
//! 领域类型本身不认识 sqlx(分层由 `tests/architecture.rs` 守)。

use sea_query::{Expr, ExprTrait, OnConflict, Order, PostgresQueryBuilder, Query};
use sea_query_sqlx::SqlxBinder;
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{AssertSqlSafe, FromRow, PgExecutor, Postgres, Row, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use super::pg_schema::{MemberRoles, Outbox, Roles};
use crate::idm_error::IdmError;
use crate::tenant::{MemberKey, Membership, Tenant, UnknownValue};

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

/// 闭集文本列(`status` / `scope` 等)解析成枚举,行结构体转领域类型时用。库里出现闭集外的取值
/// (CHECK 约束兜着,理论上走不到)时,错误和在行结构体字段上写 `#[sqlx(try_from = "String")]` 解码失败时
/// 一样:`sqlx::Error::ColumnDecode`(`index` = 列名,source = [`UnknownValue`]),再经 [`internal`] 成
/// `IdmError::Internal`。
pub(super) fn parse_closed_set<T>(column: &str, text: String) -> Result<T, IdmError>
where
    T: TryFrom<String, Error = UnknownValue>,
{
    T::try_from(text).map_err(|error| {
        internal(sqlx::Error::ColumnDecode {
            index: column.to_owned(),
            source: Box::new(error),
        })
    })
}

/// 一批行结构体转成领域类型。任一行转换失败 → 整批失败(同 sqlx 解码时一行失败、整个查询失败)。
pub(super) fn convert_rows<Row, Entity>(rows: Vec<Row>) -> Result<Vec<Entity>, IdmError>
where
    Entity: TryFrom<Row, Error = IdmError>,
{
    rows.into_iter().map(Entity::try_from).collect()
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
    use sea_query::extension::postgres::PgExpr as _;

    if role_ids.is_empty() {
        return Ok(Vec::new());
    }
    // 按名排序须 COLLATE "C" 强制字节序,与内存 `.sort()` parity(同 `list()` 的排序理由)。
    let (sql, values) = Query::select()
        .column(Roles::Name)
        .from(Roles::Table)
        .and_where(Expr::col(Roles::Id).eq_any(role_ids.iter().copied()))
        .and_where(Expr::col(Roles::DeletedAt).is_null())
        .order_by_expr(Expr::cust(r#""roles"."name" COLLATE "C""#), Order::Asc)
        .build_sqlx(PostgresQueryBuilder);
    sqlx::query_scalar_with(AssertSqlSafe(sql), values)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| IdmError::Internal(e.into()))
}

/// 某账号存活**平台**角色名的相关子查询(`text[]`,按字节序排序,parity 内存 sort)。`$user_id` = 外层查询里账号 id 的写法。
/// 只取平台作用域:`user_roles` 里迁移 0004 留下的租户作用域行不算平台角色。
macro_rules! platform_roles {
    ($user_id:literal) => {
        concat!(
            "array(select r.name from user_roles ur join roles r on r.id = ur.role_id \
             where ur.user_id = ",
            $user_id,
            " and r.deleted_at is null and r.scope = 'platform' \
             order by r.name collate \"C\")"
        )
    };
}
// 重新导出成路径的理由同下面的 `membership_select!`。
pub(super) use platform_roles;

/// 成员关系的读回列([`MembershipRow`]),`m` = tenant_members、`t` = tenants。`roles` = 相关子查询聚合
/// 该成员在该租户的**存活租户角色**(scope = 'tenant',按字节序排序,parity 内存 sort)。
/// 宏而非 const:要在 `concat!` 里拼出各查询的 'static SQL(免 AssertSqlSafe)。
macro_rules! membership_columns {
    () => {
        r#"t.id, t.slug, t.name, t.status, t.created_at, t.updated_at, t.deleted_at,
       m.user_id, m.status as member_status, m.last_used_at, m.added_at,
       array(select r.name from member_roles mr join roles r on r.id = mr.role_id
             where mr.tenant_id = m.tenant_id and mr.user_id = m.user_id
               and r.deleted_at is null and r.scope = 'tenant'
             order by r.name collate "C") as roles"#
    };
}
pub(super) use membership_columns;

/// 成员关系读回的公共 SELECT(tenant_members m JOIN 存活 tenants t)。调用方接 `and ...` 与 ORDER BY。
macro_rules! membership_select {
    () => {
        concat!(
            "select ",
            $crate::repo::pg_support::membership_columns!(),
            "
from tenant_members m
join tenants t on t.id = m.tenant_id
where t.deleted_at is null"
        )
    };
}
// `macro_rules!` 按文本顺序可见、跨不了模块;重新导出成路径才能让 `pg_member_repo` 写 `pg_support::membership_select!()`。
pub(super) use membership_select;

/// 账号 `$1` 的**有效**成员关系:成员 active + 租户 active(未删由公共 SELECT 保证)。要排序接 [`latest_first!`]。
macro_rules! effective_memberships {
    () => {
        concat!(
            $crate::repo::pg_support::membership_select!(),
            " and m.user_id = $1 and m.status = 'active' and t.status = 'active'"
        )
    };
}
pub(super) use effective_memberships;

/// 最近用过的在前(从没用过的最后),再按租户 id —— 第一个就是登录默认进入的租户。用的是读回列的名字。
macro_rules! latest_first {
    () => {
        " order by last_used_at desc nulls last, id"
    };
}
pub(super) use latest_first;

/// `tenants` 表的读回行(列见 `pg_tenant_repo` 的 `tenant_columns`;成员关系读回里 flatten 进 [`MembershipRow`])。
/// `status` 取 String,转 [`Tenant`] 时解析成枚举。
#[derive(sqlx::FromRow)]
pub(super) struct TenantRow {
    id: Uuid,
    slug: String,
    name: String,
    status: String,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
    deleted_at: Option<OffsetDateTime>,
}

impl TryFrom<TenantRow> for Tenant {
    type Error = IdmError;

    fn try_from(row: TenantRow) -> Result<Self, Self::Error> {
        Ok(Tenant {
            id: row.id,
            slug: row.slug,
            name: row.name,
            status: parse_closed_set("status", row.status)?,
            created_at: row.created_at,
            updated_at: row.updated_at,
            deleted_at: row.deleted_at,
        })
    }
}

/// 成员关系的读回行(`membership_columns!` 的列)。`member_status` 取 String,转 [`Membership`] 时解析成枚举。
#[derive(sqlx::FromRow)]
pub(super) struct MembershipRow {
    #[sqlx(flatten)]
    tenant: TenantRow,
    user_id: Uuid,
    member_status: String,
    last_used_at: Option<OffsetDateTime>,
    added_at: OffsetDateTime,
    roles: Vec<String>,
}

impl TryFrom<MembershipRow> for Membership {
    type Error = IdmError;

    fn try_from(row: MembershipRow) -> Result<Self, Self::Error> {
        Ok(Membership {
            tenant: Tenant::try_from(row.tenant)?,
            user_id: row.user_id,
            status: parse_closed_set("member_status", row.member_status)?,
            roles: row.roles,
            last_used_at: row.last_used_at,
            added_at: row.added_at,
        })
    }
}

/// 账号的平台角色名 + 一条成员关系。成员关系是左连出来的:没有时那些列全空 → `None`。
pub(super) struct AccessRow {
    pub(super) platform_roles: Vec<String>,
    pub(super) membership: Option<MembershipRow>,
}

impl FromRow<'_, PgRow> for AccessRow {
    fn from_row(row: &PgRow) -> sqlx::Result<Self> {
        let member_status: Option<&str> = row.try_get("member_status")?;
        Ok(Self {
            platform_roles: row.try_get("platform_roles")?,
            membership: member_status
                .map(|_| MembershipRow::from_row(row))
                .transpose()?,
        })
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
    row.map(Membership::try_from).transpose()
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
