//! [`SessionRepo`] 的 Postgres 实现(sessions)—— sea-query 构建 + sqlx 执行。
//! 约定(连接、事务、outbox)与共用的件见 [`pg_support`](super::pg_support)。
//!
//! 登录和换发会话(`enter_latest_tenant` / `enter_tenant` / `enter_platform` / `rotate` / `switch_tenant`)各是**一条语句**:几步写在同一条
//! SQL 的 `with` 里,后一步从前一步的 `returning` 取行 —— 前一步没改到行,后一步就什么都不做。一次往返、一次提交,
//! 行锁只从改到那一行持到提交。
//!
//! 几步共用语句开始时的快照,而改行时 PG 会等并发事务提交、再按**最新的行**重新判断 `where`。所以改行的 `where` 里重复写
//! 一遍状态不是多余:两个请求抢同一个会话,后到的看到它已撤销、改到 0 行;记 `last_used_at` 时成员刚被移出 / 停用,也改到
//! 0 行。
//!
//! **`revoke_all` 要连正在换发的一起撤**,单靠行锁做不到:它等到换发提交,看旧会话已撤销就跳过,刚插入的新会话又不在自己的
//! 快照里,漏掉的那个能一直续下去。所以换发先拿这个账号的共享锁(`rotation_lock_key!`,提交时放),`revoke_all` 先拿独占锁
//! 再撤:在途的换发等它们提交,新来的排在后面、轮到时旧会话已经撤了。两边都先拿这把锁、再碰行,不会互相等死。
//!
//! **凭密码登录的靠密码那一行的共享锁**(`permitted!`),不拿换发锁。改密码先换 hash、再 `revoke_all`:登录先拿到行锁,换 hash 就
//! 等登录提交,随后的 `revoke_all` 看得见这个会话;换 hash 在先,登录就等它提交,再按最新的 hash 重新判断,对不上、什么都不写。
//! 必须是 `for share`:`for key share` 挡不住只改 hash 的更新。

use async_trait::async_trait;
use sea_query::{Expr, ExprTrait, PostgresQueryBuilder, Query};
use sea_query_sqlx::SqlxBinder;
use sqlx::postgres::PgRow;
use sqlx::{AssertSqlSafe, FromRow, PgPool, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use super::pg_schema::Sessions;
use super::pg_support;
use super::pg_support::AccessRow;
use super::session_repo::{
    AccountRepos, IssuedSession, NewSession, RotatedSession, Session, SessionRepo,
};
use super::user_repo::User;
use crate::idm_error::{CredentialFailure, IdmError};
use crate::tenant::{MemberKey, Membership};

/// 登录语句的开头:`permitted` 有一行 = 放行。不凭密码的(`$password_hash` 是 null)总有;凭密码的,账号还在、密码还是那一份才有,
/// 同时锁住密码那一行直到提交(为什么见模块说明)。账号那一行不锁、只看快照:正好在注销的可能漏过去,那样的会话续不了期。
/// 后面的每一步都要从它往下接,没放行就一行都不写。
macro_rules! permitted {
    ($user_id:literal, $password_hash:literal) => {
        concat!(
            "with verified as (
  select 1
    from user_password p
    join users u on u.id = p.user_id and u.deleted_at is null
   where p.user_id = ",
            $user_id,
            " and p.password_hash = ",
            $password_hash,
            "
     for share of p
), permitted as (
  select 1 where ",
            $password_hash,
            "::text is null or exists (select 1 from verified)
)"
        )
    };
}

/// 登录进默认租户:核对密码 → 挑最近用过的有效成员关系 → 记它的 `last_used_at` → 建会话(没得挑 / 没记上 → 平台上下文)。
/// 没放行 → 0 行,否则总是 1 行。
/// `$1` 账号,`$2` 现在(`last_used_at`),`$3` 新会话 id,`$4` token hash,`$5` 到期时刻,`$6` 审计主体,`$7` 验过的密码 hash。
const ENTER_LATEST_TENANT: &str = concat!(
    permitted!("$1", "$7"),
    ", latest as (
  ",
    pg_support::effective_memberships!(),
    " and exists (select 1 from permitted)",
    pg_support::latest_first!(),
    " limit 1
), entered as (
  update tenant_members set last_used_at = $2
    from latest
   where tenant_members.tenant_id = latest.id and tenant_members.user_id = $1
     and tenant_members.status = 'active'
  returning tenant_members.tenant_id
), issued as (
  insert into sessions (id, user_id, tenant_id, token_hash, expires_at, created_by, updated_by)
  select $3, $1, (select tenant_id from entered), $4, $5, $6, $6 from permitted
)
select ",
    pg_support::platform_roles!("$1"),
    " as platform_roles, latest.*
  from permitted
  left join latest on latest.id = (select tenant_id from entered)"
);

/// 进指定的租户:核对密码 → 是有效成员才记 `last_used_at` → 建会话。总是 1 行:(放没放行, 建没建)。
/// `$1` 租户,`$2` 账号,`$3` 现在(`last_used_at`),`$4` 新会话 id,`$5` token hash,`$6` 到期时刻,`$7` 审计主体,
/// `$8` 验过的密码 hash。
const ENTER_TENANT: &str = concat!(
    permitted!("$2", "$8"),
    ", entered as (
  update tenant_members m set last_used_at = $3
    from tenants t
   where m.tenant_id = $1 and m.user_id = $2 and m.status = 'active'
     and t.id = m.tenant_id and t.status = 'active' and t.deleted_at is null
     and exists (select 1 from permitted)
  returning m.tenant_id, m.user_id
), issued as (
  insert into sessions (id, user_id, tenant_id, token_hash, expires_at, created_by, updated_by)
  select $4, user_id, tenant_id, $5, $6, $7, $7 from entered
  returning id
)
select exists (select 1 from permitted), exists (select 1 from issued)"
);

/// 进平台上下文:核对密码 → 建会话。没放行 → 插入 0 行。
/// `$1` 账号,`$2` 新会话 id,`$3` token hash,`$4` 到期时刻,`$5` 审计主体,`$6` 验过的密码 hash。
const ENTER_PLATFORM: &str = concat!(
    permitted!("$1", "$6"),
    "
insert into sessions (id, user_id, tenant_id, token_hash, expires_at, created_by, updated_by)
select $2, $1, null, $3, $4, $5, $5 from permitted"
);

/// 建会话时密码已经不是刚验过的那份:和密码错一样处理。
const PASSWORD_CHANGED: IdmError = IdmError::InvalidCredentials(CredentialFailure::BadPassword);

/// 一个账号的换发锁(advisory lock)的键,用法见模块说明。`$user_id`:uuid 类型的 SQL 表达式。
macro_rules! rotation_lock_key {
    ($user_id:literal) => {
        concat!(
            "hashtextextended('idm.sessions:' || ",
            $user_id,
            "::text, 0)"
        )
    };
}

/// 会话主人的身份:账号(`u`)、平台角色、成员关系(`m` / `t`)。读回见 [`IdentityRow`]。
macro_rules! identity_columns {
    () => {
        concat!(
            "u.id as account_id, u.username, u.email, u.email_verified, u.phone,
       u.created_at as account_created_at, u.updated_at as account_updated_at,
       ",
            pg_support::platform_roles!("u.id"),
            " as platform_roles,
       ",
            pg_support::membership_columns!()
        )
    };
}

/// 续期:拿换发锁 → 撤销旧会话 → 读主人的身份 → 账号还在、成员关系还有效才建新会话。没有活跃会话 → 0 行。
/// `$1` 旧 token hash,`$2` 判断过期的时刻,`$3` 撤销时刻,`$4` 新会话 id,`$5` 新 token hash,`$6` 新会话到期时刻,`$7` 审计主体。
const ROTATE: &str = concat!(
    "with active as (
  select pg_advisory_xact_lock_shared(",
    rotation_lock_key!("user_id"),
    r#")
    from sessions
   where token_hash = $1 and revoked_at is null and expires_at > $2
), consumed as (
  update sessions set revoked_at = $3
    from active
   where token_hash = $1 and revoked_at is null and expires_at > $2
  returning user_id as owner_id, tenant_id as session_tenant_id
), identity as (
  select consumed.session_tenant_id, "#,
    identity_columns!(),
    r#"
    from consumed
    left join users u on u.id = consumed.owner_id and u.deleted_at is null
    left join (tenant_members m join tenants t on t.id = m.tenant_id and t.deleted_at is null)
      on m.tenant_id = consumed.session_tenant_id and m.user_id = consumed.owner_id
), issued as (
  insert into sessions (id, user_id, tenant_id, token_hash, expires_at, created_by, updated_by)
  select $4, account_id, session_tenant_id, $5, $6, $7, $7
    from identity
   where account_id is not null
     and (session_tenant_id is null or (member_status = 'active' and status = 'active'))
  returning id
)
select identity.*, exists (select 1 from issued) as issued from identity"#
);

/// 切换租户:拿换发锁,查会话和主人的身份 → 全部有效才记 `last_used_at` → 撤销旧会话 → 建新会话。没有活跃会话 → 0 行。
/// `$1` 旧 token hash,`$2` 判断过期的时刻,`$3` 目标租户,`$4` 调用方的账号,`$5` 现在(`last_used_at` 和撤销时刻),
/// `$6` 新会话 id,`$7` 新 token hash,`$8` 新会话到期时刻,`$9` 审计主体。
///
/// 撤旧会话按 `token_hash` 找,不按前面查到的 id 连:按 id 连,规划器要去探主键的两端,保留期清理之后、vacuum 之前
/// 每次规划多读一两百页。
const SWITCH_TENANT: &str = concat!(
    "with active as (
  select user_id as owner_id, pg_advisory_xact_lock_shared(",
    rotation_lock_key!("user_id"),
    r#")
    from sessions
   where token_hash = $1 and revoked_at is null and expires_at > $2
), identity as (
  select active.owner_id, "#,
    identity_columns!(),
    r#"
    from active
    left join users u on u.id = active.owner_id and u.deleted_at is null
    left join (tenant_members m join tenants t on t.id = m.tenant_id and t.deleted_at is null)
      on m.tenant_id = $3 and m.user_id = $4
), entered as (
  update tenant_members set last_used_at = $5
    from identity
   where identity.owner_id = $4 and identity.account_id is not null
     and identity.member_status = 'active' and identity.status = 'active'
     and tenant_members.tenant_id = $3 and tenant_members.user_id = $4
     and tenant_members.status = 'active'
  returning tenant_members.tenant_id
), consumed as (
  update sessions set revoked_at = $5
    from entered
   where sessions.token_hash = $1 and sessions.revoked_at is null
  returning sessions.id
), issued as (
  insert into sessions (id, user_id, tenant_id, token_hash, expires_at, created_by, updated_by)
  select $6, $4, $3, $7, $8, $9, $9 from consumed
  returning id
)
select identity.*,
       exists (select 1 from entered) as entered,
       exists (select 1 from issued) as issued
  from identity"#
);

/// `sessions` 表的读回行(`find_active` 用),转 [`Session`]。
#[derive(sqlx::FromRow)]
struct SessionRow {
    id: Uuid,
    user_id: Uuid,
    tenant_id: Option<Uuid>,
}

impl From<SessionRow> for Session {
    fn from(row: SessionRow) -> Self {
        Session {
            id: row.id,
            user_id: row.user_id,
            tenant_id: row.tenant_id,
        }
    }
}

/// 会话主人的账号列(`identity_columns!` 里和成员关系重名的改了名),转 [`User`]。
#[derive(sqlx::FromRow)]
struct AccountRow {
    account_id: Uuid,
    username: String,
    email: Option<String>,
    email_verified: bool,
    phone: Option<String>,
    account_created_at: OffsetDateTime,
    account_updated_at: OffsetDateTime,
}

impl From<AccountRow> for User {
    fn from(row: AccountRow) -> Self {
        User {
            id: row.account_id,
            username: row.username,
            email: row.email,
            email_verified: row.email_verified,
            phone: row.phone,
            created_at: row.account_created_at,
            updated_at: row.account_updated_at,
        }
    }
}

/// `identity_columns!` 的读回。账号也是左连出来的:已注销时那些列全空 → `None`。
struct IdentityRow {
    account: Option<AccountRow>,
    access: AccessRow,
}

impl FromRow<'_, PgRow> for IdentityRow {
    fn from_row(row: &PgRow) -> sqlx::Result<Self> {
        let account_id: Option<Uuid> = row.try_get("account_id")?;
        Ok(Self {
            account: account_id.map(|_| AccountRow::from_row(row)).transpose()?,
            access: AccessRow::from_row(row)?,
        })
    }
}

/// [`ROTATE`] 的读回行。
#[derive(sqlx::FromRow)]
struct RotationRow {
    #[sqlx(flatten)]
    identity: IdentityRow,
    issued: bool,
}

/// [`SWITCH_TENANT`] 的读回行。
#[derive(sqlx::FromRow)]
struct SwitchRow {
    owner_id: Uuid,
    #[sqlx(flatten)]
    identity: IdentityRow,
    entered: bool,
    issued: bool,
}

/// 会话仓储的 Postgres 实现。连接池的 role 须以 idm schema 为 search_path。
#[derive(Clone, Debug)]
pub struct PgSessionRepo {
    pool: PgPool,
}

impl PgSessionRepo {
    /// 用 idm 的连接池建仓储。
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl SessionRepo for PgSessionRepo {
    #[tracing::instrument(name = "pg.sessions.create", skip_all)]
    async fn create(
        &self,
        user_id: Uuid,
        tenant_id: Option<Uuid>,
        token_hash: &str,
        expires_at: OffsetDateTime,
        by: Option<&str>,
    ) -> Result<Session, IdmError> {
        let id = Uuid::now_v7();
        let (sql, values) = Query::insert()
            .into_table(Sessions::Table)
            .columns([
                Sessions::Id,
                Sessions::UserId,
                Sessions::TenantId,
                Sessions::TokenHash,
                Sessions::ExpiresAt,
                Sessions::CreatedBy,
                Sessions::UpdatedBy,
            ])
            .values_panic([
                id.into(),
                user_id.into(),
                tenant_id.into(),
                token_hash.to_owned().into(),
                expires_at.into(),
                by.into(),
                by.into(),
            ])
            .build_sqlx(PostgresQueryBuilder);
        sqlx::query_with(AssertSqlSafe(sql), values)
            .execute(&self.pool)
            .await
            .map_err(pg_support::map_fk_not_found)?;
        Ok(Session {
            id,
            user_id,
            tenant_id,
        })
    }

    #[tracing::instrument(name = "pg.sessions.find_active", skip_all)]
    async fn find_active(
        &self,
        token_hash: &str,
        now: OffsetDateTime,
    ) -> Result<Option<Session>, IdmError> {
        let (sql, values) = Query::select()
            .columns([Sessions::Id, Sessions::UserId, Sessions::TenantId])
            .from(Sessions::Table)
            .and_where(Expr::col(Sessions::TokenHash).eq(token_hash))
            .and_where(Expr::col(Sessions::RevokedAt).is_null())
            .and_where(Expr::col(Sessions::ExpiresAt).gt(now))
            .build_sqlx(PostgresQueryBuilder);
        let row: Option<SessionRow> = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;
        Ok(row.map(Session::from))
    }

    #[tracing::instrument(name = "pg.sessions.revoke", skip_all)]
    async fn revoke(&self, session_id: Uuid) -> Result<bool, IdmError> {
        // 条件更新(WHERE revoked_at IS NULL):并发撤同一会话时行锁串行,只有一个能更新到 1 行。
        let (sql, values) = Query::update()
            .table(Sessions::Table)
            .value(Sessions::RevokedAt, OffsetDateTime::now_utc())
            .and_where(Expr::col(Sessions::Id).eq(session_id))
            .and_where(Expr::col(Sessions::RevokedAt).is_null())
            .build_sqlx(PostgresQueryBuilder);
        let result = sqlx::query_with(AssertSqlSafe(sql), values)
            .execute(&self.pool)
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;
        Ok(result.rows_affected() == 1)
    }

    #[tracing::instrument(name = "pg.sessions.enter_latest_tenant", skip_all)]
    async fn enter_latest_tenant(
        &self,
        user_id: Uuid,
        new_session: NewSession<'_>,
        _repos: AccountRepos<'_>,
    ) -> Result<IssuedSession, IdmError> {
        let id = Uuid::now_v7();
        let row: Option<AccessRow> = sqlx::query_as(ENTER_LATEST_TENANT)
            .bind(user_id)
            .bind(OffsetDateTime::now_utc())
            .bind(id)
            .bind(new_session.token_hash)
            .bind(new_session.expires_at)
            .bind(new_session.by)
            .bind(new_session.verified_password)
            .fetch_optional(&self.pool)
            .await
            .map_err(pg_support::map_fk_not_found)?;
        let row = row.ok_or(PASSWORD_CHANGED)?;
        let membership: Option<Membership> =
            row.membership.map(Membership::try_from).transpose()?;
        let session = Session {
            id,
            user_id,
            tenant_id: membership.as_ref().map(|membership| membership.tenant.id),
        };
        Ok(IssuedSession::new(session, row.platform_roles, membership))
    }

    #[tracing::instrument(name = "pg.sessions.enter_tenant", skip_all)]
    async fn enter_tenant(
        &self,
        member: MemberKey,
        new_session: NewSession<'_>,
        _repos: AccountRepos<'_>,
    ) -> Result<Option<Session>, IdmError> {
        let MemberKey { tenant_id, user_id } = member;
        let id = Uuid::now_v7();
        let (permitted, issued): (bool, bool) = sqlx::query_as(ENTER_TENANT)
            .bind(tenant_id)
            .bind(user_id)
            .bind(OffsetDateTime::now_utc())
            .bind(id)
            .bind(new_session.token_hash)
            .bind(new_session.expires_at)
            .bind(new_session.by)
            .bind(new_session.verified_password)
            .fetch_one(&self.pool)
            .await
            .map_err(pg_support::map_fk_not_found)?;
        if !permitted {
            return Err(PASSWORD_CHANGED);
        }
        let session = Session {
            id,
            user_id,
            tenant_id: Some(tenant_id),
        };
        Ok(issued.then_some(session))
    }

    #[tracing::instrument(name = "pg.sessions.enter_platform", skip_all)]
    async fn enter_platform(
        &self,
        user_id: Uuid,
        new_session: NewSession<'_>,
        _repos: AccountRepos<'_>,
    ) -> Result<Session, IdmError> {
        let id = Uuid::now_v7();
        let result = sqlx::query(ENTER_PLATFORM)
            .bind(user_id)
            .bind(id)
            .bind(new_session.token_hash)
            .bind(new_session.expires_at)
            .bind(new_session.by)
            .bind(new_session.verified_password)
            .execute(&self.pool)
            .await
            .map_err(pg_support::map_fk_not_found)?;
        if result.rows_affected() == 0 {
            return Err(PASSWORD_CHANGED);
        }
        Ok(Session {
            id,
            user_id,
            tenant_id: None,
        })
    }

    #[tracing::instrument(name = "pg.sessions.rotate", skip_all)]
    async fn rotate(
        &self,
        token_hash: &str,
        now: OffsetDateTime,
        next: NewSession<'_>,
        _repos: AccountRepos<'_>,
    ) -> Result<RotatedSession, IdmError> {
        let id = Uuid::now_v7();
        let row: Option<RotationRow> = sqlx::query_as(ROTATE)
            .bind(token_hash)
            .bind(now)
            .bind(OffsetDateTime::now_utc())
            .bind(id)
            .bind(next.token_hash)
            .bind(next.expires_at)
            .bind(next.by)
            .fetch_optional(&self.pool)
            .await
            .map_err(pg_support::map_fk_not_found)?;
        // 判断顺序见端口文档;走到这里旧会话都已撤销(语句已提交)。
        let RotationRow { identity, issued } = row.ok_or(IdmError::Unauthorized)?;
        let user = User::from(identity.account.ok_or(IdmError::NotFound)?);
        if !issued {
            return Err(IdmError::Unauthorized); // 账号还在而没建出来 = 成员关系失效
        }
        let AccessRow {
            platform_roles,
            membership,
        } = identity.access;
        let membership: Option<Membership> = membership.map(Membership::try_from).transpose()?;
        let session = Session {
            id,
            user_id: user.id,
            tenant_id: membership.as_ref().map(|membership| membership.tenant.id),
        };
        Ok(RotatedSession::new(
            user,
            IssuedSession::new(session, platform_roles, membership),
        ))
    }

    #[tracing::instrument(name = "pg.sessions.switch_tenant", skip_all)]
    async fn switch_tenant(
        &self,
        token_hash: &str,
        now: OffsetDateTime,
        member: MemberKey,
        next: NewSession<'_>,
        _repos: AccountRepos<'_>,
    ) -> Result<RotatedSession, IdmError> {
        let id = Uuid::now_v7();
        let row: Option<SwitchRow> = sqlx::query_as(SWITCH_TENANT)
            .bind(token_hash)
            .bind(now)
            .bind(member.tenant_id)
            .bind(member.user_id)
            .bind(OffsetDateTime::now_utc())
            .bind(id)
            .bind(next.token_hash)
            .bind(next.expires_at)
            .bind(next.by)
            .fetch_optional(&self.pool)
            .await
            .map_err(pg_support::map_fk_not_found)?;
        // 判断顺序见端口文档。前四条不过时语句什么都没改。
        let row = row.ok_or(IdmError::Unauthorized)?;
        if row.owner_id != member.user_id {
            return Err(IdmError::Unauthorized);
        }
        let AccessRow {
            platform_roles,
            membership,
        } = row.identity.access;
        let membership: Option<Membership> = membership.map(Membership::try_from).transpose()?;
        let membership = membership
            .filter(Membership::is_effective)
            .ok_or(IdmError::Forbidden)?;
        let user = User::from(row.identity.account.ok_or(IdmError::NotFound)?);
        if !row.entered {
            return Err(IdmError::Forbidden); // 等行锁期间被移出 / 停用了
        }
        if !row.issued {
            return Err(IdmError::Unauthorized); // 等行锁期间会话被用掉了
        }
        let session = Session {
            id,
            user_id: user.id,
            tenant_id: Some(member.tenant_id),
        };
        Ok(RotatedSession::new(
            user,
            IssuedSession::new(session, platform_roles, Some(membership)),
        ))
    }

    #[tracing::instrument(name = "pg.sessions.revoke_all", skip_all)]
    async fn revoke_all(&self, user_id: Uuid, except: Option<Uuid>) -> Result<(), IdmError> {
        let mut tx = self.pool.begin().await.map_err(pg_support::internal)?;
        // 拿锁单独一条:下一条语句的快照要在拿到锁之后取,才看得见等到的那些换发刚插入的会话。
        sqlx::query(concat!(
            "select pg_advisory_xact_lock(",
            rotation_lock_key!("$1::uuid"),
            ")"
        ))
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(pg_support::internal)?;
        let mut query = Query::update();
        query
            .table(Sessions::Table)
            .value(Sessions::RevokedAt, OffsetDateTime::now_utc())
            .and_where(Expr::col(Sessions::UserId).eq(user_id))
            .and_where(Expr::col(Sessions::RevokedAt).is_null());
        if let Some(id) = except {
            query.and_where(Expr::col(Sessions::Id).ne(id));
        }
        let (sql, values) = query.build_sqlx(PostgresQueryBuilder);
        sqlx::query_with(AssertSqlSafe(sql), values)
            .execute(&mut *tx)
            .await
            .map_err(pg_support::internal)?;
        tx.commit().await.map_err(pg_support::internal)
    }

    #[tracing::instrument(name = "pg.sessions.revoke_for_member", skip_all)]
    async fn revoke_for_member(&self, member: MemberKey) -> Result<(), IdmError> {
        let MemberKey { tenant_id, user_id } = member;
        let (sql, values) = Query::update()
            .table(Sessions::Table)
            .value(Sessions::RevokedAt, OffsetDateTime::now_utc())
            .and_where(Expr::col(Sessions::TenantId).eq(tenant_id))
            .and_where(Expr::col(Sessions::UserId).eq(user_id))
            .and_where(Expr::col(Sessions::RevokedAt).is_null())
            .build_sqlx(PostgresQueryBuilder);
        sqlx::query_with(AssertSqlSafe(sql), values)
            .execute(&self.pool)
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;
        Ok(())
    }

    #[tracing::instrument(name = "pg.sessions.revoke_for_tenant", skip_all)]
    async fn revoke_for_tenant(&self, tenant_id: Uuid) -> Result<(), IdmError> {
        let (sql, values) = Query::update()
            .table(Sessions::Table)
            .value(Sessions::RevokedAt, OffsetDateTime::now_utc())
            .and_where(Expr::col(Sessions::TenantId).eq(tenant_id))
            .and_where(Expr::col(Sessions::RevokedAt).is_null())
            .build_sqlx(PostgresQueryBuilder);
        sqlx::query_with(AssertSqlSafe(sql), values)
            .execute(&self.pool)
            .await
            .map_err(|e| IdmError::Internal(e.into()))?;
        Ok(())
    }
}
