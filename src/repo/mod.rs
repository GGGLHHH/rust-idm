//! idm 仓储:端口 trait + 内存 / PG 两种实现。
//!
//! - [`UserRepo`] —— users + user_password(凭据分表,同事务);
//! - [`SessionRepo`] —— sessions;
//! - [`RoleRepo`] —— roles + user_roles;
//! - [`TenantRepo`] —— tenants;
//! - [`MemberRepo`] —— tenant_members + member_roles;
//! - [`OutboxRepo`] —— outbox(事务性发件箱 —— 写方法内 emit 同事务落一行,本端口只管轮询 / 标记,不管发布机制)。
//!
//! 每个端口都有 `Arc<T>` 转发实现:`AuthService<Arc<dyn UserRepo>, …>` 可以在运行时二选一实现。
//!
//! 文件布局:端口 trait 在 `<端口>_repo.rs`,内存实现在 `in_memory_<端口>_repo.rs`,PG 实现在 `pg_<端口>_repo.rs`
//! (一个仓储一个文件);几个实现共用的件在 `in_memory_support.rs` / `pg_support.rs`。本模块只放声明和重新导出。

mod event_payload;
mod in_memory_member_repo;
mod in_memory_outbox_repo;
mod in_memory_role_repo;
mod in_memory_session_repo;
mod in_memory_support;
mod in_memory_tenant_repo;
mod in_memory_user_repo;
mod list_page;
mod member_repo;
mod outbox_repo;
mod pg_member_repo;
mod pg_outbox_repo;
mod pg_role_repo;
mod pg_schema;
mod pg_session_repo;
mod pg_support;
mod pg_tenant_repo;
mod pg_user_repo;
mod role_repo;
mod session_repo;
mod tenant_repo;
mod user_repo;

pub use in_memory_member_repo::InMemoryMemberRepo;
pub use in_memory_outbox_repo::InMemoryOutboxRepo;
pub use in_memory_role_repo::InMemoryRoleRepo;
pub use in_memory_session_repo::InMemorySessionRepo;
pub use in_memory_tenant_repo::InMemoryTenantRepo;
pub use in_memory_user_repo::InMemoryUserRepo;
pub use list_page::{ListPage, ListResult, SortDirection};
pub use member_repo::{AccountAccess, MemberRepo};
pub use outbox_repo::{OutboxRecord, OutboxRepo};
pub use pg_member_repo::PgMemberRepo;
pub use pg_outbox_repo::PgOutboxRepo;
pub use pg_role_repo::PgRoleRepo;
pub use pg_session_repo::PgSessionRepo;
pub use pg_tenant_repo::PgTenantRepo;
pub use pg_user_repo::PgUserRepo;
pub use role_repo::{NewRole, Role, RoleGrant, RoleRepo};
pub use session_repo::{
    AccountRepos, IssuedSession, NewSession, RotatedSession, Session, SessionRepo,
};
pub use tenant_repo::{NewTenant, TenantRepo};
pub use user_repo::{
    AccountSecurity, NewPhoneUser, NewUser, PasswordOrigin, User, UserListFilter, UserListRow,
    UserRepo, UserSortBy, UserWithHash, UserWithRoles,
};
