//! [`LoginCandidates`] / [`LoginEntry`]:`AuthService::login_with` 交给挑选函数的材料,和挑选函数给回的去向。

use uuid::Uuid;

use crate::tenant::Membership;

/// 登录进哪里(消费方按自己的授权规则挑,见 [`AuthService::login_with`](crate::AuthService::login_with))。
#[derive(Clone, Copy, Debug, PartialEq)]
#[non_exhaustive]
pub enum LoginEntry {
    /// 进这个租户:必须是候选里的有效成员关系之一,否则 `Forbidden`。
    Tenant(Uuid),
    /// 平台上下文(不带租户,只有平台角色)。
    Platform,
}

/// 验密通过后交给挑选函数的材料:账号、平台角色、有效成员关系(租户 active + 成员 active,
/// `last_used_at` 最近的在前,同 [`AuthService::my_tenants`](crate::AuthService::my_tenants))。
#[derive(Clone, Copy, Debug, PartialEq)]
#[non_exhaustive]
pub struct LoginCandidates<'login> {
    /// 验密通过的账号。
    pub user_id: Uuid,
    /// 平台角色名。
    pub platform_roles: &'login [String],
    /// 有效成员关系,最近用过的在前。
    pub memberships: &'login [Membership],
}
