//! [`UserView`]:用户读模型(域投影),`AuthService` 的 `me` / `update_me` / 认证结果里的 `user` 都返回它。

use uuid::Uuid;

use crate::repo::User;

/// 用户读模型(域投影):`User` 实体 + 平台角色名。`me` / `update_me` / `AuthOutcome.user` 的返回。
/// app 把它映射成自己的对外响应 DTO(审计字段不在此)。
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct UserView {
    /// 账号 id。
    pub id: Uuid,
    /// 用户名。
    pub username: String,
    /// 邮箱。
    pub email: Option<String>,
    /// 邮箱是否已验证。
    pub email_verified: bool,
    /// 手机号(E.164);没绑定为 `None`。
    pub phone: Option<String>,
    /// 平台角色名。
    pub roles: Vec<String>,
}

impl UserView {
    pub(crate) fn new(user: &User, roles: Vec<String>) -> Self {
        Self {
            id: user.id,
            username: user.username.clone(),
            email: user.email.clone(),
            email_verified: user.email_verified,
            phone: user.phone.clone(),
            roles,
        }
    }
}
