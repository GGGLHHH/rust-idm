//! [`AuthOutcome`]:认证结果(纯数据契约),注册 / 登录 / 刷新 / 切换租户都返回它。

use std::fmt;

use time::Duration;
use uuid::Uuid;

use crate::user_view::UserView;

/// 认证结果(**纯数据**):用户视图 + 待写进 cookie 的 token + cookie 有效期。
/// app 把 token 写进 httponly `Set-Cookie`、body 返 `user`;token 不进响应体。
/// `Debug` 手写:access / refresh token 明文打成 `<redacted>`,不进日志 / panic 输出。
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub struct AuthOutcome {
    /// 用户视图(`roles` 是平台角色)。
    pub user: UserView,
    /// 本次登录 / 注册 / 刷新所建会话的 id(= `sessions.id` = JWT `jti`)。审计 / 设备管理用。
    pub session_id: Uuid,
    /// access token 明文。
    pub access_token: String,
    /// refresh token 明文。
    pub refresh_token: String,
    /// access token 的有效期(cookie Max-Age)。
    pub access_max_age: Duration,
    /// refresh token 的有效期(cookie Max-Age)。
    pub refresh_max_age: Duration,
    /// 本次会话所在租户(= token 的 `tenant_id` claim);`None` = 平台上下文。
    pub tenant_id: Option<Uuid>,
    /// 本次会话在当前租户内的角色(= token 的 `tenant_roles` claim)。
    pub tenant_roles: Vec<String>,
}

impl fmt::Debug for AuthOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const REDACTED: &str = "<redacted>";
        f.debug_struct("AuthOutcome")
            .field("user", &self.user)
            .field("session_id", &self.session_id)
            .field("access_token", &REDACTED)
            .field("refresh_token", &REDACTED)
            .field("access_max_age", &self.access_max_age)
            .field("refresh_max_age", &self.refresh_max_age)
            .field("tenant_id", &self.tenant_id)
            .field("tenant_roles", &self.tenant_roles)
            .finish()
    }
}
