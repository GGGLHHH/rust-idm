//! outbox 事件 payload 的形状(内存 / PG 两种实现共用,保证形状一致)。

use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use super::user_repo::User;
use crate::tenant::{MemberStatus, Tenant};

/// `user.created` 事件 payload(四处建号共用)。`roles` = 建号时授的平台角色名。
pub(crate) fn user_created(user: &User, roles: &[String]) -> Value {
    json!({
        "user_id": user.id,
        "username": user.username,
        "email": user.email,
        "email_verified": user.email_verified,
        "phone": user.phone,
        "created_at": user.created_at,
        "roles": roles,
    })
}

/// `user.updated` 事件 payload(`updated_at` = 这次改完后的账号行修改时刻)。带全 `user.created` 的账号字段:
/// 消费方只存一份快照的,收到哪个都能写全。
pub(crate) fn user_updated(user: &User) -> Value {
    json!({
        "user_id": user.id,
        "username": user.username,
        "email": user.email,
        "email_verified": user.email_verified,
        "phone": user.phone,
        "created_at": user.created_at,
        "updated_at": user.updated_at,
    })
}

/// `tenant.created` / `tenant.updated` 事件 payload(带 `tenant_id`)。
pub(crate) fn tenant(tenant: &Tenant) -> Value {
    json!({
        "tenant_id": tenant.id,
        "slug": tenant.slug,
        "name": tenant.name,
        "status": tenant.status.as_str(),
    })
}

/// `tenant.member_*` 事件 payload:总带 `tenant_id` / `user_id`,`status` / `roles` 按事件需要带。
pub(crate) fn member(
    tenant_id: Uuid,
    user_id: Uuid,
    status: Option<MemberStatus>,
    roles: Option<&[String]>,
) -> Value {
    let mut payload = json!({ "tenant_id": tenant_id, "user_id": user_id });
    if let Some(status) = status {
        payload["status"] = Value::from(status.as_str());
    }
    if let Some(roles) = roles {
        payload["roles"] = json!(roles);
    }
    payload
}

/// `tenant.member_added` 事件 payload:同 [`member`](带 `status` / `roles`),另带加入时刻 `added_at`。
/// `last_used_at` 不进事件:它随每次登录变,`touch_last_used` 本就不发事件。
pub(crate) fn member_added(
    tenant_id: Uuid,
    user_id: Uuid,
    status: MemberStatus,
    roles: &[String],
    added_at: OffsetDateTime,
) -> Value {
    let mut payload = member(tenant_id, user_id, Some(status), Some(roles));
    payload["added_at"] = json!(added_at);
    payload
}
