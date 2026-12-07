//! [`TenantRepo`] 的内存实现(tenants)。
//! 共享存储与共用的件见 [`in_memory_support`](super::in_memory_support)。

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use super::in_memory_support::{OutboxStore, TenantStore};
use super::in_memory_user_repo::InMemoryUserRepo;
use super::list_page::{ListPage, ListResult};
use super::tenant_repo::{NewTenant, TenantRepo};
use super::{event_payload, in_memory_support};
use crate::idm_error::IdmError;
use crate::tenant::{Tenant, TenantStatus};

/// slug 被占用时的冲突消息(与 PG 实现同文)。
const SLUG_TAKEN: &str = "Tenant slug already taken";

/// 租户内存实现。
///
/// # Panics
///
/// 各仓储方法在锁已中毒(共享这份存储的某个调用方持锁时 panic 过)时 panic:状态可能只改了一半,
/// 不能接着读(指南「Handling poison」)。
#[derive(Default)]
pub struct InMemoryTenantRepo {
    inner: Arc<TenantStore>,
    outbox: Arc<OutboxStore>,
}

impl InMemoryTenantRepo {
    /// 独立一份租户 / 发件箱存储(只有默认租户)。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 与给定 `InMemoryUserRepo` **共享**租户 / 成员 / 发件箱存储。
    #[must_use]
    pub fn new_shared_with(users: &InMemoryUserRepo) -> Self {
        Self {
            inner: Arc::clone(&users.tenants),
            outbox: Arc::clone(&users.outbox),
        }
    }

    /// 改一个存活租户并发 `event_type`;不存在 / 已软删 → `NotFound`。
    fn mutate_alive(
        &self,
        id: Uuid,
        event_type: &str,
        mutate: impl FnOnce(&mut Tenant),
    ) -> Result<Tenant, IdmError> {
        let mut tenants = in_memory_support::lock(&self.inner.tenants);
        let tenant = tenants
            .iter_mut()
            .find(|tenant| tenant.id == id && tenant.deleted_at.is_none())
            .ok_or(IdmError::NotFound)?;
        mutate(tenant);
        tenant.updated_at = OffsetDateTime::now_utc();
        let updated = tenant.clone();
        self.outbox
            .emit(event_type, id, event_payload::tenant(&updated));
        Ok(updated)
    }

    /// 插入新租户并发 `tenant.created`;slug 被任何租户占用(含已软删)→ `Conflict`。
    /// 调用方已持租户锁。
    fn insert_new(
        &self,
        tenants: &mut Vec<Tenant>,
        id: Uuid,
        fields: NewTenant<'_>,
    ) -> Result<Tenant, IdmError> {
        // slug 唯一含已软删(镜像不带 deleted_at 条件的唯一索引)
        if tenants.iter().any(|tenant| tenant.slug == fields.slug) {
            return Err(IdmError::Conflict(SLUG_TAKEN.to_owned()));
        }
        let tenant = Tenant::new(id, fields, OffsetDateTime::now_utc());
        tenants.push(tenant.clone());
        self.outbox
            .emit("tenant.created", tenant.id, event_payload::tenant(&tenant));
        Ok(tenant)
    }
}

#[async_trait]
impl TenantRepo for InMemoryTenantRepo {
    async fn create(&self, tenant: NewTenant<'_>, _by: Option<&str>) -> Result<Tenant, IdmError> {
        let mut tenants = in_memory_support::lock(&self.inner.tenants);
        self.insert_new(&mut tenants, Uuid::now_v7(), tenant)
    }

    async fn upsert_fixed(
        &self,
        id: Uuid,
        tenant: NewTenant<'_>,
        _by: Option<&str>,
    ) -> Result<Tenant, IdmError> {
        let mut tenants = in_memory_support::lock(&self.inner.tenants);
        if let Some(existing) = tenants.iter().find(|existing| existing.id == id) {
            return Ok(existing.clone()); // 已在:原样返回,不改名、不发事件
        }
        self.insert_new(&mut tenants, id, tenant)
    }

    async fn get(&self, id: Uuid) -> Result<Tenant, IdmError> {
        let tenants = in_memory_support::lock(&self.inner.tenants);
        TenantStore::find_alive(&tenants, id)
            .cloned()
            .ok_or(IdmError::NotFound)
    }

    async fn get_by_slug(&self, slug: &str) -> Result<Tenant, IdmError> {
        in_memory_support::lock(&self.inner.tenants)
            .iter()
            .find(|tenant| tenant.slug == slug && tenant.deleted_at.is_none())
            .cloned()
            .ok_or(IdmError::NotFound)
    }

    async fn list(&self, page: &ListPage) -> Result<ListResult<Tenant>, IdmError> {
        let mut rows: Vec<Tenant> = in_memory_support::lock(&self.inner.tenants)
            .iter()
            .filter(|tenant| tenant.deleted_at.is_none())
            .cloned()
            .collect();
        rows.sort_by_key(|tenant| tenant.id);
        Ok(in_memory_support::paginate(rows, page, |tenant| tenant.id))
    }

    async fn update_name(
        &self,
        id: Uuid,
        name: &str,
        _by: Option<&str>,
    ) -> Result<Tenant, IdmError> {
        self.mutate_alive(id, "tenant.updated", |tenant| {
            name.clone_into(&mut tenant.name)
        })
    }

    async fn set_status(
        &self,
        id: Uuid,
        status: TenantStatus,
        _by: Option<&str>,
    ) -> Result<Tenant, IdmError> {
        self.mutate_alive(id, "tenant.updated", |tenant| tenant.status = status)
    }

    async fn soft_delete(&self, id: Uuid, _by: Option<&str>) -> Result<(), IdmError> {
        let mut tenants = in_memory_support::lock(&self.inner.tenants);
        let tenant = tenants
            .iter_mut()
            .find(|tenant| tenant.id == id && tenant.deleted_at.is_none())
            .ok_or(IdmError::NotFound)?;
        let now = OffsetDateTime::now_utc();
        tenant.deleted_at = Some(now);
        tenant.updated_at = now;
        let payload = json!({ "tenant_id": tenant.id, "slug": tenant.slug });
        self.outbox.emit("tenant.deleted", id, payload);
        Ok(())
    }
}
