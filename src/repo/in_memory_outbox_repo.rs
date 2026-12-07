//! [`OutboxRepo`] 的内存实现(outbox:轮询 / 标记已发布 / 非事务的公开 emit)。
//! 共享存储与共用的件见 [`in_memory_support`](super::in_memory_support)。

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use super::in_memory_support;
use super::in_memory_support::{OutboxRow, OutboxStore};
use super::in_memory_user_repo::InMemoryUserRepo;
use super::outbox_repo::{OutboxRecord, OutboxRepo};
use crate::idm_error::IdmError;

/// 发件箱内存实现:与 `InMemoryUserRepo` 等可共享同一份发件箱存储(见
/// [`InMemoryOutboxRepo::new_shared_with`]),让各仓储写方法内 emit 的行经本 repo 的 poll / mark 可见。
///
/// # Panics
///
/// 各仓储方法在锁已中毒(共享这份存储的某个调用方持锁时 panic 过)时 panic:状态可能只改了一半,
/// 不能接着读(指南「Handling poison」)。
#[derive(Default)]
pub struct InMemoryOutboxRepo {
    inner: Arc<OutboxStore>,
}

impl InMemoryOutboxRepo {
    /// 独立一份发件箱存储。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 与给定 `InMemoryUserRepo` **共享**发件箱存储。
    #[must_use]
    pub fn new_shared_with(users: &InMemoryUserRepo) -> Self {
        Self {
            inner: Arc::clone(&users.outbox),
        }
    }
}

#[async_trait]
impl OutboxRepo for InMemoryOutboxRepo {
    async fn poll_unpublished(&self, limit: i64) -> Result<Vec<OutboxRecord>, IdmError> {
        let rows = in_memory_support::lock(&self.inner.rows);
        // 插入序即 id 升序(Vec 只追加),故直接按序取前 limit 条 = ORDER BY id ASC LIMIT。
        Ok(rows
            .iter()
            .filter(|row| row.published_at.is_none())
            .take(limit.max(0) as usize)
            .map(OutboxRow::to_record)
            .collect())
    }

    async fn mark_published(&self, ids: &[i64]) -> Result<(), IdmError> {
        let mut rows = in_memory_support::lock(&self.inner.rows);
        let now = OffsetDateTime::now_utc();
        for row in rows.iter_mut() {
            if ids.contains(&row.id) {
                row.published_at.get_or_insert(now);
            }
        }
        Ok(())
    }

    async fn emit(
        &self,
        event_type: &str,
        aggregate_id: Uuid,
        payload: Value,
    ) -> Result<(), IdmError> {
        self.inner.emit(event_type, aggregate_id, payload);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;
    use uuid::Uuid;

    use super::{InMemoryOutboxRepo, InMemoryUserRepo};
    use crate::repo::in_memory_role_repo::InMemoryRoleRepo;
    use crate::repo::outbox_repo::OutboxRepo;

    /// emit → poll 见到(FIFO,按 emit 序)→ mark 第一条 → poll 只剩第二条 → mark 完 → poll 空。
    #[tokio::test]
    async fn outbox_emit_poll_mark_roundtrip() {
        let outbox = InMemoryOutboxRepo::new();
        let first = Uuid::now_v7();
        let second = Uuid::now_v7();
        outbox
            .inner
            .emit("user.created", first, json!({"who": "a"}));
        outbox
            .inner
            .emit("user.created", second, json!({"who": "b"}));

        let rows = outbox.poll_unpublished(10).await.unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].aggregate_id, first);
        assert_eq!(rows[1].aggregate_id, second);

        outbox.mark_published(&[rows[0].id]).await.unwrap();
        let remaining = outbox.poll_unpublished(10).await.unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].aggregate_id, second);

        outbox.mark_published(&[remaining[0].id]).await.unwrap();
        assert!(outbox.poll_unpublished(10).await.unwrap().is_empty());
    }

    /// 公共 `OutboxRepo::emit`(auth 事件用):emit → poll 立即可见,FIFO 保序。
    #[tokio::test]
    async fn public_emit_appends_pollable_row() {
        let outbox = InMemoryOutboxRepo::new();
        let aggregate = Uuid::now_v7();
        outbox
            .emit(
                "auth.login_succeeded",
                aggregate,
                json!({"user_id": aggregate}),
            )
            .await
            .unwrap();

        let rows = outbox.poll_unpublished(10).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].event_type, "auth.login_succeeded");
        assert_eq!(rows[0].aggregate_id, aggregate);
    }

    /// `InMemoryOutboxRepo::new_shared_with` / `InMemoryRoleRepo::new_shared_with` 与 `InMemoryUserRepo`
    /// 共享同一份发件箱存储(任一侧 emit,三个 repo 视角一致)。
    #[tokio::test]
    async fn outbox_shares_store_with_user_and_role_repo() {
        let users = InMemoryUserRepo::new();
        let roles = InMemoryRoleRepo::new_shared_with(&users);
        let outbox = InMemoryOutboxRepo::new_shared_with(&users);
        assert!(Arc::ptr_eq(&users.outbox, &roles.outbox));
        assert!(Arc::ptr_eq(&users.outbox, &outbox.inner));

        users.outbox.emit("user.created", Uuid::now_v7(), json!({}));
        assert_eq!(outbox.poll_unpublished(10).await.unwrap().len(), 1);
    }
}
