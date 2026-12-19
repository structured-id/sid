use super::*;

#[tokio::test]
async fn test_no_cache_get_returns_none() {
    let cache = NoCacheBackend;
    let result = cache.get("any_key").await.unwrap();
    assert!(result.is_none());
}

#[tokio::test]
async fn test_no_cache_set_succeeds() {
    let cache = NoCacheBackend;
    cache
        .set("key", b"value", Duration::from_secs(60))
        .await
        .unwrap();
    // Value is not stored — get still returns None
    assert!(cache.get("key").await.unwrap().is_none());
}

#[tokio::test]
async fn test_no_cache_delete_succeeds() {
    let cache = NoCacheBackend;
    cache.delete("nonexistent").await.unwrap();
}

#[tokio::test]
async fn test_no_cache_exists_returns_false() {
    let cache = NoCacheBackend;
    assert!(!cache.exists("any_key").await.unwrap());
}

#[tokio::test]
async fn test_no_cache_publish_succeeds() {
    let cache = NoCacheBackend;
    cache.publish("channel", b"message").await.unwrap();
}

#[tokio::test]
async fn test_no_cache_subscribe_returns_empty_receiver() {
    let cache = NoCacheBackend;
    let mut rx = cache.subscribe("channel").await.unwrap();
    // Receiver should be empty (sender dropped immediately)
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn test_no_cache_health_check_succeeds() {
    let cache = NoCacheBackend;
    cache.health_check().await.unwrap();
}

#[tokio::test]
async fn test_no_cache_is_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<NoCacheBackend>();
}

#[tokio::test]
async fn test_cache_backend_object_safety() {
    // Verify CacheBackend can be used as trait object (dyn dispatch)
    let cache: Box<dyn CacheBackend> = Box::new(NoCacheBackend);
    assert!(cache.get("test").await.unwrap().is_none());
    cache
        .set("test", b"val", Duration::from_secs(1))
        .await
        .unwrap();
    cache.health_check().await.unwrap();
}

#[tokio::test]
async fn test_no_cache_set_nx_always_succeeds() {
    let cache = NoCacheBackend;
    // NoCacheBackend: set_nx always returns true (no distributed state).
    assert!(
        cache
            .set_nx("key", b"1", Duration::from_secs(60))
            .await
            .unwrap()
    );
    // Second call also returns true — no state kept.
    assert!(
        cache
            .set_nx("key", b"1", Duration::from_secs(60))
            .await
            .unwrap()
    );
}

// ── InMemoryCacheBackend tests ──

#[tokio::test]
async fn test_inmem_get_set_basic() {
    let cache = InMemoryCacheBackend::new();
    assert!(cache.get("key1").await.unwrap().is_none());

    cache
        .set("key1", b"hello", Duration::from_secs(60))
        .await
        .unwrap();
    let val = cache.get("key1").await.unwrap().unwrap();
    assert_eq!(val, b"hello");
}

#[tokio::test]
async fn test_inmem_set_overwrites() {
    let cache = InMemoryCacheBackend::new();
    cache
        .set("key", b"v1", Duration::from_secs(60))
        .await
        .unwrap();
    cache
        .set("key", b"v2", Duration::from_secs(60))
        .await
        .unwrap();
    assert_eq!(cache.get("key").await.unwrap().unwrap(), b"v2");
}

#[tokio::test]
async fn test_inmem_delete() {
    let cache = InMemoryCacheBackend::new();
    cache
        .set("key", b"val", Duration::from_secs(60))
        .await
        .unwrap();
    cache.delete("key").await.unwrap();
    assert!(cache.get("key").await.unwrap().is_none());
}

#[tokio::test]
async fn test_inmem_delete_nonexistent() {
    let cache = InMemoryCacheBackend::new();
    cache.delete("nope").await.unwrap(); // No error.
}

#[tokio::test]
async fn test_inmem_exists() {
    let cache = InMemoryCacheBackend::new();
    assert!(!cache.exists("key").await.unwrap());
    cache
        .set("key", b"val", Duration::from_secs(60))
        .await
        .unwrap();
    assert!(cache.exists("key").await.unwrap());
}

#[tokio::test]
async fn test_inmem_ttl_expiry() {
    let cache = InMemoryCacheBackend::new();
    cache
        .set("short", b"val", Duration::from_millis(50))
        .await
        .unwrap();
    assert!(cache.get("short").await.unwrap().is_some());

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        cache.get("short").await.unwrap().is_none(),
        "key should expire after TTL"
    );
}

#[tokio::test]
async fn test_inmem_ttl_not_expired_within_window() {
    let cache = InMemoryCacheBackend::new();
    cache
        .set("alive", b"val", Duration::from_secs(10))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(cache.get("alive").await.unwrap().is_some());
}

#[tokio::test]
async fn test_inmem_set_nx_first_wins() {
    let cache = InMemoryCacheBackend::new();
    assert!(
        cache
            .set_nx("lock", b"1", Duration::from_secs(60))
            .await
            .unwrap()
    );
    assert!(
        !cache
            .set_nx("lock", b"2", Duration::from_secs(60))
            .await
            .unwrap()
    );
    // Value is still from first set.
    assert_eq!(cache.get("lock").await.unwrap().unwrap(), b"1");
}

#[tokio::test]
async fn test_inmem_set_nx_after_expiry() {
    let cache = InMemoryCacheBackend::new();
    assert!(
        cache
            .set_nx("lock", b"1", Duration::from_millis(50))
            .await
            .unwrap()
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    // Expired — set_nx should succeed again.
    assert!(
        cache
            .set_nx("lock", b"2", Duration::from_secs(60))
            .await
            .unwrap()
    );
    assert_eq!(cache.get("lock").await.unwrap().unwrap(), b"2");
}

#[tokio::test]
async fn test_inmem_incr_from_zero() {
    let cache = InMemoryCacheBackend::new();
    let val = cache
        .incr("counter", Duration::from_secs(60))
        .await
        .unwrap();
    assert_eq!(val, 1);
}

#[tokio::test]
async fn test_inmem_incr_sequential() {
    let cache = InMemoryCacheBackend::new();
    assert_eq!(cache.incr("c", Duration::from_secs(60)).await.unwrap(), 1);
    assert_eq!(cache.incr("c", Duration::from_secs(60)).await.unwrap(), 2);
    assert_eq!(cache.incr("c", Duration::from_secs(60)).await.unwrap(), 3);
}

#[tokio::test]
async fn test_inmem_incr_after_expiry_resets() {
    let cache = InMemoryCacheBackend::new();
    assert_eq!(cache.incr("c", Duration::from_millis(50)).await.unwrap(), 1);
    tokio::time::sleep(Duration::from_millis(80)).await;
    // Expired: the counter starts over (2 if the old window still stood),
    // and counts on within the new window. Nothing is asserted inside the
    // short window, where a slow host would let it lapse between calls.
    assert_eq!(cache.incr("c", Duration::from_secs(60)).await.unwrap(), 1);
    assert_eq!(cache.incr("c", Duration::from_secs(60)).await.unwrap(), 2);
}

#[tokio::test]
async fn test_inmem_key_prefix_isolation() {
    let cache = InMemoryCacheBackend::new();
    cache
        .set("jti:abc", b"1", Duration::from_secs(60))
        .await
        .unwrap();
    cache
        .set("rate:abc", b"2", Duration::from_secs(60))
        .await
        .unwrap();

    assert_eq!(cache.get("jti:abc").await.unwrap().unwrap(), b"1");
    assert_eq!(cache.get("rate:abc").await.unwrap().unwrap(), b"2");
    assert!(cache.get("other:abc").await.unwrap().is_none());

    cache.delete("jti:abc").await.unwrap();
    assert!(cache.get("jti:abc").await.unwrap().is_none());
    assert!(cache.get("rate:abc").await.unwrap().is_some());
}

#[tokio::test]
async fn test_inmem_pubsub_delivery() {
    let cache = InMemoryCacheBackend::new();
    let mut rx = cache.subscribe("invalidate").await.unwrap();

    cache.publish("invalidate", b"profile:123").await.unwrap();

    // Give the spawned task a moment to forward the message.
    tokio::time::sleep(Duration::from_millis(10)).await;
    let msg = rx.try_recv().unwrap();
    assert_eq!(msg, b"profile:123");
}

#[tokio::test]
async fn test_inmem_pubsub_no_cross_channel() {
    let cache = InMemoryCacheBackend::new();
    let mut rx_a = cache.subscribe("channel_a").await.unwrap();

    cache.publish("channel_b", b"msg").await.unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;

    assert!(
        rx_a.try_recv().is_err(),
        "channel_a should not receive channel_b messages"
    );
}

#[tokio::test]
async fn test_inmem_pubsub_multiple_subscribers() {
    let cache = InMemoryCacheBackend::new();
    let mut rx1 = cache.subscribe("events").await.unwrap();
    let mut rx2 = cache.subscribe("events").await.unwrap();

    cache.publish("events", b"hello").await.unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;

    assert_eq!(rx1.try_recv().unwrap(), b"hello");
    assert_eq!(rx2.try_recv().unwrap(), b"hello");
}

#[tokio::test]
async fn test_inmem_publish_no_subscribers() {
    let cache = InMemoryCacheBackend::new();
    // No subscribers — publish should not error.
    cache.publish("nobody", b"msg").await.unwrap();
}

/// The in-memory backend owes compare-and-set what every backend does.
#[tokio::test]
async fn test_inmem_compare_and_set_conformance() {
    let cache = InMemoryCacheBackend::new();
    crate::conformance::cache::run_compare_and_set(&cache, "inmem").await;
}

/// The pass-through backend holds nothing, so nothing ever matches.
#[tokio::test]
async fn test_no_cache_compare_and_set_never_matches() {
    assert!(
        !NoCacheBackend
            .compare_and_set("k", b"a", b"b", Duration::from_secs(1))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn test_inmem_health_check() {
    let cache = InMemoryCacheBackend::new();
    cache.health_check().await.unwrap();
}

#[tokio::test]
async fn test_inmem_is_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<InMemoryCacheBackend>();
}

#[tokio::test]
async fn test_inmem_as_trait_object() {
    let cache: std::sync::Arc<dyn CacheBackend> = std::sync::Arc::new(InMemoryCacheBackend::new());
    cache.set("k", b"v", Duration::from_secs(60)).await.unwrap();
    assert_eq!(cache.get("k").await.unwrap().unwrap(), b"v");
}
