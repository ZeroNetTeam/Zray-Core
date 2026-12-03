//! One client per configuration, shared by every connection that uses it.
//!
//! A Psiphon tunnel is expensive to build — a TCP connection, an SSH key
//! exchange, an authentication and a tunnel handshake, several round trips —
//! and cheap to multiplex: one SSH session carries many `direct-tcpip`
//! channels. So a process keeps one [`Client`] per configuration and hands out
//! channels from it.
//!
//! The registry is keyed by [`ClientConfig::key`], a hash over everything that
//! changes the tunnel, so two outbounds that differ only in their destination
//! routing share a client while two that dial through different regions,
//! proxies or server entries do not.
//!
//! Establishment is single-flight per configuration. The bounded registry
//! holds successful clients briefly so short-lived, sequential connections
//! can reuse a tunnel. Idle clients are evicted without closing channels
//! still leased by the caller.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::OnceCell;

use crate::client::Client;
use crate::config::ClientConfig;
use crate::error::Result;
use zero_core::stream::BoxStream;

/// No new dial for this long closes the client and its tunnel.
const IDLE_AFTER: Duration = Duration::from_secs(300);

/// Keep at most this many configured clients hot, including pending dials.
const MAX_CACHED_CLIENTS: usize = 8;
#[derive(Clone, Copy, Hash, Eq, PartialEq)]
struct Key {
    config: [u8; 32],
    runtime: tokio::runtime::Id,
}

type Registry = HashMap<Key, Arc<Slot>>;

fn instances() -> &'static Mutex<Registry> {
    static INSTANCES: OnceLock<Mutex<Registry>> = OnceLock::new();
    INSTANCES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// When the process started, so "last used" needs only an atomic counter.
fn start() -> Instant {
    static START: OnceLock<Instant> = OnceLock::new();
    *START.get_or_init(Instant::now)
}

struct Slot {
    client: OnceCell<Arc<Client>>,
    last_used: AtomicU64,
    reaping: AtomicBool,
}

impl Slot {
    fn new() -> Self {
        Self {
            client: OnceCell::new(),
            last_used: AtomicU64::new(start().elapsed().as_millis() as u64),
            reaping: AtomicBool::new(false),
        }
    }

    fn touch(&self) {
        self.last_used
            .store(start().elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    fn idle_for(&self) -> Duration {
        let then = Duration::from_millis(self.last_used.load(Ordering::Relaxed));
        start().elapsed().saturating_sub(then)
    }

    fn is_unleased(&self) -> bool {
        self.client
            .get()
            .is_none_or(|client| Arc::strong_count(client) == 1)
    }
}

fn slot_for(key: Key) -> (Arc<Slot>, bool) {
    let mut map = instances()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    if let Some(slot) = map.get(&key) {
        slot.touch();
        return (Arc::clone(slot), true);
    }
    if map.len() >= MAX_CACHED_CLIENTS {
        // Do not evict a tunnel in use, or a dial already starting one.
        let oldest = map
            .iter()
            .filter(|(_, slot)| Arc::strong_count(slot) == 1 && slot.is_unleased())
            .max_by_key(|(_, slot)| slot.idle_for())
            .map(|(key, _)| *key);
        if let Some(oldest) = oldest {
            map.remove(&oldest);
        }
    }
    let slot = Arc::new(Slot::new());
    let cached = map.len() < MAX_CACHED_CLIENTS;
    if cached {
        map.insert(key, Arc::clone(&slot));
    }
    (slot, cached)
}

/// Open one stream to host:port through the client for config. The host is
/// passed through unresolved, so only the tunnel server resolves it.
pub async fn dial(config: &ClientConfig, host: &str, port: u16) -> Result<BoxStream> {
    let key = Key {
        config: config.key(),
        runtime: tokio::runtime::Handle::current().id(),
    };
    let (slot, cached) = slot_for(key);
    let result = slot
        .client
        .get_or_try_init(|| async {
            Box::pin(Client::connect(config.clone()))
                .await
                .map(Arc::new)
        })
        .await;
    let client = match result {
        Ok(client) => Arc::clone(client),
        Err(error) => {
            let mut map = instances().lock().unwrap_or_else(|p| p.into_inner());
            if map.get(&key).is_some_and(|entry| Arc::ptr_eq(entry, &slot))
                && Arc::strong_count(&slot) == 2
                && slot.client.get().is_none()
            {
                map.remove(&key);
            }
            return Err(error);
        }
    };
    if cached {
        start_idle_reaper(key, &slot);
    }
    let stream = client.dial(host, port).await?;
    Ok(lease(stream, client))
}

struct SlotCleanup {
    key: Key,
    slot: Weak<Slot>,
}

impl Drop for SlotCleanup {
    fn drop(&mut self) {
        // A runtime dropping its tasks must stop owning these sockets,
        // without touching any other runtime in the same process.
        let mut map = instances().lock().unwrap_or_else(|p| p.into_inner());
        if map
            .get(&self.key)
            .is_some_and(|entry| self.slot.as_ptr() == Arc::as_ptr(entry))
        {
            map.remove(&self.key);
        }
    }
}

fn start_idle_reaper(key: Key, slot: &Arc<Slot>) {
    if slot.reaping.swap(true, Ordering::Relaxed) {
        return;
    }
    let cleanup = SlotCleanup {
        key,
        slot: Arc::downgrade(slot),
    };
    tokio::spawn(async move {
        let cleanup = cleanup;
        loop {
            tokio::time::sleep(IDLE_AFTER).await;
            let Some(slot) = cleanup.slot.upgrade() else {
                break;
            };
            let mut map = instances().lock().unwrap_or_else(|p| p.into_inner());
            if !map.get(&key).is_some_and(|entry| Arc::ptr_eq(entry, &slot)) {
                break;
            }
            if slot.idle_for() >= IDLE_AFTER && Arc::strong_count(&slot) == 2 && slot.is_unleased()
            {
                map.remove(&key);
                break;
            }
        }
    });
}

/// Drop the cached client for a configuration. Existing streams retain their
/// own leases and close normally.
pub fn forget(config: &ClientConfig) {
    let config_key = config.key();
    let runtime = tokio::runtime::Handle::try_current()
        .ok()
        .map(|handle| handle.id());
    instances()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .retain(|key, _| {
            key.config != config_key || runtime.is_some_and(|runtime| runtime != key.runtime)
        });
}

/// Drop the registry's ownership of all clients.
pub fn shutdown_all() {
    instances()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();
}

/// How many cached clients are connected. Diagnostics and tests only.
pub fn instance_count() -> usize {
    instances()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .values()
        .filter(|slot| slot.client.get().is_some())
        .count()
}

/// Hold a strong reference to the client for as long as the stream is open.
///
/// The field is never read: dropping the stream is what matters, and dropping
/// it releases the client, which releases the tunnel once the last stream is
/// gone.
fn lease(stream: BoxStream, instance: Arc<Client>) -> BoxStream {
    Box::pin(LeasedStream {
        inner: stream,
        _instance: instance,
    })
}

struct LeasedStream {
    inner: BoxStream,
    _instance: Arc<Client>,
}

impl AsyncRead for LeasedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_read(cx, buf)
    }
}

impl AsyncWrite for LeasedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.inner.as_mut().poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;
    use crate::server_entry::ServerEntry;

    fn config(region: &str) -> ClientConfig {
        ClientConfig {
            server_entries: vec![ServerEntry::from_value(serde_json::json!({
                "ipAddress": "127.0.0.1",
                "region": region,
                "sshPort": 1,
                "sshHostKey": "AAAA",
                "sshPassword": "password",
                "capabilities": ["SSH"],
            }))
            .unwrap()],
            establish_timeout: Duration::from_millis(200),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn a_failed_dial_leaves_no_client_behind() {
        // The configuration is valid but nothing is listening on port 1, so
        // the tunnel cannot come up and the registry must stay empty.
        match dial(&config("US"), "example.com", 80).await {
            Err(Error::Connect(message)) => {
                assert!(message.contains("no psiphon tunnel"), "{message}")
            }
            Err(other) => panic!("expected a connect error, got {other}"),
            Ok(_) => panic!("nothing is listening, so no tunnel can come up"),
        }
        assert_eq!(instance_count(), 0);
    }

    #[test]
    fn forgetting_a_configuration_is_idempotent() {
        let config = config("US");
        forget(&config);
        forget(&config);
        assert_eq!(instance_count(), 0);
        shutdown_all();
        assert_eq!(instance_count(), 0);
    }
}
