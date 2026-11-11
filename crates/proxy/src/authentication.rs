//! Identity lookup and cache lifetime; service rules are applied by authorization.
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::RwLock,
    time::{Duration, SystemTime},
};
use tokio::{sync::watch, time::Instant};
use tokio_util::sync::CancellationToken;
use waymark_protocol::{Authentication, CallContext, Token};

pub(crate) const GRACE: Duration = Duration::from_secs(3);
const CACHE_CAPACITY: usize = 1024;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuthenticationError {
    Invalid,
    Unavailable,
}
#[derive(Clone)]
pub(crate) struct CachedAuthentication {
    pub authentication: Authentication,
    pub connection_id: u64,
    pub expires: Instant,
    pub reusable_until: Instant,
    pub version: u64,
}
#[derive(Clone, Copy)]
pub(crate) struct Connection {
    pub id: u64,
    pub version: u64,
    pub connected: bool,
    pub disconnected_at: Option<Instant>,
}
/// Lock-protected contents of [`AuthenticationCache`].
struct CacheContents {
    connection: Connection,
    entries: HashMap<[u8; 32], CachedAuthentication>,
    disconnected: HashMap<u64, Instant>,
}
/// Result of looking up a token before calling Interconnect `Authenticate`.
enum CacheLookup {
    Hit(CachedAuthentication),
    Miss { version: u64, connection_id: u64 },
}
pub(crate) struct AuthenticationCache {
    contents: RwLock<CacheContents>,
    changed: watch::Sender<u64>,
}
impl Default for AuthenticationCache {
    fn default() -> Self {
        let (changed, _) = watch::channel(0);
        Self {
            contents: RwLock::new(CacheContents {
                connection: Connection {
                    id: 0,
                    version: 0,
                    connected: false,
                    disconnected_at: Some(Instant::now()),
                },
                entries: HashMap::new(),
                disconnected: HashMap::new(),
            }),
            changed,
        }
    }
}
impl CacheContents {
    /// Ends the current connection and forgets every identity learned through it.
    fn mark_disconnected(&mut self) {
        let id = self.connection.id;
        self.disconnected.insert(id, Instant::now());
        self.connection.version += 1;
        self.connection.connected = false;
        self.connection.disconnected_at = Some(Instant::now());
        self.entries.clear();
    }
    fn lookup(&self, key: &[u8; 32]) -> Result<CacheLookup, AuthenticationError> {
        if !self.connection.connected {
            return Err(AuthenticationError::Unavailable);
        }
        if let Some(entry) = self
            .entries
            .get(key)
            .filter(|e| e.reusable_until > Instant::now())
        {
            return Ok(CacheLookup::Hit(entry.clone()));
        }
        Ok(CacheLookup::Miss {
            version: self.connection.version,
            connection_id: self.connection.id,
        })
    }
    /// Zero TTL and replies received after their cache allowance still serve the original call.
    fn remember(&mut self, key: [u8; 32], authentication: &CachedAuthentication) {
        if authentication.reusable_until <= Instant::now() {
            return;
        }
        if self.entries.len() >= CACHE_CAPACITY {
            self.entries
                .retain(|_, v| v.reusable_until > Instant::now());
        }
        if self.entries.len() < CACHE_CAPACITY {
            self.entries.insert(key, authentication.clone());
        }
    }
}
impl AuthenticationCache {
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }
    pub fn connection(&self) -> Connection {
        self.contents
            .read()
            .expect("authentication cache")
            .connection
    }
    pub fn connected(&self) -> u64 {
        let mut contents = self.contents.write().expect("authentication cache");
        let now = Instant::now();
        if contents.connection.connected {
            let id = contents.connection.id;
            contents.disconnected.insert(id, now);
        }
        contents
            .disconnected
            .retain(|_, at| now.duration_since(*at) <= GRACE);
        contents.connection.id += 1;
        contents.connection.version += 1;
        contents.connection.connected = true;
        contents.connection.disconnected_at = None;
        contents.entries.clear();
        self.changed.send_replace(contents.connection.version);
        contents.connection.id
    }
    pub fn disconnected(&self) {
        let mut contents = self.contents.write().expect("authentication cache");
        if contents.connection.connected {
            contents.mark_disconnected();
            self.changed.send_replace(contents.connection.version);
        }
    }
    pub fn invalidate_from(&self, id: u64) {
        let mut contents = self.contents.write().expect("authentication cache");
        if contents.connection.id == id && contents.connection.connected {
            contents.connection.version += 1;
            contents.entries.clear();
            self.changed.send_replace(contents.connection.version);
        }
    }
    pub fn disconnected_from(&self, id: u64) {
        let mut contents = self.contents.write().expect("authentication cache");
        if contents.connection.id == id && contents.connection.connected {
            contents.mark_disconnected();
            self.changed.send_replace(contents.connection.version);
        }
    }
    pub fn disconnected_at(&self, id: u64) -> Option<Instant> {
        self.contents
            .read()
            .expect("authentication cache")
            .disconnected
            .get(&id)
            .copied()
    }
    /// Orders a synchronous stream read/write with invalidation of its identity facts.
    pub fn with_connection<R>(&self, run: impl FnOnce(Connection) -> R) -> R {
        let contents = self.contents.read().expect("authentication cache");
        run(contents.connection)
    }
    /// Returns a reusable cached identity or asks Interconnect `Authenticate`.
    /// A connection change during the call retries it until the grace deadline.
    pub async fn authenticate(
        &self,
        service: &waymark_interconnect::InterconnectClient,
        access_token: &str,
        token: &str,
        closed: &CancellationToken,
    ) -> Result<CachedAuthentication, AuthenticationError> {
        let key: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut changed = self.subscribe();
        let deadline = Instant::now() + GRACE;
        loop {
            changed.borrow_and_update();
            let lookup = self
                .contents
                .read()
                .expect("authentication cache")
                .lookup(&key)?;
            let (version, connection_id) = match lookup {
                CacheLookup::Hit(entry) => return Ok(entry),
                CacheLookup::Miss {
                    version,
                    connection_id,
                } => (version, connection_id),
            };
            let sent = Instant::now();
            if sent >= deadline {
                return Err(AuthenticationError::Unavailable);
            }
            let context = CallContext {
                access_token: Some(access_token.into()),
                cancellation: closed.child_token(),
            };
            let mut service = service.clone();
            let request = context
                .request(Token {
                    token: token.into(),
                })
                .map_err(|_| AuthenticationError::Unavailable)?;
            let result = tokio::select! {
                biased;
                _ = closed.cancelled() => return Err(AuthenticationError::Unavailable),
                _ = tokio::time::sleep_until(deadline) => {
                    return Err(AuthenticationError::Unavailable);
                }
                _ = changed.changed() => continue,
                result = service.authenticate(request) => result,
            };
            let mut contents = self.contents.write().expect("authentication cache");
            if !contents.connection.connected {
                return Err(AuthenticationError::Unavailable);
            }
            if contents.connection.version != version {
                continue;
            }
            let authentication = result.map_err(authentication_error)?.into_inner();
            let result = cached_authentication(authentication, connection_id, version, sent)?;
            contents.remember(key, &result);
            return Ok(result);
        }
    }
}

fn authentication_error(status: tonic::Status) -> AuthenticationError {
    if status.code() == tonic::Code::Unauthenticated {
        AuthenticationError::Invalid
    } else {
        AuthenticationError::Unavailable
    }
}

/// Bounds reuse by the identity's expiry and Core's cache TTL, capped at one second.
fn cached_authentication(
    authentication: Authentication,
    connection_id: u64,
    version: u64,
    sent: Instant,
) -> Result<CachedAuthentication, AuthenticationError> {
    if authentication.identity.is_none() {
        return Err(AuthenticationError::Unavailable);
    }
    let Some(expires_at) = authentication.expires_at else {
        return Err(AuthenticationError::Unavailable);
    };
    let expiry: SystemTime = expires_at
        .try_into()
        .map_err(|_| AuthenticationError::Unavailable)?;
    let remaining = expiry
        .duration_since(SystemTime::now())
        .map_err(|_| AuthenticationError::Invalid)?;
    if remaining.is_zero() {
        return Err(AuthenticationError::Invalid);
    }
    let expires = Instant::now() + remaining;
    let reusable_until =
        expires.min(sent + Duration::from_millis(authentication.cache_ttl_ms.min(1000) as u64));
    Ok(CachedAuthentication {
        authentication,
        connection_id,
        expires,
        reusable_until,
        version,
    })
}
