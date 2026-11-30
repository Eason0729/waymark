//! Identity lookup and cache lifetime; service rules are applied by authorization.
use crate::protocol::{Authentication, CallContext, Token, User, authentication};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
    time::{Duration, SystemTime},
};
use tokio::{sync::watch, time::Instant};
use tokio_util::sync::CancellationToken;

pub(crate) const GRACE: Duration = Duration::from_secs(3);
const CACHE_CAPACITY: usize = 1024;
/// A cached identity serves later requests and open streams for at most this long.
const CACHE_LIFETIME: Duration = Duration::from_secs(1);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuthenticationError {
    Invalid,
    Unavailable,
}
/// Who an authenticated token belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Identity {
    User(User),
    /// An MCP token approved for `labels`, with the approving user when Core names one.
    Mcp {
        labels: Vec<String>,
        user: Option<User>,
    },
}
#[derive(Clone)]
pub(crate) struct CachedAuthentication {
    pub identity: Identity,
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
}
type AuthenticationResult = Result<CachedAuthentication, AuthenticationError>;
type Lookup = (
    Connection,
    crate::interconnect::RpcClient,
    Arc<tokio::sync::Mutex<()>>,
);

/// Lock-protected contents of [`AuthenticationCache`].
struct CacheContents {
    connection: Connection,
    client: Option<crate::interconnect::RpcClient>,
    entries: HashMap<[u8; 32], CachedAuthentication>,
    /// One Interconnect lookup per token at a time; later callers then find it cached.
    lookups: HashMap<[u8; 32], Arc<tokio::sync::Mutex<()>>>,
    disconnected: HashMap<u64, Instant>,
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
                },
                client: None,
                entries: HashMap::new(),
                lookups: HashMap::new(),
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
        self.client = None;
        self.entries.clear();
    }
    fn lookup(&self, key: &[u8; 32]) -> Result<Option<CachedAuthentication>, AuthenticationError> {
        if !self.connection.connected {
            return Err(AuthenticationError::Unavailable);
        }
        Ok(self
            .entries
            .get(key)
            .filter(|e| e.reusable_until > Instant::now())
            .cloned())
    }
    /// A cached identity, or what a new lookup needs: the connection, its RPC client, and the
    /// lock that serializes lookups of `key`. Unused locks are reclaimed as the map grows.
    fn start(
        &mut self,
        key: [u8; 32],
    ) -> Result<Result<CachedAuthentication, Lookup>, AuthenticationError> {
        if let Some(authentication) = self.lookup(&key)? {
            return Ok(Ok(authentication));
        }
        if self.lookups.len() >= CACHE_CAPACITY {
            self.lookups.retain(|_, lock| Arc::strong_count(lock) > 1);
        }
        let lock = self.lookups.entry(key).or_default().clone();
        let client = self.client.clone().expect("connected client");
        Ok(Err((self.connection, client, lock)))
    }
    /// Caches a lookup made through `connection`; `None` when the connection changed since.
    fn finish(
        &mut self,
        key: [u8; 32],
        connection: Connection,
        result: AuthenticationResult,
    ) -> Result<Option<CachedAuthentication>, AuthenticationError> {
        if !self.connection.connected {
            return Err(AuthenticationError::Unavailable);
        }
        if self.connection.version != connection.version {
            return Ok(None);
        }
        let authentication = result?;
        if authentication.expires <= Instant::now() {
            return Err(AuthenticationError::Invalid);
        }
        // A reply that arrived too late may already be revoked.
        if authentication.reusable_until <= Instant::now() {
            return Err(AuthenticationError::Unavailable);
        }
        self.remember(key, &authentication);
        Ok(Some(authentication))
    }
    fn remember(&mut self, key: [u8; 32], authentication: &CachedAuthentication) {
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
    pub fn connected(&self, client: crate::interconnect::RpcClient) -> u64 {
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
        contents.client = Some(client);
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
    /// Returns a cached identity, or looks it up through Interconnect; concurrent callers
    /// with the same token wait for one lookup. A connection change during the call retries
    /// it until the grace deadline.
    pub async fn authenticate(
        &self,
        token: &str,
        closed: &CancellationToken,
    ) -> AuthenticationResult {
        let key: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut changed = self.subscribe();
        let deadline = Instant::now() + GRACE;
        loop {
            changed.borrow_and_update();
            let (connection, client, lock) = match self
                .contents
                .write()
                .expect("authentication cache")
                .start(key)?
            {
                Ok(authentication) => return Ok(authentication),
                Err(lookup) => lookup,
            };
            if Instant::now() >= deadline || closed.is_cancelled() {
                return Err(AuthenticationError::Unavailable);
            }
            // `_turn` is held until the identity is cached, so a waiting caller finds it.
            let lookup = async {
                let _turn = lock.lock().await;
                let cached = self
                    .contents
                    .read()
                    .expect("authentication cache")
                    .lookup(&key)?;
                let result = match cached {
                    Some(authentication) => Ok(authentication),
                    None => request_authentication(client, token.into(), connection).await,
                };
                let mut contents = self.contents.write().expect("authentication cache");
                contents.finish(key, connection, result)
            };
            let result = tokio::select! {
                biased;
                _ = closed.cancelled() => return Err(AuthenticationError::Unavailable),
                _ = tokio::time::sleep_until(deadline) => {
                    return Err(AuthenticationError::Unavailable);
                }
                _ = changed.changed() => continue,
                result = lookup => result,
            };
            match result? {
                Some(authentication) => return Ok(authentication),
                None => continue,
            }
        }
    }
}

async fn request_authentication(
    mut client: crate::interconnect::RpcClient,
    token: String,
    connection: Connection,
) -> AuthenticationResult {
    let context = CallContext::anonymous();
    let _cancel = context.cancellation.clone().drop_guard();
    let request = context.request(Token { token });
    let sent = Instant::now();
    let authentication =
        tokio::time::timeout_at(sent + CACHE_LIFETIME, client.authenticate(request))
            .await
            .map_err(|_| AuthenticationError::Unavailable)?
            .map_err(authentication_error)?
            .into_inner();
    cached_authentication(authentication, connection.id, connection.version, sent)
}

fn authentication_error(status: tonic::Status) -> AuthenticationError {
    if status.code() == tonic::Code::Unauthenticated {
        AuthenticationError::Invalid
    } else {
        AuthenticationError::Unavailable
    }
}

/// Bounds reuse by the identity's expiry and the one-second cache lifetime.
fn cached_authentication(
    authentication: Authentication,
    connection_id: u64,
    version: u64,
    sent: Instant,
) -> Result<CachedAuthentication, AuthenticationError> {
    let identity = match authentication.identity {
        Some(authentication::Identity::User(user)) => Identity::User(user),
        Some(authentication::Identity::Mcp(mcp)) => Identity::Mcp {
            labels: mcp.labels,
            user: mcp.user,
        },
        None => return Err(AuthenticationError::Unavailable),
    };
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
    let reusable_until = expires.min(sent + CACHE_LIFETIME);
    Ok(CachedAuthentication {
        identity,
        connection_id,
        expires,
        reusable_until,
        version,
    })
}
