//! Identity lookup and cache lifetime; service rules are applied by authorization.
use futures_util::{
    FutureExt,
    future::{BoxFuture, Shared},
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, RwLock, Weak},
    time::{Duration, SystemTime},
};
use tokio::{sync::watch, time::Instant};
use tokio_util::sync::CancellationToken;
use waymark_protocol::{Authentication, CallContext, Token};

pub(crate) const GRACE: Duration = Duration::from_secs(3);
const CACHE_CAPACITY: usize = 1024;
/// A cached identity serves later requests and open streams for at most this long.
const CACHE_LIFETIME: Duration = Duration::from_secs(1);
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
type AuthenticationResult = Result<CachedAuthentication, AuthenticationError>;
type PendingAuthentication = Shared<BoxFuture<'static, AuthenticationResult>>;

enum AuthenticationLookup {
    Cached(CachedAuthentication),
    Pending {
        version: u64,
        future: Arc<PendingAuthentication>,
    },
}

/// Lock-protected contents of [`AuthenticationCache`].
struct CacheContents {
    connection: Connection,
    entries: HashMap<[u8; 32], CachedAuthentication>,
    // Only callers keep the future alive. Dropping the last waiter cancels the lookup.
    pending: HashMap<[u8; 32], Weak<PendingAuthentication>>,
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
                    disconnected_at: Some(Instant::now()),
                },
                entries: HashMap::new(),
                pending: HashMap::new(),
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
        self.pending.clear();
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
    /// Join a lookup before polling the RPC future. Reclaim abandoned slots as the map grows.
    fn lookup_or_start(
        &mut self,
        key: [u8; 32],
        start: impl FnOnce(Connection) -> PendingAuthentication,
    ) -> Result<AuthenticationLookup, AuthenticationError> {
        if let Some(authentication) = self.lookup(&key)? {
            return Ok(AuthenticationLookup::Cached(authentication));
        }
        let future = self
            .pending
            .get(&key)
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| {
                if self.pending.len() >= CACHE_CAPACITY {
                    self.pending.retain(|_, lookup| lookup.strong_count() > 0);
                }
                let future = Arc::new(start(self.connection));
                self.pending.insert(key, Arc::downgrade(&future));
                future
            });
        Ok(AuthenticationLookup::Pending {
            version: self.connection.version,
            future,
        })
    }
    fn finish(
        &mut self,
        key: [u8; 32],
        pending: &Arc<PendingAuthentication>,
        result: &AuthenticationResult,
    ) {
        // A later lookup may already have replaced this one after another waiter finished it.
        if self
            .pending
            .get(&key)
            .is_some_and(|active| active.ptr_eq(&Arc::downgrade(pending)))
        {
            self.pending.remove(&key);
            if let Ok(authentication) = result {
                self.remember(key, authentication);
            }
        }
    }
    /// Replies received after their cache lifetime still serve the original call.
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
        contents.pending.clear();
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
    /// Returns a cached identity or shares one Interconnect lookup with concurrent callers.
    /// A connection change during the call retries it until the grace deadline.
    pub async fn authenticate(
        &self,
        service: &waymark_interconnect::InterconnectClient,
        access_token: &str,
        token: &str,
        closed: &CancellationToken,
    ) -> AuthenticationResult {
        let key: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut changed = self.subscribe();
        let deadline = Instant::now() + GRACE;
        loop {
            changed.borrow_and_update();
            if let Some(authentication) = self
                .contents
                .read()
                .expect("authentication cache")
                .lookup(&key)?
            {
                return Ok(authentication);
            }
            if Instant::now() >= deadline || closed.is_cancelled() {
                return Err(AuthenticationError::Unavailable);
            }
            let lookup = self
                .contents
                .write()
                .expect("authentication cache")
                .lookup_or_start(key, |connection| {
                    request_authentication(
                        service.clone(),
                        access_token.into(),
                        token.into(),
                        connection,
                    )
                    .boxed()
                    .shared()
                })?;
            let (version, pending) = match lookup {
                AuthenticationLookup::Cached(authentication) => return Ok(authentication),
                AuthenticationLookup::Pending { version, future } => (version, future),
            };
            let joined_at = Instant::now();
            let result = tokio::select! {
                biased;
                _ = closed.cancelled() => return Err(AuthenticationError::Unavailable),
                _ = tokio::time::sleep_until(deadline) => {
                    return Err(AuthenticationError::Unavailable);
                }
                _ = changed.changed() => continue,
                result = pending.as_ref().clone() => result,
            };
            let mut contents = self.contents.write().expect("authentication cache");
            if !contents.connection.connected {
                return Err(AuthenticationError::Unavailable);
            }
            if contents.connection.version != version {
                continue;
            }
            contents.finish(key, &pending, &result);
            match result {
                Ok(authentication) if authentication.expires <= Instant::now() => {
                    return Err(AuthenticationError::Invalid);
                }
                // A caller that joined an old, slow lookup still needs a fresh identity.
                Ok(authentication) if authentication.reusable_until <= joined_at => continue,
                result => return result,
            }
        }
    }
}

async fn request_authentication(
    mut service: waymark_interconnect::InterconnectClient,
    access_token: String,
    token: String,
    connection: Connection,
) -> AuthenticationResult {
    let context = CallContext::with_access_token(access_token);
    let _cancel = context.cancellation.clone().drop_guard();
    let request = context
        .request(Token { token })
        .map_err(|_| AuthenticationError::Unavailable)?;
    let sent = Instant::now();
    let authentication = tokio::time::timeout_at(sent + GRACE, service.authenticate(request))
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
    let reusable_until = expires.min(sent + CACHE_LIFETIME);
    Ok(CachedAuthentication {
        authentication,
        connection_id,
        expires,
        reusable_until,
        version,
    })
}
