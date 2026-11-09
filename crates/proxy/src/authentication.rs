//! Identity lookup and cache lifetime; service rules are applied by authorization.
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::RwLock,
    time::{Duration, SystemTime},
};
use tokio::{sync::watch, time::Instant};
use tokio_util::sync::CancellationToken;
use waymark_protocol::{Authentication, CallContext, SsoToken};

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
struct State {
    connection: Connection,
    entries: HashMap<[u8; 32], CachedAuthentication>,
    disconnected: HashMap<u64, Instant>,
}
pub(crate) struct AuthenticationCache {
    state: RwLock<State>,
    changed: watch::Sender<u64>,
}
impl Default for AuthenticationCache {
    fn default() -> Self {
        let (changed, _) = watch::channel(0);
        Self {
            state: RwLock::new(State {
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
impl AuthenticationCache {
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }
    pub fn connection(&self) -> Connection {
        self.state.read().expect("authentication cache").connection
    }
    pub fn connected(&self) -> u64 {
        let mut state = self.state.write().expect("authentication cache");
        let now = Instant::now();
        if state.connection.connected {
            let id = state.connection.id;
            state.disconnected.insert(id, now);
        }
        state
            .disconnected
            .retain(|_, at| now.duration_since(*at) <= GRACE);
        state.connection.id += 1;
        state.connection.version += 1;
        state.connection.connected = true;
        state.connection.disconnected_at = None;
        state.entries.clear();
        self.changed.send_replace(state.connection.version);
        state.connection.id
    }
    pub fn disconnected(&self) {
        let mut state = self.state.write().expect("authentication cache");
        if state.connection.connected {
            let id = state.connection.id;
            state.disconnected.insert(id, Instant::now());
            state.connection.version += 1;
            state.connection.connected = false;
            state.connection.disconnected_at = Some(Instant::now());
            state.entries.clear();
            self.changed.send_replace(state.connection.version);
        }
    }
    pub fn invalidate_from(&self, id: u64) {
        let mut state = self.state.write().expect("authentication cache");
        if state.connection.id == id && state.connection.connected {
            state.connection.version += 1;
            state.entries.clear();
            self.changed.send_replace(state.connection.version);
        }
    }
    pub fn disconnected_from(&self, id: u64) {
        let mut state = self.state.write().expect("authentication cache");
        if state.connection.id == id && state.connection.connected {
            let id = state.connection.id;
            state.disconnected.insert(id, Instant::now());
            state.connection.version += 1;
            state.connection.connected = false;
            state.connection.disconnected_at = Some(Instant::now());
            state.entries.clear();
            self.changed.send_replace(state.connection.version);
        }
    }
    pub fn disconnected_at(&self, id: u64) -> Option<Instant> {
        self.state
            .read()
            .expect("authentication cache")
            .disconnected
            .get(&id)
            .copied()
    }
    /// Orders a synchronous stream read/write with invalidation of its identity facts.
    pub fn with_connection<R>(&self, run: impl FnOnce(Connection) -> R) -> R {
        let state = self.state.read().expect("authentication cache");
        run(state.connection)
    }
    pub async fn authenticate(
        &self,
        service: &waymark_interconnect::InterconnectClient,
        credential: &str,
        token: &str,
        closed: &CancellationToken,
    ) -> Result<CachedAuthentication, AuthenticationError> {
        let key: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut changed = self.subscribe();
        let deadline = Instant::now() + GRACE;
        loop {
            changed.borrow_and_update();
            let (version, connection_id) = {
                let state = self.state.read().expect("authentication cache");
                if !state.connection.connected {
                    return Err(AuthenticationError::Unavailable);
                }
                if let Some(entry) = state
                    .entries
                    .get(&key)
                    .filter(|e| e.reusable_until > Instant::now())
                {
                    return Ok(entry.clone());
                }
                (state.connection.version, state.connection.id)
            };
            let sent = Instant::now();
            if sent >= deadline {
                return Err(AuthenticationError::Unavailable);
            }
            let context = CallContext {
                credential: Some(credential.into()),
                cancellation: closed.child_token(),
            };
            let mut service = service.clone();
            let request = context
                .request(SsoToken {
                    token: token.into(),
                })
                .map_err(|_| AuthenticationError::Unavailable)?;
            let result = tokio::select! {
             biased;
             _=closed.cancelled()=>return Err(AuthenticationError::Unavailable),
             _=tokio::time::sleep_until(deadline)=>return Err(AuthenticationError::Unavailable),
             _=changed.changed()=>continue,
             result=service.authenticate(request)=>result,
            };
            let mut state = self.state.write().expect("authentication cache");
            if !state.connection.connected {
                return Err(AuthenticationError::Unavailable);
            }
            if state.connection.version != version {
                continue;
            }
            let authentication = result
                .map_err(|e| {
                    if e.code() == tonic::Code::Unauthenticated {
                        AuthenticationError::Invalid
                    } else {
                        AuthenticationError::Unavailable
                    }
                })?
                .into_inner();
            if authentication.identity.is_none() || authentication.expires_at.is_none() {
                return Err(AuthenticationError::Unavailable);
            }
            let expiry: SystemTime = authentication
                .expires_at
                .expect("checked expiry")
                .try_into()
                .map_err(|_| AuthenticationError::Unavailable)?;
            let remaining = expiry
                .duration_since(SystemTime::now())
                .map_err(|_| AuthenticationError::Invalid)?;
            if remaining.is_zero() {
                return Err(AuthenticationError::Invalid);
            }
            let expires = Instant::now() + remaining;
            let reusable_until = expires
                .min(sent + Duration::from_millis(authentication.cache_ttl_ms.min(1000) as u64));
            let result = CachedAuthentication {
                authentication,
                connection_id,
                expires,
                reusable_until,
                version,
            };
            // Zero TTL and replies received after their cache allowance still serve the original call.
            if reusable_until > Instant::now() {
                if state.entries.len() >= CACHE_CAPACITY {
                    state
                        .entries
                        .retain(|_, v| v.reusable_until > Instant::now());
                }
                if state.entries.len() < CACHE_CAPACITY {
                    state.entries.insert(key, result.clone());
                }
            }
            return Ok(result);
        }
    }
}
