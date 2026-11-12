//! Deployment settings are environment variables; help derives from the same defaults.
use clap::{Arg, ArgMatches, Command, value_parser};
use std::{io, path::PathBuf, time::Duration};
use waymark_http::{Budget, RateLimitConfig};
use waymark_management::{
    CoreConfig,
    authentication::{AuthenticationPolicy, EncryptionKey},
};
use zeroize::Zeroizing;

pub(crate) struct Config {
    pub core: CoreConfig,
    pub account_id: String,
    pub zone_id: String,
    pub api_token: Zeroizing<String>,
    pub state_dir: PathBuf,
    pub socket: Option<PathBuf>,
    pub docker: waymark_docker::DockerConfig,
    /// `None` reads or creates `encryption.key` in the state directory.
    pub encryption_key: Option<EncryptionKey>,
    pub authentication: AuthenticationPolicy,
    pub rate_limits: RateLimitConfig,
    pub retry: Duration,
}
#[cfg(feature = "development")]
const STATE_DIR_HELP: &str = "Persistent directory (default: <workspace>/target/waymark/core)";
#[cfg(not(feature = "development"))]
const STATE_DIR_HELP: &str = "Persistent directory";
fn setting(name: &str, env: &str, help: &str) -> Arg {
    Arg::new(name.to_owned())
        .long(name.to_owned())
        .env(env.to_owned())
        .help(help.to_owned())
        .hide_env_values(true)
}
fn number(name: &str, env: &str, value: u64) -> Arg {
    setting(
        name,
        env,
        "Positive integer; durations are in seconds and upload sizes are bytes",
    )
    .default_value(value.to_string())
    .value_parser(value_parser!(u64).range(1..))
}
pub(crate) fn command() -> Command {
    let mut start = Command::new("start").about("Serve Core through Cloudflare Tunnel using a private Unix socket")
        .arg(setting("zone", "WAYMARK_ZONE", "Cloudflare DNS zone name").required(true))
        .arg(setting("hostname", "WAYMARK_HOSTNAME", "Management hostname (default: dashboard.<zone>)"))
        .arg(setting("account-id", "WAYMARK_CLOUDFLARE_ACCOUNT_ID", "Cloudflare account ID").required(true))
        .arg(setting("zone-id", "WAYMARK_CLOUDFLARE_ZONE_ID", "Cloudflare zone ID").required(true))
        .arg(setting("api-token", "WAYMARK_CLOUDFLARE_API_TOKEN", "Cloudflare API token").required(true))
        .arg(setting("encryption-key", "WAYMARK_ENCRYPTION_KEY", "Base64-encoded 32-byte encryption key (default: <state-dir>/encryption.key, created on first start)"))
        .arg(setting("state-dir", "WAYMARK_STATE_DIR", STATE_DIR_HELP).value_parser(value_parser!(PathBuf)))
        .arg(setting("socket", "WAYMARK_SOCKET", "Private Unix socket (default: <state-dir>/core.sock)").value_parser(value_parser!(PathBuf)))
        .arg(setting("docker-socket", "WAYMARK_DOCKER_SOCKET", "Docker socket").default_value("/var/run/docker.sock").value_parser(value_parser!(PathBuf)))
        .arg(number("docker-timeout", "WAYMARK_DOCKER_TIMEOUT_SECONDS", 30))
        .arg(number("docker-retry", "WAYMARK_DOCKER_RETRY_SECONDS", 1))
        .arg(number("provider-retry", "WAYMARK_PROVIDER_RETRY_SECONDS", 5))
        .arg(setting("log", "WAYMARK_LOG", "Tracing filter").default_value("warn,waymark_core=info,waymark_management=info,waymark_proxy=info,waymark_interconnect=info,waymark_docker=info,cloudflared=info"))
        .arg(setting("issuer", "WAYMARK_AUTH_ISSUER", "Authenticator issuer").default_value("Waymark"));
    start = rate_limit_arguments(authentication_arguments(start));
    Command::new("core")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(start)
        .subcommand(
            Command::new("keygen")
                .about("Print a random encryption key for WAYMARK_ENCRYPTION_KEY"),
        )
}
/// Authentication policy settings, defaulting to `AuthenticationPolicy::default()`.
fn authentication_arguments(mut start: Command) -> Command {
    let defaults = AuthenticationPolicy::default();
    for (name, env, value) in [
        (
            "password-min",
            "WAYMARK_PASSWORD_MIN_LENGTH",
            defaults.minimum_password_length as u64,
        ),
        (
            "password-max",
            "WAYMARK_PASSWORD_MAX_LENGTH",
            defaults.maximum_password_length as u64,
        ),
        (
            "session-seconds",
            "WAYMARK_SESSION_SECONDS",
            defaults.session_lifetime.as_secs(),
        ),
        (
            "challenge-seconds",
            "WAYMARK_CHALLENGE_SECONDS",
            defaults.challenge_lifetime.as_secs(),
        ),
        (
            "enrollment-seconds",
            "WAYMARK_ENROLLMENT_SECONDS",
            defaults.enrollment_lifetime.as_secs(),
        ),
        (
            "installation-seconds",
            "WAYMARK_INSTALLATION_SECONDS",
            defaults.installation_lifetime.as_secs(),
        ),
        (
            "oauth-access-token-seconds",
            "WAYMARK_OAUTH_ACCESS_TOKEN_SECONDS",
            defaults.oauth_access_token_lifetime.as_secs(),
        ),
        (
            "challenge-attempts",
            "WAYMARK_CHALLENGE_ATTEMPTS",
            defaults.challenge_attempts as u64,
        ),
        (
            "recovery-codes",
            "WAYMARK_RECOVERY_CODES",
            defaults.recovery_code_count as u64,
        ),
        (
            "max-records",
            "WAYMARK_MAX_RECORDS",
            defaults.maximum_records as u64,
        ),
        (
            "password-workers",
            "WAYMARK_PASSWORD_WORKERS",
            defaults.password_workers as u64,
        ),
    ] {
        start = start.arg(number(name, env, value));
    }
    start
}
/// Rate limit settings, defaulting to `RateLimitConfig::default()`.
fn rate_limit_arguments(mut start: Command) -> Command {
    let limits = RateLimitConfig::default();
    for (group, budget) in budgets(&limits) {
        let env = format!("WAYMARK_{}", group.to_ascii_uppercase().replace('-', "_"));
        start = start
            .arg(number(
                &format!("{group}-amount"),
                &format!("{env}_AMOUNT"),
                budget.amount,
            ))
            .arg(number(
                &format!("{group}-window"),
                &format!("{env}_WINDOW_SECONDS"),
                budget.window.as_secs(),
            ))
            .arg(number(
                &format!("{group}-burst"),
                &format!("{env}_BURST"),
                budget.burst,
            ));
    }
    start
}
fn budgets(config: &RateLimitConfig) -> [(&'static str, Budget); 5] {
    [
        ("global-requests", config.global),
        ("authenticated-requests", config.authenticated),
        ("unauthenticated-requests", config.unauthenticated),
        ("sso-global", config.sso_global),
        ("sso-ip", config.sso_ip),
    ]
}
fn integer(args: &ArgMatches, name: &str) -> usize {
    usize::try_from(*args.get_one::<u64>(name).expect("default")).expect("64-bit platform")
}
fn seconds(args: &ArgMatches, name: &str) -> Duration {
    Duration::from_secs(*args.get_one::<u64>(name).expect("default"))
}
fn text(args: &ArgMatches, name: &str) -> String {
    args.get_one::<String>(name)
        .expect("required or default")
        .clone()
}
impl Config {
    /// Settings are validated in this order, so the first invalid one is reported.
    pub fn from_args(args: &ArgMatches) -> io::Result<Self> {
        let core = core_config(args)?;
        let (account_id, zone_id) = cloudflare_ids(args)?;
        let encryption_key = encryption_key(args)?;
        let authentication = authentication_policy(args)?;
        let state_dir = state_dir(args)?;
        let api_token = Zeroizing::new(text(args, "api-token"));
        if api_token.is_empty() {
            return Err(io::Error::other("WAYMARK_CLOUDFLARE_API_TOKEN is required"));
        }
        Ok(Self {
            core,
            account_id,
            zone_id,
            api_token,
            state_dir,
            socket: args.get_one::<PathBuf>("socket").cloned(),
            docker: waymark_docker::DockerConfig {
                socket_path: args.get_one::<PathBuf>("docker-socket").unwrap().clone(),
                request_timeout: seconds(args, "docker-timeout"),
                reconnect_delay: seconds(args, "docker-retry"),
            },
            encryption_key,
            authentication,
            rate_limits: rate_limits(args),
            retry: seconds(args, "provider-retry"),
        })
    }
}
fn core_config(args: &ArgMatches) -> io::Result<CoreConfig> {
    let zone = text(args, "zone");
    let hostname = args
        .get_one::<String>("hostname")
        .cloned()
        .unwrap_or_else(|| format!("dashboard.{zone}"));
    waymark_protocol::validation::hostname(&zone).map_err(io::Error::other)?;
    waymark_protocol::validation::hostname(&hostname).map_err(io::Error::other)?;
    if hostname != zone && !hostname.ends_with(&format!(".{zone}")) {
        return Err(io::Error::other("WAYMARK_HOSTNAME must be in WAYMARK_ZONE"));
    }
    Ok(CoreConfig { zone, hostname })
}
fn cloudflare_ids(args: &ArgMatches) -> io::Result<(String, String)> {
    let account_id = text(args, "account-id");
    let zone_id = text(args, "zone-id");
    for (name, id) in [
        ("WAYMARK_CLOUDFLARE_ACCOUNT_ID", &account_id),
        ("WAYMARK_CLOUDFLARE_ZONE_ID", &zone_id),
    ] {
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::other(format!(
                "{name} must be a 32-digit hexadecimal identifier"
            )));
        }
    }
    Ok((account_id, zone_id))
}
fn encryption_key(args: &ArgMatches) -> io::Result<Option<EncryptionKey>> {
    args.get_one::<String>("encryption-key")
        .map(|encoded| decode_key(encoded, "WAYMARK_ENCRYPTION_KEY"))
        .transpose()
}
/// Decode a Base64 32-byte key; `source` names it in the error.
pub(crate) fn decode_key(encoded: &str, source: &str) -> io::Result<EncryptionKey> {
    let invalid = || {
        io::Error::other(format!(
            "{source} must contain a Base64-encoded 32-byte key"
        ))
    };
    let decoded = Zeroizing::new(
        data_encoding::BASE64
            .decode(encoded.trim().as_bytes())
            .map_err(|_| invalid())?,
    );
    let key = decoded.as_slice().try_into().map_err(|_| invalid())?;
    Ok(EncryptionKey::new(key))
}
/// A random Base64 32-byte key.
pub(crate) fn generate_key() -> io::Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(bytes.as_mut())
        .map_err(|_| io::Error::other("could not generate encryption key"))?;
    Ok(Zeroizing::new(data_encoding::BASE64.encode(bytes.as_ref())))
}
fn authentication_policy(args: &ArgMatches) -> io::Result<AuthenticationPolicy> {
    let challenge_attempts = integer(args, "challenge-attempts")
        .try_into()
        .map_err(|_| io::Error::other("WAYMARK_CHALLENGE_ATTEMPTS is too large"))?;
    Ok(AuthenticationPolicy {
        issuer: text(args, "issuer"),
        minimum_password_length: integer(args, "password-min"),
        maximum_password_length: integer(args, "password-max"),
        session_lifetime: seconds(args, "session-seconds"),
        challenge_lifetime: seconds(args, "challenge-seconds"),
        enrollment_lifetime: seconds(args, "enrollment-seconds"),
        installation_lifetime: seconds(args, "installation-seconds"),
        oauth_access_token_lifetime: seconds(args, "oauth-access-token-seconds"),
        challenge_attempts,
        recovery_code_count: integer(args, "recovery-codes"),
        maximum_records: integer(args, "max-records"),
        password_workers: integer(args, "password-workers"),
    })
}
fn rate_limits(args: &ArgMatches) -> RateLimitConfig {
    let mut limits = RateLimitConfig::default();
    let budgets = [
        ("global-requests", &mut limits.global),
        ("authenticated-requests", &mut limits.authenticated),
        ("unauthenticated-requests", &mut limits.unauthenticated),
        ("sso-global", &mut limits.sso_global),
        ("sso-ip", &mut limits.sso_ip),
    ];
    for (name, budget) in budgets {
        *budget = Budget {
            amount: *args.get_one(&format!("{name}-amount")).unwrap(),
            window: seconds(args, &format!("{name}-window")),
            burst: *args.get_one(&format!("{name}-burst")).unwrap(),
        };
    }
    limits
}
fn state_dir(args: &ArgMatches) -> io::Result<PathBuf> {
    let state_dir = args
        .get_one::<PathBuf>("state-dir")
        .cloned()
        .or_else(development_state_dir)
        .ok_or_else(|| io::Error::other("set WAYMARK_STATE_DIR to locate persistent state"))?;
    if !state_dir.is_absolute() {
        return Err(io::Error::other("WAYMARK_STATE_DIR must be absolute"));
    }
    Ok(state_dir)
}
/// Development builds keep state in the workspace's build directory.
fn development_state_dir() -> Option<PathBuf> {
    #[cfg(feature = "development")]
    return waymark_interconnect::installation::development_state_dir(
        env!("CARGO_MANIFEST_DIR"),
        "core",
    );
    #[cfg(not(feature = "development"))]
    None
}
