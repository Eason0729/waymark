//! Deployment settings are environment variables; help derives from the same defaults.
use clap::{Arg, ArgMatches, Command, value_parser};
use std::{io, path::PathBuf, time::Duration};
use waymark_http::{Budget, RateLimitConfig};
use waymark_management::{CoreConfig, authentication::AuthenticationConfig};
use zeroize::Zeroizing;

pub(crate) struct Config {
    pub core: CoreConfig,
    pub account_id: String,
    pub zone_id: String,
    pub api_token: Zeroizing<String>,
    pub state_dir: PathBuf,
    pub socket: Option<PathBuf>,
    pub dashboard_dir: Option<PathBuf>,
    pub docker: waymark_docker::DockerConfig,
    pub authentication: AuthenticationConfig,
    pub rate_limits: RateLimitConfig,
    pub retry: Duration,
}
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
        .arg(setting("encryption-key", "WAYMARK_ENCRYPTION_KEY", "Base64-encoded 32-byte encryption key; generate with core keygen").required(true))
        .arg(setting("state-dir", "WAYMARK_STATE_DIR", "Persistent directory (default: $XDG_STATE_HOME/waymark/core or ~/.local/state/waymark/core)").value_parser(value_parser!(PathBuf)))
        .arg(setting("socket", "WAYMARK_SOCKET", "Private Unix socket (default: <state-dir>/core.sock)").value_parser(value_parser!(PathBuf)))
        .arg(setting("dashboard-dir", "WAYMARK_DASHBOARD_DIR", "Override bundled dashboard assets").value_parser(value_parser!(PathBuf)))
        .arg(setting("docker-socket", "WAYMARK_DOCKER_SOCKET", "Docker socket").default_value("/var/run/docker.sock").value_parser(value_parser!(PathBuf)))
        .arg(number("docker-timeout", "WAYMARK_DOCKER_TIMEOUT_SECONDS", 30))
        .arg(number("docker-retry", "WAYMARK_DOCKER_RETRY_SECONDS", 1))
        .arg(number("provider-retry", "WAYMARK_PROVIDER_RETRY_SECONDS", 5))
        .arg(setting("log", "WAYMARK_LOG", "Tracing filter").default_value("warn,waymark_core=info"))
        .arg(setting("issuer", "WAYMARK_AUTH_ISSUER", "Authenticator issuer").default_value("Waymark"));
    let defaults = AuthenticationConfig::new([0; 32]);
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
    Command::new("core")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(start)
        .subcommand(
            Command::new("keygen")
                .about("Print a random encryption key for WAYMARK_ENCRYPTION_KEY"),
        )
}
fn budgets(config: &RateLimitConfig) -> [(&'static str, Budget); 8] {
    [
        ("global-requests", config.global.requests),
        ("global-upload", config.global.upload),
        ("authenticated-requests", config.authenticated.requests),
        ("authenticated-upload", config.authenticated.upload),
        ("unauthenticated-requests", config.unauthenticated.requests),
        ("unauthenticated-upload", config.unauthenticated.upload),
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
    pub fn from_args(args: &ArgMatches) -> io::Result<Self> {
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
        let encoded = Zeroizing::new(text(args, "encryption-key"));
        let decoded = Zeroizing::new(data_encoding::BASE64.decode(encoded.as_bytes()).map_err(
            |_| {
                io::Error::other("WAYMARK_ENCRYPTION_KEY must contain a Base64-encoded 32-byte key")
            },
        )?);
        let key = decoded.as_slice().try_into().map_err(|_| {
            io::Error::other("WAYMARK_ENCRYPTION_KEY must contain a Base64-encoded 32-byte key")
        })?;
        let mut authentication = AuthenticationConfig::new(key);
        authentication.issuer = text(args, "issuer");
        authentication.minimum_password_length = integer(args, "password-min");
        authentication.maximum_password_length = integer(args, "password-max");
        authentication.session_lifetime = seconds(args, "session-seconds");
        authentication.challenge_lifetime = seconds(args, "challenge-seconds");
        authentication.enrollment_lifetime = seconds(args, "enrollment-seconds");
        authentication.installation_lifetime = seconds(args, "installation-seconds");
        authentication.challenge_attempts = integer(args, "challenge-attempts")
            .try_into()
            .map_err(|_| io::Error::other("WAYMARK_CHALLENGE_ATTEMPTS is too large"))?;
        authentication.recovery_code_count = integer(args, "recovery-codes");
        authentication.maximum_records = integer(args, "max-records");
        authentication.password_workers = integer(args, "password-workers");
        let mut rate_limits = RateLimitConfig::default();
        for (name, budget) in [
            ("global-requests", &mut rate_limits.global.requests),
            ("global-upload", &mut rate_limits.global.upload),
            (
                "authenticated-requests",
                &mut rate_limits.authenticated.requests,
            ),
            (
                "authenticated-upload",
                &mut rate_limits.authenticated.upload,
            ),
            (
                "unauthenticated-requests",
                &mut rate_limits.unauthenticated.requests,
            ),
            (
                "unauthenticated-upload",
                &mut rate_limits.unauthenticated.upload,
            ),
            ("sso-global", &mut rate_limits.sso_global),
            ("sso-ip", &mut rate_limits.sso_ip),
        ] {
            *budget = Budget {
                amount: *args.get_one(&format!("{name}-amount")).unwrap(),
                window: seconds(args, &format!("{name}-window")),
                burst: *args.get_one(&format!("{name}-burst")).unwrap(),
            };
        }
        let state_dir = args
            .get_one::<PathBuf>("state-dir")
            .cloned()
            .map(Ok)
            .unwrap_or_else(default_state)?;
        if !state_dir.is_absolute() {
            return Err(io::Error::other("WAYMARK_STATE_DIR must be absolute"));
        }
        let api_token = Zeroizing::new(text(args, "api-token"));
        if api_token.is_empty() {
            return Err(io::Error::other("WAYMARK_CLOUDFLARE_API_TOKEN is required"));
        }
        Ok(Self {
            core: CoreConfig { zone, hostname },
            account_id,
            zone_id,
            api_token,
            state_dir,
            socket: args.get_one::<PathBuf>("socket").cloned(),
            dashboard_dir: args.get_one::<PathBuf>("dashboard-dir").cloned(),
            docker: waymark_docker::DockerConfig {
                socket_path: args.get_one::<PathBuf>("docker-socket").unwrap().clone(),
                request_timeout: seconds(args, "docker-timeout"),
                reconnect_delay: seconds(args, "docker-retry"),
            },
            authentication,
            rate_limits,
            retry: seconds(args, "provider-retry"),
        })
    }
}
fn default_state() -> io::Result<PathBuf> {
    std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(".local/state"))
        })
        .map(|base| base.join("waymark/core"))
        .ok_or_else(|| io::Error::other("set WAYMARK_STATE_DIR to locate persistent state"))
}
