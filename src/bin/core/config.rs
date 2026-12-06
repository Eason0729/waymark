//! Deployment settings are environment variables; help derives from the same defaults.
use clap::{Arg, ArgMatches, Command, value_parser};
use std::{
    io,
    path::{Path, PathBuf},
};
use waymark::management::{CoreConfig, authentication::EncryptionKey};
use zeroize::Zeroizing;

pub(crate) struct Config {
    pub core: CoreConfig,
    pub account_id: String,
    pub zone_id: String,
    pub api_token: Zeroizing<String>,
    pub state_dir: PathBuf,
    pub dashboard_dir: PathBuf,
    pub socket: Option<PathBuf>,
    pub docker: waymark::docker::DockerConfig,
    /// `None` reads or creates `encryption.key` in the state directory.
    pub encryption_key: Option<EncryptionKey>,
}
#[cfg(feature = "development")]
const STATE_DIR_HELP: &str = "Persistent directory (default: <workspace>/target/waymark/core)";
#[cfg(not(feature = "development"))]
const STATE_DIR_HELP: &str = "Persistent directory";
#[cfg(feature = "development")]
const DASHBOARD_DIR_HELP: &str = "Dashboard build (default: <workspace>/target/dashboard/dist)";
#[cfg(not(feature = "development"))]
const DASHBOARD_DIR_HELP: &str = "Dashboard build";
fn setting(name: &str, env: &str, help: &str) -> Arg {
    Arg::new(name.to_owned())
        .long(name.to_owned())
        .env(env.to_owned())
        .help(help.to_owned())
        .hide_env_values(true)
}
pub(crate) fn command() -> Command {
    let start = Command::new("start").about("Serve Core through Cloudflare Tunnel using a private Unix socket")
        .arg(setting("zone", "WAYMARK_ZONE", "Cloudflare DNS zone name").required(true))
        .arg(setting("hostname", "WAYMARK_HOSTNAME", "Management hostname (default: dashboard.<zone>)"))
        .arg(setting("account-id", "WAYMARK_CLOUDFLARE_ACCOUNT_ID", "Cloudflare account ID").required(true))
        .arg(setting("zone-id", "WAYMARK_CLOUDFLARE_ZONE_ID", "Cloudflare zone ID").required(true))
        .arg(setting("api-token", "WAYMARK_CLOUDFLARE_API_TOKEN", "Cloudflare API token").required(true))
        .arg(setting("encryption-key", "WAYMARK_ENCRYPTION_KEY", "Base64-encoded 32-byte encryption key (default: <state-dir>/encryption.key, created on first start)"))
        .arg(setting("state-dir", "WAYMARK_STATE_DIR", STATE_DIR_HELP).value_parser(value_parser!(PathBuf)))
        .arg(setting("dashboard-dir", "WAYMARK_DASHBOARD_DIR", DASHBOARD_DIR_HELP).value_parser(value_parser!(PathBuf)))
        .arg(setting("socket", "WAYMARK_SOCKET", "Private Unix socket (default: <state-dir>/core.sock)").value_parser(value_parser!(PathBuf)))
        .arg(setting("docker-socket", "WAYMARK_DOCKER_SOCKET", "Docker socket").default_value("/var/run/docker.sock").value_parser(value_parser!(PathBuf)))
        .arg(setting("log", "WAYMARK_LOG", "Tracing filter").default_value("warn,core=info,waymark::management=info,waymark::proxy=info,waymark::interconnect=info,waymark::docker=info,cloudflared=info"));
    Command::new("core")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(start)
        .subcommand(
            Command::new("keygen")
                .about("Print a random encryption key for WAYMARK_ENCRYPTION_KEY"),
        )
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
        let state_dir = state_dir(args)?;
        let dashboard_dir = dashboard_dir(args)?;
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
            dashboard_dir,
            socket: args.get_one::<PathBuf>("socket").cloned(),
            docker: waymark::docker::DockerConfig {
                socket_path: args.get_one::<PathBuf>("docker-socket").unwrap().clone(),
                ..Default::default()
            },
            encryption_key,
        })
    }
}
fn core_config(args: &ArgMatches) -> io::Result<CoreConfig> {
    let zone = text(args, "zone");
    let hostname = args
        .get_one::<String>("hostname")
        .cloned()
        .unwrap_or_else(|| format!("dashboard.{zone}"));
    waymark::protocol::validation::management_hostname(&hostname, &zone).map_err(|error| {
        io::Error::other(format!(
            "WAYMARK_HOSTNAME must be one label under WAYMARK_ZONE: {error}"
        ))
    })?;
    Ok(CoreConfig { zone, hostname })
}
fn cloudflare_ids(args: &ArgMatches) -> io::Result<(String, String)> {
    let account_id = text(args, "account-id");
    let zone_id = text(args, "zone-id");
    for (name, id) in [
        ("WAYMARK_CLOUDFLARE_ACCOUNT_ID", &account_id),
        ("WAYMARK_CLOUDFLARE_ZONE_ID", &zone_id),
    ] {
        if !cloudflare_api::valid_identifier(id) {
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
    getrandom::fill(bytes.as_mut())
        .map_err(|_| io::Error::other("could not generate encryption key"))?;
    Ok(Zeroizing::new(data_encoding::BASE64.encode(bytes.as_ref())))
}
fn state_dir(args: &ArgMatches) -> io::Result<PathBuf> {
    let state_dir = args
        .get_one::<PathBuf>("state-dir")
        .cloned()
        .or_else(|| waymark::program::development_state_dir("core"))
        .ok_or_else(|| io::Error::other("set WAYMARK_STATE_DIR to locate persistent state"))?;
    if !state_dir.is_absolute() {
        return Err(io::Error::other("WAYMARK_STATE_DIR must be absolute"));
    }
    Ok(state_dir)
}
fn dashboard_dir(args: &ArgMatches) -> io::Result<PathBuf> {
    args.get_one::<PathBuf>("dashboard-dir")
        .cloned()
        .or_else(|| {
            cfg!(feature = "development")
                .then(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("target/dashboard/dist"))
        })
        .ok_or_else(|| io::Error::other("set WAYMARK_DASHBOARD_DIR to locate the dashboard build"))
}
