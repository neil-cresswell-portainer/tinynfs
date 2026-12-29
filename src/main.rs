//! TinyNFS: one NFSv4 share, and a web page that manages which source IPs may
//! use it.
//!
//! The NFS protocol itself is handled by the `nextnfs-server` library. This
//! binary sets its policy (one share, deny by default), stores
//! the allow-list and serves the web page.

use std::io::{IsTerminal, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use base64::Engine;
use nextnfs_server::export_manager::{AccessConfig, ExportManagerHandle, SecFlavor, SquashMode};
use nextnfs_server::NFSServer;
use serde::{Deserialize, Serialize};
use tls::{Peer, TlsListener};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::Mutex;
use tracing::{error, info, warn};

mod tls;

type Error = Box<dyn std::error::Error + Send + Sync>;

const SHARE_NAME: &str = "share";
/// uid and gid that a client's root user is mapped to (nobody/nogroup) when
/// root squash is on.
const ANON_ID: u32 = 65534;
/// nextnfs treats an empty client list as "allow everyone". An empty list here
/// must mean "allow no one", so it is passed on as an address that can never be
/// the source of a TCP connection.
const NOBODY: &str = "255.255.255.255/32";
const MIN_PASSWORD_LEN: usize = 8;

// ---------------------------------------------------------------------------
// Allow-list
// ---------------------------------------------------------------------------

/// Checks an IPv4 address or CIDR and returns it in one canonical form, so
/// `10.0.0.7/24` is stored as `10.0.0.0/24` and `10.0.0.7/32` as `10.0.0.7`.
fn normalize_client(input: &str) -> Result<String, String> {
    let input = input.trim();
    let bad = || format!("'{input}' is not an IPv4 address or CIDR range");
    let (addr, prefix) = match input.split_once('/') {
        Some((a, p)) => {
            if p.is_empty() || p.len() > 2 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad());
            }
            (a, p.parse::<u32>().map_err(|_| bad())?)
        }
        None => (input, 32),
    };
    let addr: Ipv4Addr = addr.parse().map_err(|_| bad())?;
    match prefix {
        32 => Ok(addr.to_string()),
        1..=31 => {
            let net = u32::from(addr) & (u32::MAX << (32 - prefix));
            Ok(format!("{}/{prefix}", Ipv4Addr::from(net)))
        }
        0 => Ok("0.0.0.0/0".into()),
        _ => Err(bad()),
    }
}

/// The access policy for the share.
fn access_config(clients: &[String], root_squash: bool) -> AccessConfig {
    AccessConfig {
        clients: if clients.is_empty() {
            vec![NOBODY.into()]
        } else {
            clients.to_vec()
        },
        squash: if root_squash { SquashMode::RootSquash } else { SquashMode::None },
        anon_uid: ANON_ID,
        anon_gid: ANON_ID,
        sec: vec![SecFlavor::Sys],
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    allowed_clients: Vec<String>,
}

impl Settings {
    /// A missing file is a first start. Anything unreadable or invalid is an
    /// error: guessing at an access list is not safe.
    fn load(path: &Path) -> Result<Self, Error> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(format!("cannot read {}: {e}", path.display()).into()),
        };
        let raw: Settings = serde_json::from_str(&text)
            .map_err(|e| format!("{} is not valid: {e}", path.display()))?;
        let mut allowed_clients = Vec::new();
        for c in &raw.allowed_clients {
            let c = normalize_client(c).map_err(|e| format!("{}: {e}", path.display()))?;
            if !allowed_clients.contains(&c) {
                allowed_clients.push(c);
            }
        }
        Ok(Self { allowed_clients })
    }

    /// Writes a temporary file and renames it, so a crash leaves either the
    /// old list or the new one.
    fn save(&self, path: &Path) -> std::io::Result<()> {
        let tmp = path.with_extension("tmp");
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(self)?)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        match path.parent() {
            Some(dir) => std::fs::File::open(dir)?.sync_all(),
            None => Ok(()),
        }
    }
}

// ---------------------------------------------------------------------------
// Web page and API
// ---------------------------------------------------------------------------

struct App {
    user: String,
    password: String,
    settings_path: PathBuf,
    settings: Mutex<Settings>,
    exports: ExportManagerHandle,
    root_squash: bool,
}

impl App {
    /// Saves the new list, then applies it to the running NFS server. The
    /// caller holds the lock, so changes happen one at a time.
    async fn change(&self, current: &mut Settings, clients: Vec<String>) -> Result<(), ApiError> {
        let next = Settings { allowed_clients: clients };
        next.save(&self.settings_path)
            .map_err(|e| ApiError::internal(format!("the list could not be saved: {e}")))?;
        self.exports
            .set_access(SHARE_NAME, access_config(&next.allowed_clients, self.root_squash))
            .await
            .map_err(|e| ApiError::internal(format!("the list could not be applied: {e}")))?;
        info!(clients = ?next.allowed_clients, "allow-list changed");
        *current = next;
        Ok(())
    }
}

struct ApiError(StatusCode, String);

impl ApiError {
    fn internal(msg: String) -> Self {
        error!("{msg}");
        Self(StatusCode::INTERNAL_SERVER_ERROR, msg)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

#[derive(Deserialize)]
struct ClientBody {
    client: String,
}

#[derive(Serialize)]
struct StateBody {
    allowed_clients: Vec<String>,
    your_ip: String,
    root_squash: bool,
}

async fn get_state(
    State(app): State<Arc<App>>,
    ConnectInfo(Peer(peer)): ConnectInfo<Peer>,
) -> Json<StateBody> {
    Json(StateBody {
        allowed_clients: app.settings.lock().await.allowed_clients.clone(),
        your_ip: peer.ip().to_string(),
        root_squash: app.root_squash,
    })
}

async fn add_client(
    State(app): State<Arc<App>>,
    Json(body): Json<ClientBody>,
) -> Result<StatusCode, ApiError> {
    let client =
        normalize_client(&body.client).map_err(|e| ApiError(StatusCode::BAD_REQUEST, e))?;
    let mut settings = app.settings.lock().await;
    if settings.allowed_clients.contains(&client) {
        return Err(ApiError(StatusCode::CONFLICT, format!("{client} is already allowed")));
    }
    let mut next = settings.allowed_clients.clone();
    next.push(client);
    app.change(&mut settings, next).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_client(
    State(app): State<Arc<App>>,
    Json(body): Json<ClientBody>,
) -> Result<StatusCode, ApiError> {
    let mut settings = app.settings.lock().await;
    let mut next = settings.allowed_clients.clone();
    next.retain(|c| *c != body.client);
    if next.len() == settings.allowed_clients.len() {
        return Err(ApiError(StatusCode::NOT_FOUND, format!("{} is not in the list", body.client)));
    }
    app.change(&mut settings, next).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Reports whether the share is still being served, not just the web page.
async fn health(Extension(exports): Extension<ExportManagerHandle>) -> Response {
    if exports.list_exports().await.len() == 1 {
        (StatusCode::OK, "ok\n").into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "share not available\n").into_response()
    }
}

/// Compares without stopping at the first difference.
fn same_secret(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// The user name and password of an HTTP Basic login.
fn login_from(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let encoded = value.strip_prefix("Basic ")?;
    let decoded = base64::engine::general_purpose::STANDARD.decode(encoded).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    text.split_once(':').map(|(user, password)| (user.to_string(), password.to_string()))
}

/// HTTP Basic auth with the one administrator account.
async fn require_login(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    if let Some((user, password)) = login_from(req.headers()) {
        // Both are always compared, so the timing does not tell which is wrong.
        let user_ok = same_secret(user.as_bytes(), app.user.as_bytes());
        let password_ok = same_secret(password.as_bytes(), app.password.as_bytes());
        if user_ok & password_ok {
            return next.run(req).await;
        }
        warn!("web login refused: wrong user name or password");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Basic realm=\"TinyNFS\"")],
        "Login required\n",
    )
        .into_response()
}

/// Browsers resend Basic credentials on requests started by other sites. They
/// cannot add this header across sites, so changes must carry it.
async fn require_same_site(req: Request, next: Next) -> Response {
    if req.headers().contains_key("x-tinynfs") {
        next.run(req).await
    } else {
        ApiError(StatusCode::FORBIDDEN, "missing X-TinyNFS header".into()).into_response()
    }
}

/// The page with its images written into it, so it loads nothing else.
static PAGE: LazyLock<String> = LazyLock::new(|| {
    let base64 = |image: &[u8]| base64::engine::general_purpose::STANDARD.encode(image);
    include_str!("index.html")
        .replace("{{LOGO}}", &base64(include_bytes!("../assets/logo-web.png")))
        .replace("{{FAVICON}}", &base64(include_bytes!("../assets/favicon.png")))
});

async fn page() -> impl IntoResponse {
    (
        [
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Html(PAGE.as_str()),
    )
}

fn router(app: Arc<App>) -> Router {
    let exports = app.exports.clone();
    Router::new()
        .route(
            "/api/clients",
            post(add_client)
                .delete(remove_client)
                .route_layer(middleware::from_fn(require_same_site)),
        )
        .route("/api/state", get(get_state))
        .route("/", get(page))
        .route_layer(middleware::from_fn_with_state(app.clone(), require_login))
        .with_state(app)
        // Added after the password layer, so it needs no login.
        .route("/health", get(health).layer(Extension(exports)))
}

// ---------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| default.into())
}

/// For root squash: a client's root user arrives as `nobody`, which cannot
/// write to a directory owned by root. A brand-new volume is exactly that, so
/// an empty root-owned share is opened up the way /tmp is. A share that has
/// content, or that someone has already set up, is left alone.
fn prepare_share(dir: &Path) -> Result<(), Error> {
    let meta = std::fs::metadata(dir)?;
    let mode = meta.permissions().mode() & 0o7777;
    if meta.uid() != 0 || mode & 0o002 != 0 {
        return Ok(());
    }
    let empty = std::fs::read_dir(dir)?
        .all(|e| e.map(|e| e.file_name() == "lost+found").unwrap_or(false));
    if empty {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o1777))?;
        info!(dir = %dir.display(), "new share: permissions set to 1777 so clients can write");
    } else {
        warn!(
            dir = %dir.display(),
            mode = format!("{mode:o}"),
            "the share's top directory belongs to root and is not world-writable: \
             clients' root user (squashed to {ANON_ID}) cannot create files in it"
        );
    }
    Ok(())
}

async fn run() -> Result<(), Error> {
    let password = std::env::var("ADMIN_PASSWORD").unwrap_or_default();
    if password.is_empty() {
        return Err("ADMIN_PASSWORD is not set. In a shell, use: export ADMIN_PASSWORD='...'".into());
    }
    if password.len() < MIN_PASSWORD_LEN {
        return Err(format!("ADMIN_PASSWORD needs at least {MIN_PASSWORD_LEN} characters").into());
    }
    let user = env_or("ADMIN_USER", "tinynfs");
    if user.contains(':') {
        return Err("ADMIN_USER must not contain a colon".into());
    }
    let share_dir = env_or("SHARE_DIR", "/data");
    let config_dir = env_or("CONFIG_DIR", "/config");
    let nfs_listen: SocketAddr = env_or("NFS_LISTEN", "0.0.0.0:2049")
        .parse()
        .map_err(|e| format!("NFS_LISTEN: {e}"))?;
    if !nfs_listen.is_ipv4() {
        return Err("NFS_LISTEN must be an IPv4 address and port".into());
    }
    let web_listen: SocketAddr = env_or("WEB_LISTEN", "0.0.0.0:443")
        .parse()
        .map_err(|e| format!("WEB_LISTEN: {e}"))?;

    let root_squash = match env_or("ROOT_SQUASH", "off").as_str() {
        "on" => true,
        "off" => false,
        other => return Err(format!("ROOT_SQUASH must be on or off, not {other:?}").into()),
    };
    let certificate = match (env_or("TLS_CERT_FILE", ""), env_or("TLS_KEY_FILE", "")) {
        (c, k) if c.is_empty() && k.is_empty() => None,
        (c, k) if !c.is_empty() && !k.is_empty() => Some((PathBuf::from(c), PathBuf::from(k))),
        _ => return Err("set both TLS_CERT_FILE and TLS_KEY_FILE, or neither".into()),
    };

    // The share is not created when missing: that would hide a volume that was
    // not mounted, and the data would be lost with the container.
    let share_dir = std::fs::canonicalize(&share_dir)
        .map_err(|e| format!("share directory {share_dir}: {e} (is the volume mounted?)"))?;
    if !share_dir.is_dir() {
        return Err(format!("{} is not a directory", share_dir.display()).into());
    }
    std::fs::create_dir_all(&config_dir)
        .map_err(|e| format!("config directory {config_dir}: {e}"))?;
    let config_dir = std::fs::canonicalize(&config_dir)?;
    if config_dir.starts_with(&share_dir) || share_dir.starts_with(&config_dir) {
        return Err("SHARE_DIR and CONFIG_DIR must not contain one another: \
                    clients could reach the allow-list"
            .into());
    }
    let settings_path = config_dir.join("settings.json");
    let settings = Settings::load(&settings_path)?;
    let tls = tls::acceptor(certificate, &config_dir)?;
    if root_squash {
        prepare_share(&share_dir)?;
    }

    // The policy is in place before the NFS port opens.
    let exports = ExportManagerHandle::new();
    exports.add_export(SHARE_NAME.into(), share_dir.clone(), false).await?;
    exports.set_access(SHARE_NAME, access_config(&settings.allowed_clients, root_squash)).await?;
    if settings.allowed_clients.is_empty() {
        warn!("no clients are allowed yet: add one on the web page");
    }

    // No state_dir: a restarted server then tells clients to reclaim their
    // opens and locks, where nextnfs would restore the clients without them.
    let mut builder = NFSServer::builder();
    builder.bind(&nfs_listen.to_string()).export_manager(exports.clone());
    let nfs = builder.build();

    let web = tokio::net::TcpListener::bind(web_listen)
        .await
        .and_then(|tcp| TlsListener::new(tcp, tls))
        .map_err(|e| format!("web page on {web_listen}: {e}"))?;
    info!(
        share = %share_dir.display(),
        nfs = %nfs_listen,
        web = %web_listen,
        clients = ?settings.allowed_clients,
        "TinyNFS {} starting, root squash {}",
        env!("CARGO_PKG_VERSION"),
        if root_squash { "on" } else { "off" }
    );

    let app = Arc::new(App {
        user,
        password,
        settings_path,
        settings: Mutex::new(settings),
        exports,
        root_squash,
    });
    let service = router(app).into_make_service_with_connect_info::<Peer>();

    // As PID 1 in a container the default signal actions do not apply, so both
    // stop signals are handled here.
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    let nfs_task = tokio::spawn(async move { nfs.start_async().await });
    tokio::select! {
        r = nfs_task => Err(match r {
            Err(e) => format!("NFS server stopped: {e}").into(),
            Ok(()) => "NFS server stopped".into(),
        }),
        r = async { axum::serve(web, service).await } => {
            Err(format!("web server stopped: {r:?}").into())
        }
        _ = term.recv() => { info!("stopping"); Ok(()) }
        _ = int.recv() => { info!("stopping"); Ok(()) }
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_ansi(std::io::stdout().is_terminal())
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            error!("{e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextnfs_server::export_manager::AccessControl;

    #[test]
    fn clients_are_normalized() {
        for (input, want) in [
            (" 10.0.0.7 ", "10.0.0.7"),
            ("10.0.0.7/32", "10.0.0.7"),
            ("10.0.0.7/24", "10.0.0.0/24"),
            ("10.0.0.7/0", "0.0.0.0/0"),
        ] {
            assert_eq!(normalize_client(input).unwrap(), want);
        }
    }

    #[test]
    fn invalid_clients_are_refused() {
        for input in ["", "10.0.0", "10.0.0.1/33", "10.0.0.1/", "10.0.0.1/+8", "host", "::1", "1.2.3.4/8/8"] {
            assert!(normalize_client(input).is_err(), "{input:?} was accepted");
        }
    }

    #[test]
    fn empty_list_denies_everyone() {
        let ac = AccessControl::new(access_config(&[], false));
        assert!(!ac.check_client("10.0.0.7:900"));
        assert!(!ac.check_client("127.0.0.1:900"));
    }

    #[test]
    fn only_listed_clients_pass() {
        let ac = AccessControl::new(access_config(&["10.0.0.7".into(), "10.1.0.0/16".into()], false));
        assert!(ac.check_client("10.0.0.7:900"));
        assert!(ac.check_client("10.1.2.3:900"));
        assert!(!ac.check_client("10.0.0.8:900"));
    }

    #[test]
    fn root_squash_follows_the_setting() {
        let on = AccessControl::new(access_config(&[], true));
        assert_eq!(on.map_ids(0, 0, &[]), (ANON_ID, ANON_ID, vec![]));
        assert_eq!(on.map_ids(1000, 1000, &[]), (1000, 1000, vec![]));
        let off = AccessControl::new(access_config(&[], false));
        assert_eq!(off.map_ids(0, 0, &[]), (0, 0, vec![]));
        assert_eq!(off.map_ids(1000, 1000, &[]), (1000, 1000, vec![]));
    }
}
