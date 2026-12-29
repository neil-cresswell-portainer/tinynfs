//! TinyNFS: one NFSv4 share, and a web page that manages which source IPs may
//! use it.
//!
//! The NFS protocol itself is handled by the `nextnfs-server` library. This
//! binary sets its policy (one share, deny by default), stores
//! the allow-list and serves the web page.

use std::collections::BTreeMap;
use std::io::{IsTerminal, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Query, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use base64::Engine;
use login::{Limiter, Outcome};
use logs::Logs;
use nextnfs_server::clientmanager::Activity;
use nextnfs_server::export_manager::{AccessConfig, ExportManagerHandle, SecFlavor, SquashMode};
use nextnfs_server::NFSServer;
use serde::{Deserialize, Serialize};
use tls::{Peer, TlsListener};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::Mutex;
use tracing::{error, info, warn};
use tracing_subscriber::layer::{Layer, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;

mod login;
mod logs;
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
const MAX_LABEL_LEN: usize = 64;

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

/// Whether `ip` is covered by `client`, an entry `normalize_client` made.
fn covers(client: &str, ip: Ipv4Addr) -> bool {
    let (net, prefix) = client.split_once('/').unwrap_or((client, "32"));
    let (Ok(net), Ok(prefix)) = (net.parse::<Ipv4Addr>(), prefix.parse::<u32>()) else {
        return false;
    };
    let mask = u32::MAX.checked_shl(32 - prefix.min(32)).unwrap_or(0);
    u32::from(net) & mask == u32::from(ip) & mask
}

/// Checks a client's label; an empty one means none.
fn normalize_label(input: &str) -> Result<Option<String>, String> {
    let label = input.trim();
    if label.chars().count() > MAX_LABEL_LEN {
        return Err(format!("a label can have at most {MAX_LABEL_LEN} characters"));
    }
    if label.chars().any(char::is_control) {
        return Err("a label cannot contain control characters".into());
    }
    Ok((!label.is_empty()).then(|| label.to_string()))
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

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    allowed_clients: Vec<String>,
    /// Names for allowed clients, by their entry in the list.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    labels: BTreeMap<String, String>,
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
        let mut labels = BTreeMap::new();
        for (client, label) in &raw.labels {
            let bad = |e| format!("{}: {e}", path.display());
            let client = normalize_client(client).map_err(bad)?;
            if let (true, Some(label)) =
                (allowed_clients.contains(&client), normalize_label(label).map_err(bad)?)
            {
                labels.insert(client, label);
            }
        }
        Ok(Self { allowed_clients, labels })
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
    share_dir: PathBuf,
    activity: Arc<Activity>,
    certificate: tls::Certificate,
    logs: Logs,
    logins: Limiter,
}

impl App {
    /// Saves the new list, then applies it to the running NFS server. The
    /// caller holds the lock, so changes happen one at a time.
    async fn change(&self, current: &mut Settings, next: Settings) -> Result<(), ApiError> {
        next.save(&self.settings_path)
            .map_err(|e| ApiError::internal(format!("the list could not be saved: {e}")))?;
        self.exports
            .set_access(SHARE_NAME, access_config(&next.allowed_clients, self.root_squash))
            .await
            .map_err(|e| ApiError::internal(format!("the list could not be applied: {e}")))?;
        if next.allowed_clients != current.allowed_clients {
            info!(clients = ?next.allowed_clients, "allow-list changed");
        }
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
    label: Option<String>,
}

#[derive(Serialize)]
struct StateBody {
    version: &'static str,
    clients: Vec<ClientState>,
    refused: Vec<RefusedState>,
    disk: Option<Disk>,
    certificate: tls::Certificate,
    your_ip: String,
    root_squash: bool,
}

#[derive(Serialize)]
struct ClientState {
    client: String,
    label: Option<String>,
    /// Seconds since the last request, if there was one since the start.
    last_active: Option<u64>,
    /// How many addresses sent requests; a range can cover several.
    seen: usize,
}

#[derive(Serialize)]
struct RefusedState {
    client: String,
    last_refused: u64,
}

/// Space on the filesystem that holds the share, in bytes.
#[derive(Serialize)]
struct Disk {
    used: u64,
    available: u64,
    /// Zero where the filesystem has no fixed number of files.
    files_total: u64,
    files_free: u64,
}

fn disk(dir: &Path) -> std::io::Result<Disk> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes())?;
    // SAFETY: `path` is a C string, and statvfs only writes to `s`, for which
    // all zeros is a valid value.
    let s = unsafe {
        let mut s: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(path.as_ptr(), &mut s) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        s
    };
    Ok(Disk {
        used: (s.f_blocks - s.f_bfree) * s.f_frsize,
        available: s.f_bavail * s.f_frsize,
        files_total: s.f_files,
        files_free: s.f_ffree,
    })
}

/// IPv4 addresses with their ages in whole seconds.
fn v4_ages(list: Vec<(IpAddr, Duration)>) -> Vec<(Ipv4Addr, u64)> {
    list.into_iter()
        .filter_map(|(ip, age)| match ip {
            IpAddr::V4(ip) => Some((ip, age.as_secs())),
            IpAddr::V6(_) => None,
        })
        .collect()
}

async fn get_state(
    State(app): State<Arc<App>>,
    ConnectInfo(Peer(peer)): ConnectInfo<Peer>,
) -> Json<StateBody> {
    let settings = app.settings.lock().await.clone();
    let active = v4_ages(app.activity.last_requests());
    let clients = settings
        .allowed_clients
        .iter()
        .map(|client| {
            let ages = active.iter().filter(|(ip, _)| covers(client, *ip)).map(|(_, age)| *age);
            ClientState {
                client: client.clone(),
                label: settings.labels.get(client).cloned(),
                last_active: ages.clone().min(),
                seen: ages.count(),
            }
        })
        .collect();
    let mut refused: Vec<RefusedState> = v4_ages(app.activity.refused_clients())
        .into_iter()
        .filter(|(ip, _)| !settings.allowed_clients.iter().any(|c| covers(c, *ip)))
        .map(|(ip, last_refused)| RefusedState { client: ip.to_string(), last_refused })
        .collect();
    refused.sort_by_key(|r| r.last_refused);
    Json(StateBody {
        version: env!("CARGO_PKG_VERSION"),
        clients,
        refused,
        disk: disk(&app.share_dir)
            .inspect_err(|e| warn!("free space on the share could not be read: {e}"))
            .ok(),
        certificate: app.certificate.clone(),
        your_ip: peer.ip().to_string(),
        root_squash: app.root_squash,
    })
}

#[derive(Deserialize)]
struct LogQuery {
    #[serde(default)]
    after: u64,
}

async fn get_logs(State(app): State<Arc<App>>, Query(q): Query<LogQuery>) -> Json<Vec<logs::Entry>> {
    Json(app.logs.after(q.after))
}

fn bad_request(e: String) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, e)
}

async fn add_client(
    State(app): State<Arc<App>>,
    Json(body): Json<ClientBody>,
) -> Result<StatusCode, ApiError> {
    let client = normalize_client(&body.client).map_err(bad_request)?;
    let label = normalize_label(body.label.as_deref().unwrap_or("")).map_err(bad_request)?;
    let mut settings = app.settings.lock().await;
    if settings.allowed_clients.contains(&client) {
        return Err(ApiError(StatusCode::CONFLICT, format!("{client} is already allowed")));
    }
    let mut next = settings.clone();
    if let Some(label) = label {
        next.labels.insert(client.clone(), label);
    }
    next.allowed_clients.push(client);
    app.change(&mut settings, next).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn not_listed(client: &str) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, format!("{client} is not in the list"))
}

/// Sets or clears the label of a client that is in the list.
async fn label_client(
    State(app): State<Arc<App>>,
    Json(body): Json<ClientBody>,
) -> Result<StatusCode, ApiError> {
    let label = normalize_label(body.label.as_deref().unwrap_or("")).map_err(bad_request)?;
    let mut settings = app.settings.lock().await;
    if !settings.allowed_clients.contains(&body.client) {
        return Err(not_listed(&body.client));
    }
    let mut next = settings.clone();
    match label {
        Some(label) => next.labels.insert(body.client, label),
        None => next.labels.remove(&body.client),
    };
    app.change(&mut settings, next).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_client(
    State(app): State<Arc<App>>,
    Json(body): Json<ClientBody>,
) -> Result<StatusCode, ApiError> {
    let mut settings = app.settings.lock().await;
    if !settings.allowed_clients.contains(&body.client) {
        return Err(not_listed(&body.client));
    }
    let mut next = settings.clone();
    next.allowed_clients.retain(|c| *c != body.client);
    next.labels.remove(&body.client);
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
async fn require_login(
    State(app): State<Arc<App>>,
    ConnectInfo(Peer(peer)): ConnectInfo<Peer>,
    req: Request,
    next: Next,
) -> Response {
    if let Some((user, password)) = login_from(req.headers()) {
        let from = peer.ip();
        let outcome = app.logins.attempt(from, Instant::now(), || {
            // Both are always compared, so the timing does not tell which is wrong.
            let user_ok = same_secret(user.as_bytes(), app.user.as_bytes());
            let password_ok = same_secret(password.as_bytes(), app.password.as_bytes());
            user_ok & password_ok
        });
        let pause = match outcome {
            Outcome::Accepted => return next.run(req).await,
            Outcome::Refused => None,
            Outcome::Paused => Some(login::PAUSE),
            Outcome::Blocked(left) => Some(left),
        };
        if !matches!(outcome, Outcome::Blocked(_)) {
            warn!(%from, "web login refused: wrong user name or password");
        }
        if outcome == Outcome::Paused {
            warn!(%from, "too many failed web logins: paused for {} seconds", login::PAUSE.as_secs());
        }
        if let Some(left) = pause {
            let seconds = left.as_secs() + 1;
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [(header::RETRY_AFTER, seconds.to_string())],
                format!("Too many failed logins from your address. Try again in {seconds} seconds.\n"),
            )
                .into_response();
        }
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
                .put(label_client)
                .delete(remove_client)
                .route_layer(middleware::from_fn(require_same_site)),
        )
        .route("/api/state", get(get_state))
        .route("/api/logs", get(get_logs))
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

async fn run(logs: Logs) -> Result<(), Error> {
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
    let (tls, certificate) = tls::acceptor(certificate, &config_dir)?;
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
    let activity = Arc::new(Activity::default());
    builder
        .bind(&nfs_listen.to_string())
        .export_manager(exports.clone())
        .activity(activity.clone());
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
        share_dir,
        activity,
        certificate,
        logs,
        logins: Limiter::default(),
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
    let logs = Logs::new();
    // RUST_LOG sets what goes to the output. The web page always gets the
    // entries at info level and above: debug entries name files.
    let output = tracing_subscriber::fmt::layer()
        .with_ansi(std::io::stdout().is_terminal())
        .with_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        );
    tracing_subscriber::registry()
        .with(output)
        .with(logs.clone().with_filter(tracing_subscriber::filter::LevelFilter::INFO))
        .init();
    match run(logs).await {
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
    fn entries_cover_their_addresses() {
        let ip = |s: &str| s.parse().unwrap();
        assert!(covers("10.0.0.7", ip("10.0.0.7")));
        assert!(!covers("10.0.0.7", ip("10.0.0.8")));
        assert!(covers("10.1.0.0/16", ip("10.1.200.3")));
        assert!(!covers("10.1.0.0/16", ip("10.2.0.1")));
        assert!(covers("0.0.0.0/0", ip("203.0.113.9")));
    }

    #[test]
    fn labels_are_checked() {
        assert_eq!(normalize_label("  worker 1 ").unwrap().as_deref(), Some("worker 1"));
        assert_eq!(normalize_label("  ").unwrap(), None);
        assert!(normalize_label(&"x".repeat(MAX_LABEL_LEN + 1)).is_err());
        assert!(normalize_label("a\nb").is_err());
    }

    #[test]
    fn settings_without_labels_still_load() {
        let file = std::env::temp_dir().join(format!("tinynfs-test-{}.json", std::process::id()));
        std::fs::write(&file, r#"{"allowed_clients":["10.0.0.7"]}"#).unwrap();
        let mut s = Settings::load(&file).unwrap();
        assert!(s.labels.is_empty());
        s.labels.insert("10.0.0.7".into(), "worker-1".into());
        s.labels.insert("10.0.0.8".into(), "not in the list".into());
        s.save(&file).unwrap();
        let s = Settings::load(&file).unwrap();
        std::fs::remove_file(&file).unwrap();
        assert_eq!(s.labels.len(), 1);
        assert_eq!(s.labels["10.0.0.7"], "worker-1");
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
