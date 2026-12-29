//! HTTPS for the web page: the administrator's certificate, or a self-signed
//! one that is made on the first start and kept.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rcgen::{
    CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, SanType,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};
use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::{crypto::aws_lc_rs, ServerConfig};
use tokio_rustls::{server::TlsStream, TlsAcceptor};
use tracing::{debug, info, warn};

use crate::Error;

/// Ten years, leap days included.
const VALID_DAYS: i64 = 3652;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HANDSHAKES: usize = 64;

/// The certificate to serve: `custom` (certificate and key file) if given,
/// otherwise the self-signed one in `config_dir`.
pub fn acceptor(
    custom: Option<(PathBuf, PathBuf)>,
    config_dir: &Path,
) -> Result<(TlsAcceptor, Certificate), Error> {
    let self_signed = custom.is_none();
    let (cert, key) = match custom {
        Some(files) => files,
        None => {
            let dir = config_dir.join("tls");
            if !dir.exists() {
                create_self_signed(&dir)?;
            }
            (dir.join("cert.pem"), dir.join("key.pem"))
        }
    };
    let (acceptor, expires) = load(&cert, &key)?;
    info!(certificate = %cert.display(), "HTTPS certificate loaded");
    if let Some(e) = expires {
        let days = (e - time::OffsetDateTime::now_utc().unix_timestamp()).div_euclid(86400);
        if days < 0 {
            warn!("the HTTPS certificate has expired");
        } else if days < 30 {
            warn!("the HTTPS certificate expires in {days} days");
        }
    }
    Ok((acceptor, Certificate { self_signed, expires }))
}

/// What the web page shows of the certificate.
#[derive(Clone, serde::Serialize)]
pub struct Certificate {
    self_signed: bool,
    /// Seconds since 1970.
    expires: Option<i64>,
}

fn load(cert: &Path, key: &Path) -> Result<(TlsAcceptor, Option<i64>), Error> {
    let chain = CertificateDer::pem_file_iter(cert)
        .and_then(|certs| certs.collect::<Result<Vec<_>, _>>())
        .map_err(|e| format!("certificate {}: {e}", cert.display()))?;
    if chain.is_empty() {
        return Err(format!("certificate {}: no PEM certificate in it", cert.display()).into());
    }
    let expires = x509_parser::parse_x509_certificate(&chain[0])
        .ok()
        .map(|(_, c)| c.validity().not_after.timestamp());
    let private = PrivateKeyDer::from_pem_file(key)
        .map_err(|e| format!("private key {}: {e}", key.display()))?;
    let mut config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        // This also checks that the key belongs to the certificate.
        .with_single_cert(chain, private)
        .map_err(|e| format!("{} with {}: {e}", cert.display(), key.display()))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((TlsAcceptor::from(Arc::new(config)), expires))
}

/// Makes `dir` with a new key and certificate. It is filled under another name
/// and then renamed, so an interrupted start never leaves half a pair.
fn create_self_signed(dir: &Path) -> Result<(), Error> {
    let host = hostname();
    let mut names: Vec<SanType> = Vec::new();
    for name in [host.as_deref(), Some("localhost")].into_iter().flatten() {
        match name.try_into() {
            Ok(n) => names.push(SanType::DnsName(n)),
            Err(e) => warn!("host name {name:?} left out of the certificate: {e}"),
        }
    }
    names.extend(local_addresses().into_iter().map(SanType::IpAddress));

    let mut params = CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, host.as_deref().unwrap_or("TinyNFS"));
    params.distinguished_name.push(DnType::OrganizationName, "TinyNFS self-signed");
    params.subject_alt_names = names;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let now = time::OffsetDateTime::now_utc();
    // Back-dated a day for clients whose clock is behind.
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(VALID_DAYS);
    let key = KeyPair::generate()?;
    let cert = params.self_signed(&key)?;

    let tmp = dir.with_extension("tmp");
    match std::fs::remove_dir_all(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    std::fs::DirBuilder::new().mode(0o700).create(&tmp)?;
    write_file(&tmp.join("key.pem"), &key.serialize_pem(), 0o600)?;
    write_file(&tmp.join("cert.pem"), &cert.pem(), 0o644)?;
    std::fs::rename(&tmp, dir)?;
    if let Some(parent) = dir.parent() {
        std::fs::File::open(parent)?.sync_all()?;
    }
    info!(dir = %dir.display(), expires = %params.not_after.date(), "self-signed certificate created");
    Ok(())
}

fn write_file(path: &Path, text: &str, mode: u32) -> std::io::Result<()> {
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(path)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()
}

fn hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: the length passed leaves the last byte zero.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len() - 1) };
    let name = std::ffi::CStr::from_bytes_until_nul(&buf).ok()?.to_str().ok()?;
    (rc == 0 && !name.is_empty() && name != "localhost").then(|| name.to_string())
}

/// This host's addresses, except IPv6 link-local ones (a URL cannot name them
/// without an interface).
fn local_addresses() -> Vec<IpAddr> {
    let mut found: Vec<IpAddr> = vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()];
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `list`, which is walked read-only and freed
    // once. An address is read as the type its family says it is.
    unsafe {
        if libc::getifaddrs(&mut list) != 0 {
            return found;
        }
        let mut entry = list;
        while let Some(e) = entry.as_ref() {
            entry = e.ifa_next;
            let Some(addr) = e.ifa_addr.as_ref() else { continue };
            let ip: IpAddr = match i32::from(addr.sa_family) {
                libc::AF_INET => {
                    let a = e.ifa_addr.cast::<libc::sockaddr_in>().read_unaligned();
                    Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)).into()
                }
                libc::AF_INET6 => {
                    let a = e.ifa_addr.cast::<libc::sockaddr_in6>().read_unaligned();
                    let ip = Ipv6Addr::from(a.sin6_addr.s6_addr);
                    if ip.segments()[0] & 0xffc0 == 0xfe80 {
                        continue;
                    }
                    ip.into()
                }
                _ => continue,
            };
            if !found.contains(&ip) {
                found.push(ip);
            }
        }
        libc::freeifaddrs(list);
    }
    found
}

/// Hands axum connections whose TLS handshake is done. Handshakes run beside
/// each other, so a slow or silent client does not hold up the rest.
pub struct TlsListener {
    ready: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    addr: SocketAddr,
}

impl TlsListener {
    pub fn new(tcp: TcpListener, tls: TlsAcceptor) -> std::io::Result<Self> {
        let addr = tcp.local_addr()?;
        let (tx, ready) = mpsc::channel(16);
        let slots = Arc::new(Semaphore::new(MAX_HANDSHAKES));
        tokio::spawn(async move {
            while !tx.is_closed() {
                let Ok(slot) = slots.clone().acquire_owned().await else { return };
                let (stream, peer) = match tcp.accept().await {
                    Ok(c) => c,
                    Err(e) => {
                        // Out of file descriptors, for one: retrying at once would spin.
                        warn!("web page: accepting a connection failed: {e}");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    }
                };
                let (tls, tx) = (tls.clone(), tx.clone());
                tokio::spawn(async move {
                    let done = tokio::time::timeout(HANDSHAKE_TIMEOUT, tls.accept(stream)).await;
                    drop(slot);
                    match done {
                        Ok(Ok(s)) => {
                            let _ = tx.send((s, peer)).await;
                        }
                        Ok(Err(e)) => debug!(%peer, "TLS handshake failed: {e}"),
                        Err(_) => debug!(%peer, "TLS handshake timed out"),
                    }
                });
            }
        });
        Ok(Self { ready, addr })
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.ready.recv().await {
            Some(c) => c,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.addr)
    }
}

/// The address a request came from.
#[derive(Clone, Copy)]
pub struct Peer(pub SocketAddr);

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, TlsListener>> for Peer {
    fn connect_info(stream: axum::serve::IncomingStream<'_, TlsListener>) -> Self {
        Peer(*stream.remote_addr())
    }
}
