<img src="assets/logo.png" alt="TinyNFS" width="420">

# TinyNFS

A single-share NFSv4.0 server in one static binary. Root squash is always on. A web page sets which client IPs may connect.

## Requirements

- **Server:** Linux 5.6 or later, run as root. The binary needs no other packages.
- **Clients:** any NFSv4.0 client. Tested with the Linux kernel client.
- **Ports:** 2049 (NFS) and 443 (web page).

## Build

You need Rust and a C compiler.

```bash
RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --locked --target x86_64-unknown-linux-gnu
cp target/x86_64-unknown-linux-gnu/release/tinynfs .
```

## Run it as a service

```bash
sudo install -m 755 tinynfs /usr/local/bin/tinynfs
sudo install -m 600 tinynfs.env /etc/tinynfs.env
sudo install -m 644 tinynfs.service /etc/systemd/system/
sudo mkdir -p /srv/nfs/data
sudoedit /etc/tinynfs.env          # set ADMIN_PASSWORD
sudo systemctl daemon-reload
sudo systemctl enable --now tinynfs
```

Open `https://SERVER`. Your browser warns about the self-signed certificate; continue past it. Enter any user name and the password, then add your clients. Nobody can use the share until you do.

To see the logs, run `journalctl -u tinynfs -f`.

## Run it directly

Settings come from the environment. In a root shell:

```bash
mkdir -p /srv/nfs/data
export ADMIN_PASSWORD='pick-a-password' SHARE_DIR=/srv/nfs/data CONFIG_DIR=/srv/nfs/config
./tinynfs
```

## Mount it on a client

```bash
sudo apt install nfs-common
sudo mount -t nfs4 -o vers=4.0 SERVER:/ /mnt
```

For `/etc/fstab`:

```
SERVER:/  /mnt  nfs4  vers=4.0,_netdev  0  0
```

## Run it in a container

```bash
ADMIN_PASSWORD='pick-a-password' docker compose up -d --build
```

It uses host networking so that it sees real client addresses. The web page shows the address the server sees for your browser, so you can check.

## Settings

| Variable | Default | |
|---|---|---|
| `ADMIN_PASSWORD` | none, required | At least 8 characters |
| `SHARE_DIR` | `/data` | Shared directory. Must exist |
| `CONFIG_DIR` | `/config` | Holds `settings.json` (the allowed clients) and the self-signed certificate. Must be outside the share |
| `NFS_LISTEN` | `0.0.0.0:2049` | IPv4 only |
| `WEB_LISTEN` | `0.0.0.0:443` | HTTPS only |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | none | Your own certificate and key. Set both or neither |
| `RUST_LOG` | `info` | `warn` for less, `debug` for a lot more |

`GET /health` needs no password and returns 200 while the share is being served.

## HTTPS certificate

On its first start, TinyNFS makes a self-signed certificate that is valid for 10 years. It covers the host name, `localhost` and the server's IP addresses at that time. The certificate and key are in `CONFIG_DIR/tls` and are kept across restarts. To make a new one, for example after an address change, delete that directory and restart.

To use your own certificate, set `TLS_CERT_FILE` and `TLS_KEY_FILE` to PEM files. Put any intermediate certificates in the certificate file, after your own. If a file is missing or invalid, or the two do not match, TinyNFS does not start. Restart it after you renew the certificate.

Apple devices do not trust server certificates valid for longer than 825 days, even if you add them by hand. Use your own certificate if that matters.

## Behavior to know about

- **Root squash:** a client's root user becomes uid and gid 65534. Other users keep their uid and gid, so those should match across clients.
- **New shares:** an empty share directory owned by root gets mode 1777, like `/tmp`, so clients can write to it. A directory with files in it is left alone. If it belongs to root, set its owner or mode yourself.
- **Security:** clients are trusted by source IP only. The web page uses HTTPS, but NFS traffic is not encrypted, so use a trusted network.
- **Server restarts:** clients reconnect and take their locks back within about a minute. Until then, another client could take the same lock. For work that depends on locks, stop the clients before a planned restart.
- **Crashed clients:** their locks are released after about three to four minutes, or as soon as they reconnect.
- **Not supported:** NFSv3, NFSv4.1 and later, IPv6, and creating device files, FIFOs or sockets on the share.

## Third-party code

The NFS protocol layer is a modified copy of [nextnfs](https://github.com/glennswest/nextnfs) v0.20.0, in `vendor/nextnfs`. The changes are described in `vendor/nextnfs/PATCHES.md`.
