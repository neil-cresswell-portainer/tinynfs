<p align="center">
  <img src="assets/logo.png" alt="TinyNFS" width="420">
</p>

# TinyNFS

A single-share NFSv4.0 server in one static binary, made to back Kubernetes volumes through [nfs-subdir-external-provisioner](https://github.com/kubernetes-sigs/nfs-subdir-external-provisioner). A web page sets which client IPs may connect, and shows how the server is doing.

<p align="center">
  <img src="https://github.com/user-attachments/assets/21bf1d90-9c82-4f88-804a-db72f6e1b34f" alt="The TinyNFS web page" width="303">
</p>

Written in Rust, ~10MB Memory Consumption overhead, trivial CPU.

<p align="center">
  <img src="https://github.com/user-attachments/assets/5b920ad4-2e06-4ab0-9424-6ee0d8dd66d4" alt="TinyNFS memory and CPU use" width="511">
</p>

## Requirements

- **Server:** Linux 5.6 or later on x86_64 or arm64, run as root. The binary needs no other packages.
- **Clients:** Linux with NFSv4.0. Confirmed on a Kubernetes cluster with nfs-subdir-external-provisioner.
- **Ports:** 2049 (NFS) and 443 (web page).

## Build

You need Rust and a C compiler.

```bash
target="$(rustc -vV | sed -n 's/^host: //p')"
RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --locked --target "$target"
cp "target/$target/release/tinynfs" .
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

Open `https://SERVER`. Your browser warns about the self-signed certificate; continue past it. Log in as `tinynfs` with your password, then add your clients. Nobody can use the share until you do.

To see the logs, run `journalctl -u tinynfs -f`.

## Run it directly

Settings come from the environment. In a root shell:

```bash
mkdir -p /srv/nfs/data
export ADMIN_PASSWORD='pick-a-password' SHARE_DIR=/srv/nfs/data CONFIG_DIR=/srv/nfs/config
./tinynfs
```

## Use it from Kubernetes

You do not mount anything on the nodes yourself. Kubernetes mounts each volume on the node that runs the pod, and unmounts it afterward.

1. Install the NFS client package on every node, for Kubernetes to use: `sudo apt install nfs-common`.
2. Allow the IP address of every **node** on the web page. Volumes are mounted from the nodes, so pod addresses do not matter.
3. On the server, make a directory in the share for the volumes: `sudo mkdir /srv/nfs/data/volumes`.
4. Install the provisioner:

```bash
helm repo add nfs-subdir-external-provisioner https://kubernetes-sigs.github.io/nfs-subdir-external-provisioner/
helm install nfs-subdir-external-provisioner nfs-subdir-external-provisioner/nfs-subdir-external-provisioner \
  --set nfs.server=SERVER_IP \
  --set nfs.path=/volumes \
  --set 'nfs.mountOptions={nfsvers=4.0,hard}'
```

The provisioner makes one directory in `volumes` for each volume. Do not set `nfs.path` to `/`: some versions of the provisioner then leave the data behind when a volume is deleted. Files keep the uid and gid of the container that writes them. Containers that share a volume can all write to the same files if they run as the same user.

Requested volume sizes are not enforced. Volumes share the free space of the disk behind the share.

## Mount it outside Kubernetes

Only needed to use the share from another machine, for example to look at the files:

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
| `ADMIN_USER` | `tinynfs` | User name for the web page |
| `ADMIN_PASSWORD` | none, required | At least 8 characters |
| `SHARE_DIR` | `/data` | Shared directory. Must exist |
| `CONFIG_DIR` | `/config` | Holds `settings.json` (the allowed clients and their labels) and the self-signed certificate. Must be outside the share |
| `ROOT_SQUASH` | `off` | `on` or `off`. See below |
| `NFS_LISTEN` | `0.0.0.0:2049` | IPv4 only |
| `WEB_LISTEN` | `0.0.0.0:443` | HTTPS only |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | none | Your own certificate and key. Set both or neither |
| `RUST_LOG` | `info` | Detail of the system log. `debug` logs every NFS operation with its file name. Does not affect the web page |

`GET /health` needs no login and returns 200 while the share is being served.

## The web page

- **Allowed clients:** the addresses that may use the share, with an optional label for each and when each was last active.
- **Refused clients:** addresses that tried to use the share and are not allowed, with a button to allow them.
- **Disk space:** a warning shows when less than 10% is free.
- **Log:** the latest 1,000 entries since TinyNFS started, updated live. `journalctl -u tinynfs` has the older ones.
- **Server:** the version, the certificate's expiry date and the root squash setting.

It never shows the files in the share or their names.

After 5 failed logins, logins from that address are refused for a minute, even with the right password.

## HTTPS certificate

On its first start, TinyNFS makes a self-signed certificate that is valid for 10 years. It covers the host name, `localhost` and the server's IP addresses at that time. The certificate and key are in `CONFIG_DIR/tls` and are kept across restarts. To make a new one, for example after an address change, delete that directory and restart.

To use your own certificate, set `TLS_CERT_FILE` and `TLS_KEY_FILE` to PEM files. Put any intermediate certificates in the certificate file, after your own. If a file is missing or invalid, or the two do not match, TinyNFS does not start. Restart it after you renew the certificate.

Apple devices do not trust server certificates valid for longer than 825 days, even if you add them by hand. Use your own certificate if that matters.

## Behavior to know about

- **User IDs:** clients send numeric user and group IDs, and TinyNFS checks file permissions against them.
- **Root squash off:** root on an allowed client has full control of the files in the share. Containers can `chown` their data, and the provisioner can delete volumes that hold other users' files. On a new share, only root can create files in the top directory.
- **Root squash on:** a client's root user becomes uid and gid 65534. Images that `chown` their data at startup fail. An empty share directory owned by root gets mode 1777, like `/tmp`, so clients can write to it.
- **Security:** clients are trusted by source IP only, so allow nothing but the cluster nodes. The web page uses HTTPS, but NFS traffic is not encrypted, so use a private network. Do not let ordinary users log in to the server: files in the share can be setuid root.
- **Server restarts:** clients reconnect and take their locks back within about a minute. Until then, another client could take the same lock. For work that depends on locks, stop the clients before a planned restart.
- **Crashed clients:** their locks are released after about three to four minutes, or as soon as they reconnect.
- **Not supported:** NFSv3, NFSv4.1 and later, IPv6, and creating device files, FIFOs or sockets on the share.

## Third-party code

The NFS protocol layer is a modified copy of [nextnfs](https://github.com/glennswest/nextnfs) v0.20.0, in `vendor/nextnfs`. The changes are described in `vendor/nextnfs/PATCHES.md`.
