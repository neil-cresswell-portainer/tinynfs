# Modified copy of nextnfs v0.20.0

- **Source:** https://github.com/glennswest/nextnfs, commit `7edfeac36f4c0adb47d07a03274b2f40b5abfd9b`
- **Included:** the `proto`, `krb5` and `nfs` crates
- **License:** the upstream manifests declare MIT. The upstream repository has no license file. It credits bold-nfs by Michael Schilonka.

## Differences from upstream

- **NFSv4.0 only.** Minor version 1 is refused. Upstream's 4.1 sets a flag that Linux clients reject, and does not support `CLAIM_FH`, which they need to open existing files.
- **LOCK decoding.** The `locker4` variants are in wire order.
- **POSIX locks.** OPEN replies set `OPEN4_RESULT_LOCKTYPE_POSIX`. Linux clients refuse to lock without it.
- **Lock ownership.** A lock-owner has one stateid per file for all its ranges. Part of a range can be unlocked. Closing a file releases the locks taken through it.
- **Expired clients.** A client's opens and locks are released when it restarts, or once its address has been quiet for about three to four minutes.
- **Unique IDs.** Client IDs and stateids start from the current time, so a restarted server does not reuse them.
- **No OPEN_CONFIRM.** OPEN replies do not ask for it.
- **Client activity.** `ServerBuilder::activity` takes a record of when each address last sent a request and which addresses were refused.
- **Logging.** The entry for every NFS operation, which names the file, is at debug level. Refused clients are logged as warnings, at most once a minute each.
- **Unit tests** match the behavior above.
