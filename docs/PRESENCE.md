# Aegis 0.2.1 · Device presence

The Linux service accepts outbound desktop connections on TCP 7443. The native admin console reads signed receipts on Linux or Windows. Android presence remains pending. The desktop presence agent runs independently of the messenger window.

## Provisioning

On the offline issuing machine, use the same admin vault and activation certificate as enrollment. Supply the passphrase at the prompt.

```sh
aegis-admin presence-permit admin.aegis alice.cert alice.presence
```

Give the primary and its mirror the resulting public permit and the authentic exported `admin.pub`. The permit identifies the primary signing key and installation ID. Existing vaults keep their format.

On a Linux host reachable by the enrolled devices, create a dedicated service identity and a service-specific Ed25519 certificate. Run this once in a new private directory. Keep the private key on this host. Distribute the exact public certificate to the devices and admin console over a trusted channel. Pin rotation requires distributing a new public certificate.

```sh
umask 077
openssl req -x509 -newkey ed25519 -nodes -days 90 -subj '/CN=Aegis Presence' \
  -keyout service.key -out service.pem
```

For systemd deployment, unpack the Linux bundle under `/opt/aegis` with its `bin` and `lib` directories. Create a system user and group named `aegis-presence`. Install `service.key`, `service.pem` and `admin.pub` under `/etc/aegis`, readable by that user. Restrict the key to its owner. Install the two files from `systemd/` into `/etc/systemd/system/` and enable the listening socket. Route TCP 7443 to this host for clients in other networks. Primary and mirror each initiate their connection.

```sh
systemctl daemon-reload
systemctl enable --now aegis-presence.socket
```

Each accepted socket starts one unprivileged worker with a hard lifetime. systemd creates the private registry under `/var/lib/aegis-presence`. Keep that directory on a local filesystem supporting atomic rename, fsync and flock. The process rejects a directory with group or other mode bits or a different owner. The supplied units are deployment templates. Automated integration exercises their socket/file-descriptor contract directly.

## Desktop operation

For Linux CLI programs in the binary bundle run from its extracted root with `export LD_LIBRARY_PATH="$PWD/lib"` and binaries under `bin/`. On Windows use the matching `.exe`. Begin with primary after pairing. Supply the profile PIN on standard input at the prompt.

```sh
aegis-presence-agent watch primary.aegis presence.example.org 7443 service.pem admin.pub alice.presence
aegis-presence-agent watch mirror.aegis  presence.example.org 7443 service.pem admin.pub alice.presence
```

Use `once` for one exchange. In `watch`, the foreground agent refreshes the vault and retries transport errors every 20 seconds. Ctrl+C stops it. Locking the current messenger window does not stop this separate foreground process. The agent holds the PIN while running and opens the vault in its own address space. Separating the key holder from the networking worker is open M3 work.

Start the admin console with the authentic service certificate and the signed receipt directory. With no arguments choose the device observation workflow. For an operator on another host, generate a dedicated observer key and transfer only its public part to the offline issuer:

```sh
aegis-observer init observer.vault observer.pub
aegis-admin grant-observer admin.aegis observer.pub observer.grant
```

Install the grant on the service under `/var/lib/aegis-presence/observers/` with the exact filename printed by the issuer. The service must be able to read it. Move the grant out of that directory to revoke subsequent roster reads. On the operator's machine create a private cache and start continuous synchronization:

```sh
aegis-observer watch observer.vault presence.example.org 7443 service.pem ./operator-receipts
```

The worker refreshes every five seconds and exits on a rejected or failed connection. Relaunch after connectivity is restored. The GUI continues to age previously signed observations. Blocking a selected installation also requires a separately authorized operator signature. See BLOCK_RU.md.

```sh
./aegis-admin-gui service.pem ./operator-receipts
# Windows
aegis-admin-gui.exe service.pem C:\Aegis\operator-receipts
```

The table refreshes every five seconds. “На связи” covers 60 seconds from the service's last verified response. Synchronize service and console clocks. A future timestamp never counts as fresh. A device that has yet to report is absent. After a primary reports a replacement mirror, the old row is suppressed and its future reports are rejected. A disconnected primary cannot announce a replacement. A valid receipt is evidence of a past response and is never an authorization for a destructive command.

## Protocol and limits

TLS 1.3 authenticates the pinned service certificate. The service signs a random 32-byte nonce and a per-connection TLS exporter. The agent verifies that signature and binding, then signs the challenge and the narrowly scoped public permit and membership fields. The service verifies the offline issuer, the device proof and the last membership attested by the primary before atomically replacing the receipt. Each account occupies up to two receipt files. The process serializes membership checks and writes. The service sees network peer addresses, public identifiers, signing keys, account membership and timing. Alias, profile name, message content, PIN and exchange keys are excluded from the protocol.

Each application frame is length-prefixed and capped at 8192 bytes. The sample socket limits concurrent workers to 32, including at most eight per source. The console supports up to 4096 receipt files and clears the table on an integrity error. Desktop agents support signed block commands in 0.2.2. Registry retention, peer enforcement and independent security review remain open. Android background delivery uses the setup in BLOCK_RU.md.
