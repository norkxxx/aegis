# Aegis 0.3.12

A queued message can now use an existing authenticated chat connection when the recipient can dial out but has no reachable return address. The same message ID follows both the live and background delivery paths. After a durable acknowledgment, the sender retires its queued copy. The recipient remembers a live delivery across restarts to suppress duplicate background notifications.

A new invitation can retry its own endpoint when a concurrent reconnect to an old address fails. Android interface-scoped public IPv6 addresses are advertised without the local interface name. A contact found by name before the first direct connection shows invitation instructions on Windows and Android.

# Aegis 0.3.11

The Windows administrator console has separate tables for pending registrations and issued devices. Open the registry with the local administrator password to see verified device IDs, names and request timestamps. Requests appear newest first. Select a pending request to approve it or an active device to revoke it.

New approvals include an encrypted copy of the signed request in the same commit as the certificate. Removing the intake branch does not remove its name or timestamp from the device table. Older certificates use the original request when available. Times are displayed in the operator PC's local time zone.

# Aegis 0.3.10

An outgoing call now survives the recipient locking the chat before answering. If the live connection closes while ringing, the caller queues a sealed invitation for the background receiver with the same call ID and the original 90-second deadline. A pending sealed invitation survives locking the profile again. Answering or declining consumes the invitation. A connected conversation still ends when either profile locks.

Android plays the system ringtone for an incoming call in an open profile. Windows requests a system sound and flashes the taskbar button when the open client receives a call.

# Aegis 0.3.9

When a contact comes back online, the background receiver can collect several batches of queued messages over one authenticated connection. This also works when only the recipient can initiate a connection and both profiles are locked. Each round handles up to eight envelopes per direction and needs durable acknowledgments to advance. After eight rounds, the receiver releases the connection for other contacts. Version 0.3.8 peers continue using single batches.

# Aegis 0.3.8

On routers that grant a public IPv4 TCP mapping over NAT-PMP, the sealed inbox receiver renews the port halfway through the lifetime returned by the router. It reuses the assigned external port after a process restart and retries temporary failures. The receiver needs delivery metadata only. It can resume the mapping with the chat profile locked. The settings screen reports a changed address or expired mapping. A fresh signed invitation can update a contact's route during an active conversation after authenticating the device at its new address.

After upgrading from 0.3.7, create and share one new invitation if your connection uses router port mapping.

# Aegis 0.3.7

Android and Windows support one-to-one voice calls. Both primary profiles must be unlocked for audio. Native capture and playback use Android AudioRecord/AudioTrack and Windows WinMM, with 20 ms frames of mono 16 kHz PCM over the authenticated peer TLS connection. A fresh call ID binds answer, audio and hangup to one invitation. Expired calls and closed profiles cannot start a microphone session. A locked recipient can receive a sealed 90-second invitation and answer after PIN entry.

# Aegis 0.3.6

The background receiver now stages each signed encrypted packet until both the payload and its notification record are durable. After interruption it finishes that transaction at startup. Android retains pending events when app or channel notifications are disabled and reuses a stable system notification tag per event. Active call invitations take priority over message backlogs after control packets. The background scheduler checks queued recipients by filename.

# Aegis 0.3.5

A separate native receiver stores signed sealed envelopes before PIN unlock. Its transport credential cannot open message payloads. The peer public encryption key is checked against the Aegis activation certificate. The sender and receiver exchange transport pins automatically during an authenticated chat session. The inbox can send ciphertext queued before shutdown, accept incoming messages and receive 90-second call invitations. Notifications show only the event type and certified contact name. PIN unlock imports pending text, applies revocations and reconciles receipts.

Android ships a Direct Boot foreground service in its own process. Windows starts a separate receiver at sign-in. Setup-InboxBoot.ps1 optionally registers a limited per-user boot task for pre-sign-in delivery. Calls are signaling only. Platform restart acceptance and real-world WAN delivery still require a device test.

# Aegis 0.3.4

Each sender now generates a separate XChaCha20-Poly1305 key per contact and shares it inside the direct authenticated TLS 1.3 channel. Long-press a chat on Android or use its context menu on Windows. Removing the key makes previous outgoing messages unreadable locally and queues a revocation for the peer. The next message starts a new key epoch. Blocking clears both directions and persists across logins. A peer can apply a revocation only on a subsequent direct connection. Historical screenshots, copied text and backups are outside this mechanism.

# Aegis 0.3.3

Outgoing text is saved in the sender’s encrypted journal before the UI accepts it. The receiver commits each message ID durably before acknowledging it over authenticated TLS 1.3. Stable IDs suppress duplicates after disconnects and restarts. Android uses a foreground service and Windows can keep delivery running in the system tray after primary PIN unlock. A cold start needs the PIN again. Both peers need 0.3.3 and an overlapping period of direct connectivity. The chat header reflects the current authenticated connection.

# Aegis 0.3.2

Direct internet invites support a publicly reachable peer and a second peer making an outbound connection. Both peers can send over that socket. Local discovery and the older direct protocol remain supported. Android and Windows restore conversations after PIN unlock from a local XChaCha20-Poly1305 encrypted journal. Read the [setup and first-message guide](docs/START_0.3_RU.md).

# Aegis 0.3.1

Android and Windows support exact username or installation ID lookup. The administrator commits the signed name binding and certificate together. Concurrent approvals retry from the latest registry head. Existing certificates can be indexed from their original signed requests. Native clients discover certified peers by UDP on the LAN and send text over mutually authenticated TLS 1.3. Background enrollment remains enabled. Chat requires an unlocked primary session at both ends.

See [the operator guide](docs/START_0.3_RU.md) and [the verification record](docs/TEST_0.3.txt).

# Aegis 0.3.0

GitHub enrollment and status checks, an operator GUI and TLS 1.3 direct text between active primary profiles ship for Android arm64 and Windows x64. See [the 0.3 guide](docs/START_0.3_RU.md) and [the acceptance log](docs/TEST_0.3.txt). The GitHub root is bootstrapped through the certificate repository on first enrollment. The client stores the verified certificate and root in its vault.

## Previous checkpoints

# Aegis Messenger 0.2.4

Enrollment needs a display name and PIN. The gateway sends a PGP/MIME-signed REG_NEW message from the one-time reply address to the fixed administrator mailbox. The offline admin GUI exports a single attachment encrypted for the configured operator and the installation. Each recipient gets an OpenPGP session-key packet.

The client checks the gateway's signed root announcement, the issuer's ciphertext signature and the target installation before accepting the envelope. Unlocking with the registration PIN decrypts and imports the certificate. Receipt follows the vault write. Later launches open the PIN screen directly.

Android ships one arm64 APK. Persistent network-constrained jobs check pending mail after the activity closes and after reboot. The management relay is private to the messenger package in a separate process sharing the application UID. Windows starts its mail worker at user sign-in. Linux desktops use XDG autostart.

Run the offline enrollment test with CTest. It uses disposable signing credentials, local HTTP and SMTP servers and a native issuer. It verifies the exact MIME signature with GnuPG, the production recovery key ID, correct-device decryption, rejection of the wrong device and PIN, duplicate submission and the final acknowledgement. The deployment owner supplies DNS, TLS, the offline public root and the matching server-side PGP signing secret.

This APK has a different development signing certificate from 0.2.3. Android requires the old signing identity to update that installation in place. The registration gateway and background tasks have been built for this release. Public Proton delivery, physical-device reboot and Windows session startup still require deployment acceptance.
