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

The renewal and locked delivery scenarios were exercised with a loopback NAT-PMP simulator. Residential WAN, hardware audio, Windows boot and Android Direct Boot still need native device testing.

# Aegis 0.3.7

Android and Windows support one-to-one voice calls. Both primary profiles must be unlocked for audio. Native capture and playback use Android AudioRecord/AudioTrack and Windows WinMM, with 20 ms frames of mono 16 kHz PCM over the authenticated peer TLS connection. A fresh call ID binds answer, audio and hangup to one invitation. Expired calls and closed profiles cannot start a microphone session. A locked recipient can receive a sealed 90-second invitation and answer after PIN entry.

Physical microphones, audio routing, OS notifications after reboot and two-device WAN acceptance are pending.

# Aegis 0.3.6

The background receiver now stages each signed encrypted packet until both the payload and its notification record are durable. After interruption it finishes that transaction at startup. Android retains pending events when app or channel notifications are disabled and reuses a stable system notification tag per event. Active call invitations take priority over message backlogs after control packets. The background scheduler checks queued recipients by filename.

The restart regression runs the receiver in a separate Linux process. Physical reboot, OS notification display, cross-network delivery on hardware and voice remain open.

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

# Project State

Updated: 2026-12-02

## Current checkpoint

0.2.4 ships a single Android APK and desktop builds. The mail workflow uses a signed gateway request, a two-recipient encrypted certificate and a persistent pending queue with distinct pickup and acknowledgement credentials. The ordinary client asks for a name and PIN during enrollment and only the PIN after delivery. Device messaging remains a later milestone.

## Verified working

- Strict C++23 core build with warnings treated as errors.
- Linux socket-activated presence, primary/mirror proofs, membership replacement, signed receipts and native desktop roster. No chat data or alias enters the presence exchange.
- Offline Admin Root, pinned trust anchor, enrollment/activation, encrypted vault, Primary/Mirror pairing and directional mirror envelopes.
- Linux x86_64 native Qt Quick shell; PIN unlock reads real vault state and lock wipes record buffers.
- Linux seccomp test proves IPv4/IPv6 socket creation changes from allowed to `EPERM` while local socket pairs remain usable.
- Windows x86_64 native Win32 shell cross-builds as PE32+ GUI; the package includes its OpenPGP DLL.
- Android arm64 native Views/JNI shell builds for minSdk 28/targetSdk 37; APK signature, archive, ABI and mail and boot permissions are verified. Android remote blocking uses a separate Keystore key and background job.
- Pinned build scripts reproduce all three targets and package source/binaries.

## Not implemented

- QUIC transport, rendezvous, ICE/STUN/TURN, mailbox and network revocation.
- Contact discovery, 1:1 Double Ratchet/PQXDH messages, attachments, groups and calls.
- In-GUI QR mirror rendering/camera scanning and Android mirror provisioning.
- Core/UI process separation; the current native shells open the vault inside the UI process.
- TPM/CNG/Secret Service/Android Keystore wrapping, retry counters and biometric unlock.
- Reproducible production signing, updater, fuzz CI and external protocol review.

## Next implementation block

M3/M5 next: physical-device acceptance of background delivery and a V2 profile with a separately destroyable hardware-protected key. Transition requires a new identity and certificate, revocation of the previous installation and renewed contact verification. Two independent signatures are required before erasure. Desktop block delivery and operator retirement are implemented. M2 chat transport still requires QUIC, NAT traversal and mailbox tests. See ROADMAP.md for all eight milestones.
