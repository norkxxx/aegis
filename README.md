# Aegis Messenger 0.3.12

Native Android and Windows clients, a Windows administrator console and a direct, mutually authenticated TLS 1.3 channel for text and one-to-one voice. For enrollment, certificate issuance and the first conversation, see [the operator and user guide](docs/START_0.3_RU.md).

Both peers need direct reachability in at least one direction. After one authenticated connection, their separate background receivers can exchange signed encrypted envelopes even when both chat interfaces are closed. The encrypted chat journal opens on PIN entry. Sender names, transport pins, routing information and event types are available to the receiver for delivery and notifications.

A separate native receiver stores signed sealed envelopes before PIN unlock. Its transport credential cannot open message payloads. The peer public encryption key is checked against the Aegis activation certificate. The sender and receiver exchange transport pins automatically during an authenticated chat session. The inbox can send ciphertext queued before shutdown, accept incoming messages and receive 90-second call invitations. Notifications show only the event type and certified contact name. PIN unlock imports pending text, applies revocations and reconciles receipts.

Android ships a Direct Boot foreground service in its own process. Windows starts a separate receiver at sign-in. Setup-InboxBoot.ps1 optionally registers a limited per-user boot task for pre-sign-in delivery. After an explicit answer, two unlocked clients running 0.3.7 or later send microphone audio over the direct TLS connection. Platform restart acceptance and real-world WAN delivery still require a device test.

For NAT-PMP connections, the inbox receiver renews the router port while the profile is locked. After upgrading, create and share one new invitation to enable renewal for an existing route. If the external address changes, settings prompt you to share an updated invitation.

Two receivers running 0.3.9 or later can exchange up to 64 queued envelopes in each direction per connection, including when only the returning recipient has a route to the sender. Mailbox exchanges and encrypted history are compatible with 0.3.8.

An unanswered call can move from the live chat to the locked inbox if the recipient closes the profile before answering. Both clients should run 0.3.10 for this behavior.

The Windows admin console now shows pending requests and issued devices on separate tabs. Open the registry to see the verified name, device ID and local request time.

An open chat can now deliver queued messages over the connection the other peer initiated. A first connection across separate networks still requires a reachable endpoint and a signed invitation.

## Build

C++23, OpenSSL 3.5.9, Go 1.25.1, MinGW-w64 and Android NDK r30. Install the toolchains described in docs/TOOLCHAIN.md. Fill pgp/client-credentials.json locally with the two client credentials before building. The source distribution supplies a blank template. The Windows administrator loads separate credentials from config.json beside its executable.

```bash
scripts/build-windows.sh
scripts/build-android.sh
scripts/package.sh
```

The distributed Android build uses `io.aegis.messenger.preview` so it installs alongside 0.3.0. Its signing key backup is `packaging/android-preview.keystore.pgp`, encrypted to the operator recovery key. To update the original app in place, build with `AEGIS_ANDROID_APPLICATION_ID=io.aegis.messenger` and the original signing key from `packaging/android-development.keystore.pgp`. See docs/TOOLCHAIN.md for signing variables.

## Verification

Build a Linux host QA tree with tests enabled, GUI disabled, then run CTest. From pgp/ run `AEGIS_PROFILE_FIXTURE=/absolute/path/to/aegis-chat-fixture go test -count=1 -race ./...`. The native fixture uses disposable vaults and the product certificate issuer. Test credentials and fixture private keys are generated during the run.

## Earlier offline and presence tools



```bash
# Offline administrator
./aegis-admin init admin.aegis
./aegis-admin export-public admin.aegis admin.pub

# Primary enrollment and activation
./aegis-client init primary.aegis alice.req admin.pub alice
./aegis-admin issue admin.aegis alice.req alice.cert
./aegis-client activate primary.aegis alice.cert

# Second device / mirror
./aegis-client mirror-init mirror.aegis mirror.offer "Alice Phone" android
./aegis-client mirror-accept primary.aegis mirror.offer mirror.response
./aegis-client mirror-complete mirror.aegis mirror.response
```

Desktop GUI usage:

```bash
./aegis primary.aegis                 # packaged Linux launcher
aegis-gui.exe primary.aegis           # Windows
```

Android supports primary enrollment and system document selection. QR mirror provisioning remains open.

## Security boundary

- Device IDs are derived from installation public keys plus a random installation nonce, not spoofable CPU/bus names.
- RSA+AES+SHA layering and custom matrix equations were rejected: standard signed certificates, HKDF domain separation, memory-hard KDF, and AEAD are used instead.
- UI hardening reduces attack surface but does not make an unlocked, compromised operating system trustworthy.
- A 4/6-digit PIN has low offline entropy. Hardware-backed wrapping and retry counters remain required before 1.0.

See [ARCHITECTURE.md](ARCHITECTURE.md), [docs/PROTOCOL.md](docs/PROTOCOL.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), and [PROJECT_STATE.md](PROJECT_STATE.md).
