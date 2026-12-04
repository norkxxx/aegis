# Aegis Threat Model

## Protected assets

- Admin Root private key.
- Primary device signing/exchange keys and future chat ratchet state.
- Mirror link root and locally mirrored plaintext cache.
- Message/file/call content and contact relationships.
- Integrity of activation, mirror membership, updates and local history.

## Adversaries considered

- Active network attacker: interception, modification, replay, delay and connection hijacking.
- Malicious directory/relay/TURN operator.
- Attacker with a copied encrypted vault but without its PIN/passphrase.
- Attacker attempting to issue activation without Admin Root.
- Malicious QR payload or protocol frame.
- Lost or stolen mirror device.
- Reverse engineer with the complete client binary.

## Current controls

| Threat | Control |
| --- | --- |
| Forged activation | Ed25519 Admin signature plus pinned Admin Root |
| Reused activation after reinstall | Certificate is bound to nonrecoverable installation private keys |
| Vault copy/offline guessing | Argon2id, random salt, authenticated encryption |
| Vault modification | XChaCha20-Poly1305 tag and authenticated header parameters |
| Mirror MITM | QR-bound transcript, X25519, signed certificate, six-digit human confirmation |
| Expired/replayed pairing | 120-second TTL and random single-use offer ID; network consume registry is M2 |
| Reflected mirror traffic | Independent keys for both directions |
| Envelope replay | Monotonic persisted receive sequence |
| Binary reverse engineering | Admin secret absent from client; protocol does not depend on obscurity |
| Embedded-browser attack surface | Native UI only; WebView/WebEngine/Chromium and localhost UI server are absent |
| Linux UI opens external socket | seccomp returns `EPERM` for new IPv4/IPv6 sockets; regression-tested |
| Android UI network access | APK requests no `INTERNET` permission |

## Explicit residual risks

- Enrollment trusts an independently distributed public admin key. An operator who imports a substituted trust anchor enrolls under the wrong issuer. A certificate alone cannot replace a previously pinned root or supply the installation's private key.
- The gateway and TLS terminator see the transient return address. SMTP queues, recipient mailboxes, DNS resolvers and infrastructure logs have independent retention. A DNS cache may remember a retired name for its TTL.
- The signed receipt registry trusts service time and the operator's authentic service pin. A separate signed command channel enforces desktop profile blocks. The service can suppress delivery or roll back its own registry. Signed journals detect altered events; an operator with a retained checkpoint can detect a shortened history. A copied pre-block V1 vault can still be opened offline with its PIN. It is blocked again when the agent reconnects. Erasure and enforcement by future P2P peers remain open. The foreground presence agent currently opens the vault before contacting the service; key-holder/network process isolation remains open.

- Android background management uses a service-pinned network relay and a separate P-256 signer restricted to management proof and acknowledgements. The relay can delay delivery. An acknowledgement attests application state and does not attest physical media sanitization.
- A compromised unlocked primary can read all account data and authorize a mirror.
- A compromised unlocked mirror can read its synchronized cache and operate through an online primary until revoked.
- A 4/6-digit PIN has low entropy. Rate limiting and hardware-bound counters are required in M3; current CLI vault alone cannot stop unlimited offline guesses.
- Current core has not received an external cryptographic audit.
- Pairing offer single-use is local policy today; distributed consume/revoke enforcement arrives with M2.
- Metadata hiding, traffic padding and anonymity are not guaranteed.
- A V2 erasure receipt will require a platform-supported method that invalidates the wrapping secret even if stored blobs are restored. An ordinary file unlink or the presence of a hardware-backed signing key alone does not establish that property. V1 identity replacement and peer revocation must be verified independently. See the [KeyMint implementation reference](https://source.android.com/docs/security/features/keystore/implementer-ref#rollback_resistance) and [NIST SP 800-88r2](https://csrc.nist.gov/pubs/sp/800/88/r2/final).
- Current 0.2 UI and core share one process, so a UI memory-corruption bug can expose unlocked vault records. Authenticated IPC separation remains required.

## Out of scope

- Protection after full OS/kernel compromise while the vault is unlocked.
- Recovery of data after loss of every authorized device and recovery material.
- Hiding that two public endpoints communicate from a global passive observer.
- Preventing recipients from copying plaintext, photographing screens or exporting content.

