# Aegis Protocol Notes — v1 draft

## Encoding rules

- Network byte order for integers.
- Every variable field is `u32 length || bytes`.
- Every object starts with a bounded version marker such as `AEGIS-MIRROR-OFFER-V1`.
- Decoders reject trailing bytes, oversized fields and unsupported versions.
- Armored transport files use Base64 between typed Aegis headers.

These are pre-release formats. Compatibility is not promised before protocol freeze.

## Device identity

```text
signing_key  = Ed25519 random keypair
exchange_key = X25519 random keypair
install_nonce = random(128 bits)
digest = SHA-256(domain || signing_pub || exchange_pub || install_nonce)
DeviceID = CrockfordBase32(digest[0..49]) || checksum[0..9]
AccountID = CrockfordBase32(SHA-256(domain || primary_signing_pub)[0..79])
```

The 12-character Device ID is a locator, not an authentication secret.

## Enrollment and activation

Enrollment request fields are signed by the device Ed25519 key. The offline Admin Root verifies this signature and issues:

```text
ActivationCertificate {
  AccountID, alias, DeviceID,
  device_signing_pub, device_exchange_pub,
  admin_pub, random_serial, issued_at,
  max_mirrors = 1,
  Ed25519_Admin(signature over all previous fields)
}
```

The primary vault pins `admin_pub` before creating the request. Import rejects a valid certificate from any other Admin Root.

## Vault v1

```text
salt      = random(16)
vault_key = Argon2id(PIN/passphrase, salt, iterations=3, memory=65536 KiB, lanes=1)
nonce     = random(24)
AAD       = domain || KDF parameters || salt || ciphertext_size
ciphertext, tag = XChaCha20-Poly1305(vault_key, nonce, AAD, encoded_records)
```

XChaCha is constructed as HChaCha20 over the first 16 nonce bytes, followed by IETF ChaCha20-Poly1305 with `00000000 || nonce[16..23]`.

## Mirror pairing

`MirrorOffer` contains mirror device public keys, installation nonce, mirror ID, random offer ID, ephemeral X25519 public key, timestamps and an Ed25519 mirror signature. It expires after 120 seconds.

```text
shared     = X25519(primary_ephemeral_private, mirror_ephemeral_public)
transcript = SHA-256(domain || serialized_offer || primary identity || primary_ephemeral_public)
link_root  = HKDF-SHA-256(shared, salt=offer_id, info=domain || transcript)
code       = uint32(transcript[0..3]) mod 1_000_000
```

Primary signs a `MirrorCertificate` and encrypts it under `link_root` with `transcript` as AAD. Mirror verifies the primary signature and that every mirror field matches its pending local identity.

Directional keys:

```text
p2m = HKDF-SHA-256(link_root, fixed_salt, "PrimaryToMirror")
m2p = HKDF-SHA-256(link_root, fixed_salt, "MirrorToPrimary")
```

Mirror envelopes bind protocol version, direction-specific key, sequence and content kind through AEAD. Receivers persist the next accepted sequence and reject older values.

## Not implemented yet

- QUIC framing and endpoint authentication.
- PQXDH/Double Ratchet external conversations.
- Prekey directory and offline mailbox.
- Revocation propagation and post-revoke rotation.
- MLS groups and WebRTC calls.

