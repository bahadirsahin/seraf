# 18. Internal CA and runner enrollment

- Status: Accepted (amends [ADR 0003](0003-grpc-over-mutual-tls-for-the-runner-api.md) and [ADR 0009](0009-runner-enrollment-with-one-time-tokens.md)); amended by [ADR 0027](0027-oidc-job-tokens.md)
- Date: 2026-12-16

## Context

ADR 0003 says runners authenticate with client certificates over mutual TLS. ADR 0009 says a runner gets its certificate by using a one-time enrollment token. Neither fixes the details: which crypto backend to use, what the CA and the certificates look like, how a certificate maps to an identity, what the token contains, and how revocation works. These choices are hard to change once runners hold certificates, so they are fixed here. The new crate `seraf-pki` implements them.

Attackers considered:
- **Someone on the network between a runner and the server** while the runner enrolls. They must not be able to impersonate the server or read the token.
- **Someone who steals an enrollment token.** It must be useful at most once, for a short time, and for one identity only.
- **Someone with a copy of the volume or a backup.** They must learn no token and no CA key.
- **Someone who can write to the volume while serafd is stopped.** They must not be able to forge or retarget tokens, swap the CA key or replace the CA. They can still change unencrypted rows (see Consequences).
- **Someone who steals a runner's key and certificate.** Their access must end at revocation or within the certificate lifetime.
- Root on the host and the memory of an unsealed server are out of scope (SECURITY.md).

## Decision

### Crypto backend

The whole workspace uses **aws-lc-rs** as its one crypto backend: `seraf-pki` now, and rustls and tonic later. Reasons:
- The rustls aws-lc-rs provider offers the hybrid post-quantum key exchange X25519MLKEM768 first. The ring provider has no ML-KEM.
- It builds with `cc` only, without cmake or bindgen, on the pinned Alpine image (ADR 0014) with no extra packages. It passes `deny.toml` unchanged.

The cost is binary size: about 1.4 MB more per binary (2.4 MB instead of 0.95 MB, stripped, with LTO). The planning document preferred ring for size; the post-quantum key exchange outweighs that.

`rcgen` makes keys, CSRs and certificates. `x509-parser` parses them. aws-lc-rs verifies CSR signatures and computes SHA-256. `rustls-webpki` verifies chains the same way rustls will. `seraf-pki` does not depend on rustls. It never reads the clock: callers pass in `now`.

`rcgen` defaults are not safe for this use, so `seraf-pki` sets everything explicitly: serial, subject, validity and extensions. It never uses `rcgen`'s CSR import, because that copies the SANs, key usage and CA flag the CSR asks for. It never uses `rcgen`'s default serial either, because that is a hash of the public key, so the same key would get the same serial again.

### The CA

- **Key:** ECDSA P-384 with SHA-384, for about 192-bit classical strength at no cost that matters at seraf's scale. Every certificate the CA issues is signed with ecdsa-with-SHA384. Not Ed25519: browsers reject it for the admin UI, which uses a certificate from this CA.
- **Subject and issuer:** `CN=seraf CA <first 8 hex digits of the pin>`. No organization name.
- **Validity:** from 1 hour in the past to 3650 days from now. `status` warns when less than one year is left.
- **Extensions:** basicConstraints critical, `CA:TRUE`, pathLen 0; keyUsage critical, `keyCertSign` and `cRLSign`; subject key identifier. No name constraints in v1.
- **Creation:** `serafd init` creates the CA in the same transaction as the keystore. An existing pre-release store uses `serafd ca init`. The CA is never created automatically at unseal: a missing CA is an error. Otherwise someone who can write to the volume could delete the row and serafd would quietly replace the root of trust: every runner's pin and `ca.pem` would stop matching, and the tampering would look like a routine start.

**Rotation** is deferred, but it must be decided before v1.0.0. The planned shape: each CA row has a `ca_id` and a state (active, next, retired), and every issued certificate records its `ca_id`. The next CA is trusted and shipped to runners first. After one certificate lifetime it becomes active, and the old one is retired when its last certificate expires. Re-issuing the CA certificate with the same key keeps the pin.

One part is needed now so that rotation can be added without a protocol change: the Enroll and Renew responses carry `repeated bytes ca_certificates`, and the CLI replaces `ca.pem` with that whole bundle.

### Certificate profiles

Every certificate has a serial of 16 random bytes whose first byte is forced into 0x40..=0x7f (126 random bits, always positive, always 16 bytes). `not_before` is 1 hour in the past, to absorb clock skew. Every certificate has an authority key identifier and a subject key identifier, and is signed with ecdsa-with-SHA384.

| | gRPC server (8443) | UI (9443) | runner | personal |
|---|---|---|---|---|
| Subject | `CN=seraf server` | `CN=seraf ui` | `CN=<name>` (display only) | same as runner |
| SAN | configured DNS names and IPs, plus `localhost`, `127.0.0.1`, `::1` | `localhost`, `127.0.0.1`, `::1` | exactly one URI, `seraf://identity/runner/<uuid>` | `seraf://identity/personal/<uuid>` |
| Key | fresh P-384, memory only | same | from the CSR: P-384 (default) or P-256 | same |
| Lifetime | 30 days | 30 days | 30 days | 7 days |
| keyUsage (critical) | digitalSignature | digitalSignature | digitalSignature | digitalSignature |
| Extended key usage | serverAuth | serverAuth | clientAuth | clientAuth |
| basicConstraints (critical) | `CA:FALSE` | `CA:FALSE` | `CA:FALSE` | `CA:FALSE` |

A client certificate ends at the earliest of: now plus its lifetime, the identity's expiry, and the CA's end date. Issuing past the CA's end date is an error.

### Identity

The server keeps one record per identity:
- `id`: 16 random bytes, shown as a lowercase UUID v4. Never a SQLite row id.
- `kind`: `runner` or `personal`.
- `name`: 1 to 64 characters, `[A-Za-z0-9][A-Za-z0-9._-]*`, unique, for display only.
- `status`: `pending`, `active` or `revoked`.
- an optional expiry, and the access rules.

The certificate carries only the id and the kind, in the URI SAN. The CN is never used for authorization.

Parsing a client certificate is strict. Anything that does not match gives `MalformedIdentity`:
- exactly one SAN, and it is a URI;
- the exact prefix `seraf://identity/`, a known kind, then a 36-character lowercase UUID v4 with nothing after it (so no percent-encoding, no uppercase);
- extended key usage exactly `clientAuth`;
- `CA:FALSE`;
- a P-384 or P-256 key, and a certificate signature of ecdsa-with-SHA384;
- a 16-byte serial in the allowed range.

**OIDC in v1.0.0** uses the same identity. A trust policy maps a job token to an identity. Authentication then produces a principal with the identity, its kind and the method: either a certificate with its serial, or an OIDC issuer and subject. Authorization looks only at the identity, never at the method. So rules are written once and work for both.

Until the owner of `seraf-core` decides otherwise, the identity types live in `seraf_pki::identity`.

### CSR verification

The server checks a CSR in this order. Any failure rejects it.
1. At most 4096 bytes, parses with no trailing bytes, version 0.
2. The key and signature form one of exactly two pairs. Otherwise `UnsupportedKey`.
   - P-384 (secp384r1, uncompressed 97-byte point) signed with ecdsa-with-SHA384, no parameters. The CLI generates this by default.
   - P-256 (prime256v1, uncompressed 65-byte point) signed with ecdsa-with-SHA256, no parameters. This lets a client keep its key in hardware that holds only P-256, such as a Mac's Secure Enclave or a TPM without P-384.
3. Everything else is refused: mixed pairs (P-384 with SHA-256, P-256 with SHA-384), P-521, Ed25519, RSA and compressed points. Two fixed pairs keep the check small.
4. The signature over the request info verifies with aws-lc-rs. This also checks that the point is on the curve. Otherwise `CsrSignature`.
5. Only the public key is kept.

The subject, the attributes and every requested extension are **ignored**. The server decides every field of the certificate. The CLI sends CSRs with an empty subject and no attributes.

### Enroll and renew

**Enroll** (no client certificate yet):
1. Look up the token by its id and check it (see below).
2. Verify the CSR.
3. Issue the certificate.
4. In **one transaction**: mark the token used (`UPDATE ... WHERE used_at IS NULL` must change exactly one row), revoke the identity's earlier serials, insert the new serial, mark the identity active, and write the audit record.

The response has the certificate, the CA bundle and the identity's id, kind and name. Before it writes any file, the CLI checks that the certificate matches its private key and verifies the chain.

**Renew** goes over mutual TLS with a new CSR, always with a new key. The identity must be active. The certificate's serial must be the identity's current serial, or the previous one if the current one has never been used (a retry after a lost response). Any other serial is **reuse**: the request is rejected and audited. The identity is **not** revoked automatically, because an attacker who has a copy of an old certificate could otherwise lock out the real runner. An operator decides after reading the audit log. A superseded serial stays valid for a 1-hour grace period. An expired certificate cannot renew; the runner enrolls again. A client renews when less than one third of the lifetime is left.

Personal identities renew only until the identity's expiry, which is 30 days after enrollment by default. After that the person enrolls again with a new token.

### Enrollment tokens

Text form: `seraf_enr_` followed by 56 Crockford base32 symbols (the ADR 0016 alphabet, uppercase), 66 characters in all, no separators. A scanner can find it with `seraf_enr_[0-9A-HJKMNP-TV-Z]{56}`.

Payload, 35 bytes:

    id (10) | secret (20) | checksum (5)
    checksum = first 5 bytes of
      BLAKE2b-512(lp8("seraf/enrollment-token-text") | 0x01 | id | secret)

The id is not secret. It is the primary key and appears in the audit log. The secret is 160 random bits.

Parsing trims whitespace, accepts at most 256 bytes, needs the lowercase prefix exactly, reads symbols case-insensitively (I and L as 1, O as 0), needs exactly 56 symbols and checks the checksum. The checksum only catches typing mistakes; it is not a security control.

The stored row holds the id, the identity id, the kind, the verifier, `created_at`, `expires_at`, `used_at` and `created_by`. The token itself is never stored.

    verifier = first 32 bytes of BLAKE2b-512(
        key = token MAC key,
        msg = lp8("seraf/enrollment-token") | 0x01 | id (10) | secret (20)
            | identity_id (16) | kind (u8: 1 runner, 2 personal) | expires_at (u64) )
    token MAC key = bytes 0..32 of blake2b_prf(master key, "seraf/enrollment-token-key")

The key derivation is the one from ADR 0016. `seraf-store` hands the key out as a secret box. Because the verifier is a MAC under a key from the master key, and it covers the identity, the kind and the expiry, someone who can write to the volume cannot forge a token or point one at a different identity or time. A plain hash of the secret would allow that.

Checks run in this order:
1. Compare the verifier in constant time. A mismatch is `WrongSecret`.
2. If `used_at` is set: `AlreadyUsed`.
3. If now is at or after `expires_at`: `Expired`.

The wrong secret is checked first so that a guesser learns nothing about a token's state. The client always sees one generic error, which names the next step (ask an administrator for a new token). The audit log records the exact reason. Like every error a user can see in seraf, the library's error messages say what went wrong and what to do next, and never contain secret material.

The default lifetime is 15 minutes. It can be set from 1 minute to 24 hours. Rate limiting is the server's job. A token points to an identity created in advance (status `pending`, rules already set) and carries no scopes of its own. Token secret types have no `Clone` or `Display`, a redacted `Debug`, and are zeroized, like the recovery key in ADR 0016.

### Revocation

There is no CRL and no OCSP. The server checks on **every request**:
- the certificate is within its validity;
- the identity exists, has the same kind, is active and has not expired;
- the serial is the current one, or a superseded one within its grace period.

The server records the first use of each serial. `seraf-pki` offers two functions: one parses a client certificate after rustls has verified the chain, and one does the full verification.

### CA key storage

There is no storage trait. The two crates split the work:
- `seraf-pki` can export the CA key as PKCS#8 and rebuild a CA from a certificate and a key. Rebuilding checks that the key is P-384, that the certificate is a CA certificate with the expected profile, and that the key matches the certificate.
- `seraf-store` keeps a CA table: `ca_id`, state, the certificate in plaintext, and the key as an ADR 0015 encrypted value, version 1, with this context:

        lp8("ca-key") | ca_id (u32)

  The CA table can only be read while the store is unsealed. Master-key rotation re-wraps the CA key as well. Binding the `ca_id` stops someone from swapping one CA's key blob for another's.

### Server TLS keys

The keys for ports 8443 and 9443 are made fresh at every unseal and again when one third of the lifetime is left. They are kept in memory only and never written. Sealing drops them and closes both ports (CLI exit code 4). The chain sent is the leaf followed by the CA. There is no stored server key to steal from the volume.

### CA pin

A runner that enrolls knows only the server address and the CA pin, which is the SHA-256 of the CA's SubjectPublicKeyInfo. SHA-256 is kept although the CA is P-384: a pin needs second-preimage resistance, and 256 bits is above P-384's strength. It is written as:

    sha256:<64 lowercase or uppercase hex digits>

The CLI verifies the server's chain, the server name and the pin before it sends the token. There is no trust-on-first-use mode. A pin of the key, not of the whole certificate, stays valid when the CA certificate is re-issued with the same key. It can be computed with `openssl x509 -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256`.

### Threat model summary

- **Man in the middle at enrollment:** stopped by the pin and server-name checks, which run before the token is sent.
- **Token theft:** the token is single use, expires in 15 minutes by default and is bound to one identity. If a thief uses it first, the real enrollment fails with "already used", and that is audited.
- **Copy of the volume:** verifiers are MACs of 160-bit secrets, and the CA key is encrypted. No server TLS key is stored.
- **Write access to the volume while serafd is stopped:** tokens cannot be forged or retargeted, the CA key cannot be swapped, and the CA cannot be replaced. The rows for access rules, identity status and serials are not yet protected (see Consequences).
- **Stolen runner key and certificate:** access ends at revocation, which is checked on every request, or within 30 days. Duplicate renewals are detected.
- **Stolen CA key:** needs the master key. Client certificates minted with it are still refused by the server unless their serial is in the table. Server certificates minted with it would pass the runners' pin check, so a thief who can also intercept traffic could serve false values or capture enrollment tokens until the CA is rotated.
- **Clock errors:** the 1-hour backdating absorbs small skew. NTP is required.

## Consequences

- Every runner and personal certificate depends on the server's table of identities and serials. The server must be reachable and unsealed for any request to succeed. This is the price of instant revocation without a CRL.
- The rows that hold access rules, identity status and serials are not yet protected against someone who can write to the volume while serafd is stopped. They will be MAC-protected under a key derived from the master key. This is designed together with the M2 store work, not in this ADR.
- The CA lasts 10 years. Rotation is not built yet and must be decided before v1.0.0. Enroll and Renew already return a CA bundle for it.
- The enrollment token is a bearer secret until it is used. The short default lifetime and single use limit the damage. Operators should send it over a trusted channel.
- A reused superseded certificate is audited but does not revoke the identity. An operator must read the audit log and revoke by hand.
- The server's TLS keys are gone when the server is sealed or restarted. Runners cannot connect until an operator unseals.
- Client certificates come with two key types. The server's TLS configuration must accept client handshake signatures on both curves (rustls' aws-lc-rs provider does by default). A P-256 client key is at about 128-bit strength, below the P-384 CA. That is accepted so that keys can live in a Secure Enclave or a TPM, which protects them better than a key file.
- Neither curve resists a quantum computer. Recorded traffic is protected by the post-quantum key exchange, not by the certificates.
- Binaries are about 1.4 MB larger. The backend has been built and tested on aarch64 only so far; x86_64 is not proven yet.
- `rcgen`'s defaults must never be used for issuance. The explicit settings in `seraf-pki` are the single place where certificate contents are decided.
- The identity types live in `seraf-pki` for now and may move to `seraf-core` later.

## Amendments

### 2026-12-18

- **More than one CA (ADR 0023).** The server can hold up to three CAs: one active, one next and one retired. Only the active CA signs. A next CA is created by `serafd ca rotate` and becomes active with `serafd ca activate`. A retired CA no longer signs, its key is destroyed, and it is trusted only for the certificates it issued, until they end. It is deleted after their records are pruned.
- **The enrollment pin changes.** The pin that `token create` prints is the pin of the active CA. It changes at activation and at `ca replace`. Scripts that hard-code a pin must be updated. Unused enrollment tokens are kept at activation, and deleted by a replace.
- **Replaced certificates (ADR 0019).** An identity keeps at most 10 replaced certificate records, so that renewals do not add rows without limit. The oldest are deleted with the renewal that passes the number. A deleted certificate is still refused: the server answers as for a replaced one, with the same audit entry.
