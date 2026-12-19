# Recovery and inheritance v2 crypto candidate

Status: `0.3.0-candidate.5`, including the M7 migration extension and private
lookup candidate. Owner exact-candidate review is required before freeze or
publication; independent review is optional.

## Exact OPAQUE candidate

| Field | Candidate value |
| --- | --- |
| JS package | `@serenity-kit/opaque@1.1.0` |
| npm integrity | `sha512-Y6v/+hRMn0MdMEk5+/ArM0vPIiFfFEbdTZc7oAx+cWyvGODGezAQ/sMjXBVogf7NsS9z9EV0Ve5paZCVULuedw==` |
| Upstream tag commit | `ca1cb22f03b9e456159ce367e2975124f87f5ad8` |
| Core source constraint | `opaque-ke = 4.0.0` with `argon2` feature; the tag does not retain `Cargo.lock` |
| OPRF | Ristretto255 / SHA-512 |
| AKE | 3DH Ristretto255 / SHA-512 |
| KSF | Argon2id v1.3, memory `65536 KiB`, iterations `3`, parallelism `4` |
| Password input | Original JavaScript string; no trimming, case change, prehash or app normalization |
| Export key | 64 bytes, strict unpadded base64url at the upstream boundary; raw bytes remain in a private handle |
| Profile ID | `atlaset-opaque-v2-serenity-1.1.0-ristretto255-sha512-argon2id-m65536-t3-p4` |

The runtime artifact bytes and npm integrity are exact. Upstream source at the tag
declares the suite above, but its missing Rust lockfile means the reviewer must
reconcile the compiled npm artifact/provenance with resolved Rust dependencies.
That is a review item, not a reason to silently claim a stronger provenance
property.

OPAQUE client and server identifiers are fixed JSON arrays containing the exact
canonical `opaque-credential` context. The package passes
`memory-constrained` explicitly at client finish. A different/missing profile is
not negotiated from server input. Failed v2 authentication never selects a legacy
password path.

## Canonical bytes and purposes

Every context is UTF-8 bytes of:

```text
JSON.stringify(["atlaset", 2, deploymentId, kind, ownerUuid, rootEpoch, ...fields])
```

UUIDs are canonical lower-case stored UUIDs. Epochs, generations, versions and
timestamps are safe non-negative integers. Digests are strict unpadded base64url
of 32 bytes. Each builder enforces a fixed field count/order:

| Kind | Trailing fields |
| --- | --- |
| `opaque-credential` | profile ID, credential generation |
| `password-root` | profile ID, credential generation |
| `object-key` | object UUID |
| `contact-recipient-key` | recovered owner, relationship, helper, helper-key ID/public key, relationship epoch and fixed `recovery` role; the context owner/root epoch are the helper account |
| `inheritance-recipient-key` | owner, recipient, inheritance relationship, recipient-key ID/public key, relationship epoch and fixed `inheritance` role; the context owner/root epoch are the recipient account |
| `word-root` | kit epoch |
| `recovery-proof-key` | none |
| `recovery-proof` | operation, nonce, expiry, security/relationship epochs, new generation, registration/envelope digests, explicit `replace-all` or `preserve` factor policy, replacement-manifest digest |
| `inheritance-manifest-key` | fixed `inheritance` role |
| `inheritance-manifest` | manifest digest, object/version, recipient key ID/public key, relationship/relationship epoch, scope/grant epochs and fixed `inheritance` purpose |
| `contact-root` | relationship, helper, helper-key and relationship epoch |
| `contact-transfer` | contact fields plus request, request epoch, device-key digest and expiry |
| `inheritance-grant` | recipient, recipient-key, object, object version, scope epoch and grant epoch |
| `migration-secret` | operation, source/target root epochs, complete catalogue digest, family, object/version, exact secret role, optional pinned sharing public key and migration purpose |
| `migration-recipient-grant` | operation, source/target root epochs, complete catalogue digest, family, object/version, recipient key ID/public key and migration purpose |

HKDF is SHA-256 with `salt = SHA256(contextBytes)`, 32-byte output and one exact
UTF-8 purpose label:

- `atlaset/password-root-wrap/v2`
- `atlaset/object-key-wrap/v2`
- `atlaset/contact-recipient-key-wrap/v2`
- `atlaset/inheritance-recipient-key-wrap/v2`
- `atlaset/word-root-wrap/v2`
- `atlaset/recovery-proof/v2`
- `atlaset/inheritance-manifest-proof/v2`
- `atlaset/migration-secret-wrap/v1`
- `atlaset/server-root-wrap/v1`
- `atlaset/contact-transfer/v1`

New symmetric envelopes are exactly:

```json
{"v":2,"alg":"xchacha20poly1305-ietf","nonce_b64u":"…","ciphertext_b64u":"…"}
```

They use a fresh 24-byte nonce, strict unpadded base64url and the complete context
bytes as AEAD additional data. Unknown versions/algorithms, extra/missing fields,
noncanonical encoding, oversized payloads, wrong purpose and wrong generation fail
before useful plaintext is returned.

## Recovery and grant contracts

- The account root is random and 32 bytes. Ordinary password change rewraps the
  same root under a new OPAQUE export key and credential-generation context.
- Object encryption keys are exactly 32 bytes and are wrapped under a subkey
  derived inside the package from the opaque account-root handle. The context
  binds deployment, owner, root epoch and object UUID; the package never exports
  the root or a generic derived MEK.
- Recovery phrases are `@scure/bip39@2.4.0` English 12-word phrases from raw
  128-bit entropy. The wallet-seed/PBKDF2 API is not used.
- The root-proof Ed25519 seed is derived from the root and
  `recovery-proof-key` context. The signature covers SHA-256 of the exact complete
  security mutation context and expires with the server challenge. Ordinary
  password change must use `preserve`; factor-replacing recovery must use
  `replace-all`. Missing, unknown or substituted policy fails verification.
- Transfer codes contain 26 unpadded Crockford symbols for 128 random bits plus
  four checksum symbols from the first 20 bits of
  `SHA256("atlaset-transfer-code-v2" || secret)`. Display is five groups of six.
  Parsing accepts ASCII spaces/hyphens, case folding and Crockford `O/I/L`
  aliases; it re-encodes to enforce canonical padding and verifies the checksum.
- Contact packets keep the 32-byte service complement separate from the
  helper-sealed protected root envelope. Neither part alone opens the root.
- A recovery contact recipient private key can be persisted only through the
  package-owned opaque-handle wrap/open operations. Its subkey is derived from
  the helper AccountRoot and the exact contact-recipient-key context. Wrap and
  open both verify that the private key derives the pinned X25519 public key;
  the application receives an envelope or restored opaque handle, never raw
  private-key bytes.
- An inheritance recipient private key uses a distinct package-owned wrap/open
  contract under that recipient's AccountRoot. Its context binds the owner,
  recipient, inheritance relationship, key ID/public key, relationship epoch
  and inheritance purpose. It cannot be opened through the recovery-contact
  context or purpose.
- The owner-signed inheritance manifest uses a separately domain-derived Ed25519
  key. Its signature covers the exact canonical manifest digest, owner root
  epoch, object/version, recipient key ID/public key, relationship and epoch,
  scope/grant epochs and inheritance purpose. It is not a recovery root proof
  and cannot be replayed as one.
- Sealed grants use libsodium X25519 sealed boxes and embed the exact canonical
  context inside the sealed plaintext. Sealed boxes do not authenticate the
  sender; the production owner-signed manifest remains required at integration.

## Migration-only hierarchy rotation

`rotateAccountKeyHierarchy` accepts one canonically ordered, digest-bound
catalogue and its exact required legacy sources. The catalogue binds the
server-owned immutable source-manifest digest, deployment, owner, operation,
source/target root epochs, family, object ID/version, disposition, source
digest/size, key-presence/blocker state, adapter and the fixed
`retained-account-hierarchy-rotation` purpose. Missing, extra, duplicate,
misordered, stale, unsupported or cross-purpose entries fail closed.

The package derives the legacy migration key into an opaque disposable handle,
opens legacy envelopes locally, generates a fresh account root, OEKs, attachment
DEKs, metadata lookup key and sharing keypair, and immediately re-encrypts or
wraps their outputs. It returns only the opaque target-root handle, an exact-
operation-bound target-root envelope encrypted under the opaque legacy handle,
versioned staged ciphertext, root-wrapped OEKs, recipient-sealed grants, wrapped
metadata and sharing-private-key envelopes, and exact output digests.
`openMigratedAccountRootEnvelope` restores that envelope only to another opaque
root handle after revalidating the complete catalogue. It exports no raw root,
OEK, DEK, metadata lookup key, sharing private key or generic derived MEK. The
Atlaset application must not replace this seam with local legacy crypto.

`reconcileStagedAccountKeyHierarchy` cold-reopens that same operation-bound
target-root envelope and accepts only the complete versioned staged outputs. It
revalidates catalogue and per-output digests, opens root-wrapped OEKs locally,
authenticates staged object/file ciphertext plus wrapped metadata and sharing
authority, and recomputes the exact staging digest from fixed-order arrays so
JSON/JSONB object-key reordering cannot change it. Its result contains only the
opaque target-root handle, recorded digests, epoch, bounded counts and presence
flags. Missing, extra, substituted or malformed outputs fail closed.

Catalogue v2 rotates approved encrypted object families and derives scope-bound
equality hashes for View names within a map and Group names within a View.
It produces private lookups for item
labels, folder names, map tags and non-containment relationship roles.
Containment is checked against authenticated ciphertext without a role lookup.
The legacy relationship row's public role and endpoints are compared with the
authenticated source before rotation; those fields are absent from the
catalogue. Attachment filename ciphertext is re-encrypted under the new parent
object key and included in the staged digest and cold reconciliation.

The target generation remains staged: this operation does not activate it,
retire the old generation, mutate Supabase, select a KMS, or authorize a real
account migration. Durable exact-batch coordination and pre-activation current-
manifest rechecks remain application/server responsibilities.

## Public vectors and executed boundary

`vectors/recovery-v2-candidate-v1.json` contains synthetic public inputs and
deterministic expected context, HKDF, XChaCha, BIP39, Ed25519, transfer and sealed-
box outputs, including deterministic migration secret/grant contexts and staged
envelopes. Its private recipient key and account root are deliberately public
test data and must never be reused.

The Node suite regenerates the complete vector object and opens every relevant
artifact. The Chromium check independently regenerates it and runs a real
Serenity registration/login with a Unicode, leading/trailing-space password,
opens the same random root using the registration and login export keys and never
returns a session key or raw export/root bytes through the public result.

Required negatives include profile/downgrade, wrong purpose/generation,
noncanonical/malformed encoding, BIP39 checksum, transfer checksum/padding,
recovery mutation substitution, recipient substitution and grant-context
substitution, plus helper-root/owner/helper/relationship/key/epoch substitution
and recipient-key-envelope tampering. The inheritance boundary additionally
rejects recipient-root/owner/recipient/relationship/key/public-key/epoch/purpose
substitution, envelope tampering and manifest/object/version/scope/grant/root-
epoch substitution.
The migration boundary additionally rejects manifest/operation/source/target/
family/object/version/purpose substitution and incomplete, duplicate, stale or
unsupported catalogue/source input; browser checks confirm that restored
sharing authority remains an opaque handle.

## Explicit limits and next gates

- This is candidate source and public vector evidence, not an independent review,
  release, package publication or deployed application path.
- The package still depends on normal same-origin JavaScript integrity. M2 must
  produce the deterministic self-contained browser artifact, manifest/verifier
  and fail-closed SRI loader.
- M3 supplies durable server state, coordinator policy, shared revocation and the
  production private-Broadcast adapter. This package contains no Supabase, email,
  analytics or endpoint code.
- Contact pairing ceremony and inheritance catalogue completeness remain
  application work. M7 durable staging, resume, activation, restore barriers and
  old-authority retirement remain application/server work; this candidate owns
  only the secret-bearing rotation boundary.
- Legacy helpers remain available only through the explicit
  `legacy-migration` subpath and are not approved for new v2 flows.
