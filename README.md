# atlaset-crypto-client

Auditable browser cryptography for Atlaset. Version `0.3.0-candidate.5` is the
review-gated recovery and inheritance v2 candidate; it is not published, frozen,
or approved for production use.

## Candidate protocol

The package root now exposes the v2 contract:

- Serenity OPAQUE `1.1.0` client registration/login with an explicit
  Ristretto255/SHA-512/Argon2id profile and private export-key handles;
- fixed-order canonical account/purpose/generation contexts;
- HKDF-SHA-256 subkeys and XChaCha20-Poly1305-IETF envelopes;
- stable account-root creation, password wrapping and ordinary-password rewrap;
- root-bound, object-UUID-bound 32-byte object-key wrapping without exporting a
  raw root or generic derived master key;
- root-bound private lookup key envelopes and disposable comparison handles;
- BIP39 English 12-word recovery kits using raw 128-bit entropy;
- Ed25519 root-possession proofs bound to the complete security mutation and its
  explicit factor-preservation or replacement policy;
- 128-bit Crockford transfer codes with a domain-separated 20-bit checksum;
- complementary recovery-contact packets and context-bound X25519 sealed grants;
- helper-AccountRoot-bound recipient private-key envelopes that restore only an
  opaque key handle and reject relationship/key/epoch/purpose substitution;
- inheritance-recipient-AccountRoot-bound private-key envelopes and separately
  domain-derived owner manifest proofs, each bound to the exact inheritance
  relationship, recipient key, epochs, object scope and purpose; and
- a migration-only complete-catalogue hierarchy rotation operation that keeps
  legacy and fresh keys package-internal and returns only an opaque target-root
  handle plus an operation-bound encrypted target-root envelope, versioned
  staged ciphertext, wrapped OEKs, rebuilt grants and digests; and a cold
  reconciliation operation that reopens the stored root only as an opaque handle
  while authenticating the exact complete staged generation.

Secret handles serialize as empty objects and expose only `dispose` and
`isDisposed`. They reduce accidental leakage; they are not an enclave or a
security boundary against hostile same-origin JavaScript.

## Private lookup candidate

`createMetadataLookupKeyEnvelope(root, binding)` creates a fresh root-bound
comparison key at registration. `openMetadataLookupKey(root, binding, envelope)`
returns an opaque disposable handle on cold login or same-root recovery.
`derivePrivateLookupHash(handle, input)` accepts only item labels, document
folder names, map tag names, View names, Group names and relationship roles with their fixed public
scopes. The package owns normalization and HMAC-SHA-256 encoding; neither the
key nor arbitrary signing authority crosses the API. Missing or damaged
lookup authority must block app use rather than create a replacement during a
read.

Migration catalogue v2 binds each required comparison adapter to its exact
family, object identity, version and source digest. Rotation produces a fresh
normal root-bound lookup envelope and an ordered `stagedLookups` list. Cold
reconciliation authenticates the encrypted payloads, recomputes every lookup
and verifies the exact list and complete staging digest. Catalogue v1 remains
separate. Atlaset storage, registration, SQL, permission checks and rollout are
separate integration work.

The exact candidate profile, wire formats, source provenance and known limits are
in [`docs/recovery-v2-candidate.md`](docs/recovery-v2-candidate.md). Synthetic
public vectors are in
[`vectors/recovery-v2-candidate-v1.json`](vectors/recovery-v2-candidate-v1.json).

## Legacy migration boundary

The pre-v2 password-derived MEK, secretbox, Shamir and raw sharing helpers are no
longer package-root exports. Explicit migration code may import them only from:

```ts
import { deriveMEKFromPassword } from 'atlaset-crypto-client/legacy-migration'
```

New recovery or inheritance code must never use that subpath. Atlaset's M7
migration path must call `rotateAccountKeyHierarchy` and
`reconcileStagedAccountKeyHierarchy`; it must not import these raw helpers or
implement an app-local fallback.

## Verification

Use Node 24:

```sh
npm ci
npm test
npm run typecheck
npm run vectors:generate
npm run test:browser-vectors
npm run build
npm audit
node tests/private-lookup-handoff/run.mjs --vectors
node tests/private-lookup-handoff/run.mjs --module dist/index.js
```

`vectors:generate` must leave the committed vector byte-identical. The browser
check regenerates the same vectors in Chromium and performs a real Serenity
registration/login/export-key/root-open flow plus root-bound object-key,
recovery-contact and inheritance-recipient envelopes and the inheritance
manifest proof, plus the migration-only opaque-handle and staged-grant boundary.

Package publication, app integration and production operation are separate
gates. Owner review of the exact candidate is required before freeze or
release; independent review is optional.
