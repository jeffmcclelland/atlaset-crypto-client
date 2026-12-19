# Private lookup extension for atlaset-crypto-client

**Jeff — please implement these four comparisons in one new local candidate.**
Atlaset can unlock a v2 object but its old comparison helper still requires
the legacy master key. Migration already rotates the metadata key, leaving
old comparisons unusable. Keep keys inside the package and reuse the existing
cryptography. Atlaset owns storage, SQL, registration orchestration, product
validation and permissions. No Supabase connection or real records are needed.

The baseline is `0.3.0-candidate.2` at `8a683b01522e75e9c98c6de562de5327a5afe625`.
Leave the M8 candidate intact. Provide a separate source revision, reviewed
API, vectors, manifest, SBOM, artifact, SHA-256 and SHA-384/SRI, exact
toolchain and matching outputs from two clean browser builds. No publication
or deployment is requested.

## Proposed browser and source contract

Use the existing `AccountRoot` handle and exact account binding
`{deploymentId, ownerId, rootEpoch}`. Keep credential generation, device and
password changes out of that stable binding. Reuse v2 envelope protection
with a distinct metadata-lookup-key purpose in the package context. Follow
the package's canonical encoding and reject invalid or extra fields.

| Async operation | Result and obligations |
| --- | --- |
| `createMetadataLookupKeyEnvelope(root, binding)` | Generate one fresh random 32-byte comparison secret for registration. Return the existing v2 encrypted envelope shape. |
| `openMetadataLookupKey(root, binding, envelope)` | Authenticate the exact owner, deployment, epoch and purpose. Return an opaque non-serializable disposable handle. No raw bytes or generic signing API. |
| `derivePrivateLookupHash(handle, input)` | Validate the discriminated input below. Return 64 lowercase hex characters, or null for a normalized empty name. Reject misuse, including after disposal. |

The handle owns the owner ID. There is no caller-supplied owner or arbitrary
scope array in a comparison input. The application owns the role catalogue
including aliases, eligibility and symmetry. The package accepts only the
following shapes with a string `value` in addition to the listed fields.

| `kind` | Additional fields in encoding order | Value |
| --- | --- | --- |
| `item_label` | `category` in `map_node` or `attachment` | Item label, including the user-visible document label |
| `document_folder_name` | `mapId`, `parentId` (UUID or literal `root`) | Folder name |
| `map_tag_name` | `mapId` | Tag name |
| `map_view_name` | `mapId` | User-defined View name |
| `map_view_group_name` | `viewId` | Group name within one View |
| `relationship_role` | `mapId`, `lowId`, `highId`, `direction` | Canonical uppercase role code matching `^[A-Z][A-Z0-9_]*$`, excluding `CONTAINS` |

Reject noncanonical UUIDs including uppercase input. Use ascending, distinct
canonical endpoint UUIDs. Direction is `forward` from low to high, `reverse`
from high to low or `symmetric`. Atlaset restores true direction from the
encrypted payload. No filename comparisons. View and Group comparison kinds
were added for server-enforced duplicate rejection after owner approval. No secret
material or comparison inputs in diagnostics.

Retain the exact v1 comparison algorithm. Normalize the value with JavaScript
`value.trim().replace(/\s+/g, ' ').toLowerCase()`. Preserve Unicode composition.
Join `atlaset-private-lookup-v1`, kind, owner ID, the fields in the table
and normalized value with U+001F and no trailing separator. Apply
HMAC-SHA-256 to UTF-8 bytes with the comparison key. Any storage prefix
is added by Atlaset, outside the hash. Equality is observable within a
scope. SQL can reject duplicate codes but cannot validate the meaning of
arbitrary ciphertext. Owners must recompute before use and sharing.

## Lifecycle and migration

1. Atlaset stages the envelope with the root at fresh registration and commits
   both after pristine-account validation. Reopen on ordinary cold login and
   same-root recovery. Reject missing or damaged authority. Never repair by
   generating another key during a read.
2. Extend `digestMigrationCatalogue`, `rotateAccountKeyHierarchy` and
   `reconcileStagedAccountKeyHierarchy` together. The proposed catalogue v2
   carries a typed `adapter.lookup` on affected rows. See [the fixture](vectors.json).
   Bind kind, stable public scope, family, ID, version and source digest
   into the catalogue. Never put original names, role or true direction there.
   Resolve values inside authenticated source payloads (item `label`, folder
   and Tag `name`, relationship role and bound endpoints). Fail on missing,
   inconsistent or unsupported data. Keep v1 handling separate and reject
   downgrade when comparisons are required.
3. Generate fresh metadata material on rotation. Return a normal root-bound
   `metadataLookupKeyEnvelope` and bind it into the operation's staged digest.
   Reopen it later with only the activated root and stable binding. Include
   `stagedLookups` alongside staged objects, one row per required comparison
   in catalogue order, with exactly `family, objectId, objectVersion, lookupHash`.
   Use the new key for every result. Include the ordered tuple list in the
   complete staging digest, independent of JSON object property order.
4. Cold reconciliation authenticates all objects, recomputes every comparison
   and verifies the exact set, revisions, binding and digest. Return
   `stagedLookupCount` alongside existing bounded results. Reject missing,
   extra, stale or substituted values. No fallback to retained authority.
   Atlaset promotes the exact generation atomically with the associated grants.
   Unsupported object families keep activation blocked.

## Running the handoff

Copy this directory into the package checkout. Use Node 24 and the existing
Playwright Chromium installation. Paths below are relative to this directory.
Run only against trusted local build outputs.

~~~sh
node run.mjs --vectors
node run.mjs --module /path/to/compiled/public-entry.mjs
node run.mjs --bundle /path/to/browser-release.js
node run.mjs --browser /path/to/browser-release.js
~~~

`--vectors` checks eleven fixed answers with Node's test-only HMAC reference.
In the package's internal test suite also call
`verifyKnownAnswers(deriveForSyntheticKey, vectors)` from [acceptance.mjs](acceptance.mjs)
using the private implementation with **public test bytes 00 through 1f**.
Never expose an injectable key on the release API. The migration fixture
uses those same public test bytes as its old comparison secret. IDs, sizes,
source digests and password are synthetic. No secrets from real users.

The remaining commands call the actual API and must exit zero for a new
candidate. The frozen artifact should fail with three missing operations.
The suite checks scope, normalization, disposal, invalid inputs, authenticated
opening, kit recovery and one encrypted item through rotation, durable
serialization, reconciliation and ordinary lookup opening. The migration
case exercises the root returned by reconciliation. It cannot certify
activation or sign-in. Also run package vectors for contact recovery, all
supported migration families, invalid purpose substitution and a new process
opening the activated envelope. Atlaset separately tests real registration,
fresh password login without legacy credentials, recovery, competing writers,
sharing, revocation and database activation before rollout.
