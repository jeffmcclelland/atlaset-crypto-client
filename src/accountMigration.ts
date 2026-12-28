import _sodium from 'libsodium-wrappers-sumo'
import { createAccountRoot } from './accountRoot'
import { decryptData, encryptData, type EncryptedEnvelope } from './dataEncryption'
import {
  SEALED_GRANT_ALGORITHM,
  sealContextBoundGrant,
  type SealedGrantV2,
} from './inheritanceGrants'
import { openObjectKeyEnvelope, wrapObjectKey } from './objectKeys'
import {
  createMetadataLookupKeyEnvelope,
  derivePrivateLookupHash,
  openMetadataLookupKey,
  type MetadataLookupKeyHandle,
  type PrivateLookupInput,
} from './metadataLookup'
import {
  createMigrationRecipientGrantContext,
  createMigrationSecretContext,
  createObjectKeyContext,
  migrationSecretKind,
  migrationSecretPublicKey,
  validateAccountContext,
  type AccountContext,
  type MigrationBinding,
} from './protocolContext'
import {
  openProtocolEnvelope,
  sealProtocolEnvelope,
  type ProtocolEnvelopeV2,
} from './protocolEnvelope'
import {
  assertExactKeys,
  canonicalJsonBytes,
  decodeBase64Url,
  encodeBase64Url,
  equalBytes,
  hkdfSha256,
  sha256,
} from './protocolEncoding'
import { MIGRATION_SECRET_WRAP_PURPOSE } from './protocolProfile'
import {
  AccountRootHandle,
  RecipientPrivateKeyHandle,
  copyAccountRoot,
} from './secretHandles'

export const ACCOUNT_MIGRATION_CATALOGUE_SCHEMA = 'atlaset-account-migration-catalogue-v1' as const
export const ACCOUNT_MIGRATION_CATALOGUE_SCHEMA_V2 = 'atlaset-account-migration-catalogue-v2' as const
export const ACCOUNT_MIGRATION_PURPOSE = 'retained-account-hierarchy-rotation' as const

const FAMILY = /^[a-z][a-z0-9_]{0,63}$/
const OBJECT_ID = /^[A-Za-z0-9][A-Za-z0-9:._-]{0,255}$/
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const SHA256_HEX = /^[0-9a-f]{64}$/
const ENTRY_SEPARATOR = '\u001f'
const SEALED_BOX_OVERHEAD_BYTES = 48

type MigrationDisposition = 'rotate' | 'recreate' | 'retire' | 'preserve'

export type MigrationLookupAdapter =
  | { kind: 'item_label'; category: 'map_node' | 'attachment' }
  | { kind: 'document_folder_name'; mapId: string; parentId: string }
  | { kind: 'map_tag_name'; mapId: string }
  | { kind: 'map_view_name'; mapId: string }
  | { kind: 'map_view_group_name'; viewId: string }
  | { kind: 'relationship_role'; mapId: string; lowId: string; highId: string }
  | { kind: 'relationship_containment'; mapId: string; sourceId: string; targetId: string }

export type MigrationEntryAdapter =
  | { kind: 'legacy-object'; lookup?: MigrationLookupAdapter }
  | { kind: 'legacy-attachment'; parentFamily: string; parentObjectId: string; parentObjectVersion: number }
  | { kind: 'legacy-metadata-key' }
  | { kind: 'key-reference'; targetFamily: string; targetObjectId: string; targetObjectVersion: number }
  | { kind: 'recreate-sharing-public'; groupId: string }
  | { kind: 'rotate-sharing-private'; groupId: string }
  | {
    kind: 'recipient-grant'
    targetFamily: string
    targetObjectId: string
    targetObjectVersion: number
    recipientId: string
    recipientKeyId: string
    recipientPublicKeyB64u: string
  }
  | { kind: 'retire' }
  | { kind: 'preserve' }

export interface MigrationCatalogueEntryV1 {
  family: string
  objectId: string
  objectVersion: number
  disposition: MigrationDisposition
  sourceDigestHex: string
  sourceBytes: number
  requiresKey: boolean
  keyPresent: boolean
  isBlob: boolean
  blockerCode: string | null
  adapter: MigrationEntryAdapter
}

export interface MigrationCatalogueV1 {
  schema: typeof ACCOUNT_MIGRATION_CATALOGUE_SCHEMA | typeof ACCOUNT_MIGRATION_CATALOGUE_SCHEMA_V2
  deploymentId: string
  ownerId: string
  operationId: string
  sourceRootEpoch: number
  targetRootEpoch: number
  purpose: typeof ACCOUNT_MIGRATION_PURPOSE
  sourceManifestDigestHex: string
  entries: MigrationCatalogueEntryV1[]
  digestHex: string
}

export interface LegacyObjectMigrationSource {
  kind: 'legacy-object'
  family: string
  objectId: string
  objectVersion: number
  sourceDigestHex: string
  encryptedOek: string
  payloads: Array<{ slot: string; envelope: EncryptedEnvelope }>
  legacyRelationship?: { mapId: string; sourceId: string; targetId: string; role: string }
}

export interface LegacyAttachmentMigrationSource {
  kind: 'legacy-attachment'
  family: string
  objectId: string
  objectVersion: number
  sourceDigestHex: string
  encryptedFileKey: EncryptedEnvelope
  encryptedFileData: EncryptedEnvelope
  encryptedMetadata?: EncryptedEnvelope | null
}

export interface LegacyMetadataKeyMigrationSource {
  kind: 'legacy-metadata-key'
  family: string
  objectId: string
  objectVersion: number
  sourceDigestHex: string
  encryptedMetadataLookupKey: string
}

export type MigrationCatalogueSource =
  | LegacyObjectMigrationSource
  | LegacyAttachmentMigrationSource
  | LegacyMetadataKeyMigrationSource

export interface StagedMigrationCiphertextV1 {
  v: 1
  algorithm: 'xsalsa20-poly1305'
  slot: string
  envelope: EncryptedEnvelope
}

export interface StagedMigrationObjectV1 {
  v: 1
  family: string
  objectId: string
  objectVersion: number
  sourceDigestHex: string
  wrappedOek: ProtocolEnvelopeV2
  ciphertext: StagedMigrationCiphertextV1[]
  outputDigestHex: string
}

export interface StagedMigrationAttachmentV1 {
  v: 1
  family: string
  objectId: string
  objectVersion: number
  sourceDigestHex: string
  parentFamily: string
  parentObjectId: string
  parentObjectVersion: number
  encryptedFileKey: StagedMigrationCiphertextV1
  encryptedFileData: StagedMigrationCiphertextV1
  encryptedMetadata?: StagedMigrationCiphertextV1 | null
  outputDigestHex: string
}

export interface StagedMigrationRecipientGrantV1 {
  v: 1
  family: string
  objectId: string
  objectVersion: number
  recipientId: string
  recipientKeyId: string
  recipientPublicKeyB64u: string
  grant: SealedGrantV2
  outputDigestHex: string
}

export interface RotatedSharingHierarchyV1 {
  v: 1
  groupId: string
  publicKeyB64u: string
  privateKeyEnvelope: ProtocolEnvelopeV2
  outputDigestHex: string
}

export interface RotatedAccountHierarchyV1 {
  v: 1
  targetRoot: AccountRootHandle
  targetRootEnvelope: ProtocolEnvelopeV2
  sourceManifestDigestHex: string
  catalogueDigestHex: string
  stagingDigestHex: string
  stagedObjects: StagedMigrationObjectV1[]
  stagedLookups?: StagedMigrationLookupV1[]
  stagedAttachments: StagedMigrationAttachmentV1[]
  recipientGrants: StagedMigrationRecipientGrantV1[]
  metadataLookupKeyEnvelope: ProtocolEnvelopeV2 | null
  sharingHierarchy: RotatedSharingHierarchyV1 | null
}

export interface StagedAccountHierarchyV1 {
  v: 1
  targetRootEnvelope: ProtocolEnvelopeV2
  sourceManifestDigestHex: string
  catalogueDigestHex: string
  stagingDigestHex: string
  stagedObjects: StagedMigrationObjectV1[]
  stagedLookups?: StagedMigrationLookupV1[]
  stagedAttachments: StagedMigrationAttachmentV1[]
  recipientGrants: StagedMigrationRecipientGrantV1[]
  metadataLookupKeyEnvelope: ProtocolEnvelopeV2 | null
  sharingHierarchy: RotatedSharingHierarchyV1 | null
}

export interface ReconciledAccountHierarchyV1 {
  v: 1
  targetRoot: AccountRootHandle
  sourceManifestDigestHex: string
  catalogueDigestHex: string
  stagingDigestHex: string
  targetRootEpoch: number
  stagedObjectCount: number
  stagedLookupCount?: number
  stagedAttachmentCount: number
  recipientGrantCount: number
  metadataLookupKeyPresent: boolean
  sharingHierarchyPresent: boolean
}

export interface StagedMigrationLookupV1 {
  family: string
  objectId: string
  objectVersion: number
  lookupHash: string
}

export interface LegacyMigrationKeyHandle {
  readonly isDisposed: boolean
  dispose(): void
}

class LegacyMigrationKey implements LegacyMigrationKeyHandle {
  #key: Uint8Array | null

  constructor(key: Uint8Array) {
    if (key.length !== 32) throw new Error('Legacy migration key must be 32 bytes')
    this.#key = new Uint8Array(key)
  }

  get isDisposed(): boolean { return this.#key === null }
  dispose(): void { this.#key?.fill(0); this.#key = null }
  copy(): Uint8Array {
    if (!this.#key) throw new Error('Legacy migration key has been disposed')
    return new Uint8Array(this.#key)
  }
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
}

function entryKey(entry: Pick<MigrationCatalogueEntryV1, 'family' | 'objectId' | 'objectVersion'>): string {
  return `${entry.family}${ENTRY_SEPARATOR}${entry.objectId}${ENTRY_SEPARATOR}${entry.objectVersion}`
}

function assertSafeInteger(value: number, label: string, minimum = 0): void {
  if (!Number.isSafeInteger(value) || value < minimum) throw new Error(`${label} is invalid`)
}

function assertRecord(value: unknown, label: string): asserts value is Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${label} must be an object`)
  }
}

function assertEncryptedEnvelope(value: EncryptedEnvelope, label: string): void {
  assertRecord(value, label)
  assertExactKeys(value, ['algorithm', 'ciphertext', 'nonce'], label)
  if (value.algorithm !== 'xsalsa20-poly1305'
    || typeof value.ciphertext !== 'string' || typeof value.nonce !== 'string') {
    throw new Error(`${label} is unsupported or malformed`)
  }
}

function assertLookupAdapter(lookup: MigrationLookupAdapter): void {
  assertRecord(lookup, 'Migration lookup adapter')
  switch (lookup.kind) {
    case 'item_label':
      assertExactKeys(lookup, ['kind', 'category'], 'Migration lookup adapter')
      if (lookup.category !== 'map_node' && lookup.category !== 'attachment') {
        throw new Error('Migration lookup category is invalid')
      }
      return
    case 'document_folder_name':
      assertExactKeys(lookup, ['kind', 'mapId', 'parentId'], 'Migration lookup adapter')
      if (!UUID.test(lookup.mapId) || (lookup.parentId !== 'root' && !UUID.test(lookup.parentId))) {
        throw new Error('Migration lookup folder scope is invalid')
      }
      return
    case 'map_tag_name':
      assertExactKeys(lookup, ['kind', 'mapId'], 'Migration lookup adapter')
      if (!UUID.test(lookup.mapId)) throw new Error('Migration lookup map scope is invalid')
      return
    case 'map_view_name':
      assertExactKeys(lookup, ['kind', 'mapId'], 'Migration lookup adapter')
      if (!UUID.test(lookup.mapId)) throw new Error('Migration View lookup scope is invalid')
      return
    case 'map_view_group_name':
      assertExactKeys(lookup, ['kind', 'viewId'], 'Migration lookup adapter')
      if (!UUID.test(lookup.viewId)) throw new Error('Migration Group lookup scope is invalid')
      return
    case 'relationship_role':
      assertExactKeys(lookup, ['kind', 'mapId', 'lowId', 'highId'], 'Migration lookup adapter')
      if (!UUID.test(lookup.mapId) || !UUID.test(lookup.lowId) || !UUID.test(lookup.highId)
        || lookup.lowId >= lookup.highId) {
        throw new Error('Migration lookup relationship scope is invalid')
      }
      return
    case 'relationship_containment':
      assertExactKeys(lookup, ['kind', 'mapId', 'sourceId', 'targetId'], 'Migration lookup adapter')
      if (!UUID.test(lookup.mapId) || !UUID.test(lookup.sourceId) || !UUID.test(lookup.targetId)
        || lookup.sourceId === lookup.targetId) {
        throw new Error('Migration containment scope is invalid')
      }
      return
    default:
      throw new Error('Migration lookup adapter is unsupported')
  }
}

function canonicalLookupAdapter(lookup: MigrationLookupAdapter): readonly unknown[] {
  switch (lookup.kind) {
    case 'item_label': return [lookup.kind, lookup.category]
    case 'document_folder_name': return [lookup.kind, lookup.mapId, lookup.parentId]
    case 'map_tag_name': return [lookup.kind, lookup.mapId]
    case 'map_view_name': return [lookup.kind, lookup.mapId]
    case 'map_view_group_name': return [lookup.kind, lookup.viewId]
    case 'relationship_role': return [lookup.kind, lookup.mapId, lookup.lowId, lookup.highId]
    case 'relationship_containment': return [lookup.kind, lookup.mapId, lookup.sourceId,
      lookup.targetId]
  }
}

function assertAdapter(adapter: MigrationEntryAdapter, schema: MigrationCatalogueV1['schema']): void {
  assertRecord(adapter, 'Migration adapter')
  switch (adapter.kind) {
    case 'legacy-object':
      if (schema === ACCOUNT_MIGRATION_CATALOGUE_SCHEMA) {
        assertExactKeys(adapter, ['kind'], 'Migration adapter')
      } else {
        assertExactKeys(adapter, adapter.lookup === undefined ? ['kind'] : ['kind', 'lookup'],
          'Migration adapter')
        if (adapter.lookup !== undefined) assertLookupAdapter(adapter.lookup)
      }
      return
    case 'legacy-metadata-key':
    case 'retire':
    case 'preserve':
      assertExactKeys(adapter, ['kind'], 'Migration adapter')
      return
    case 'legacy-attachment':
      assertExactKeys(adapter, ['kind', 'parentFamily', 'parentObjectId', 'parentObjectVersion'], 'Migration adapter')
      return
    case 'key-reference':
      assertExactKeys(adapter, ['kind', 'targetFamily', 'targetObjectId', 'targetObjectVersion'], 'Migration adapter')
      return
    case 'recreate-sharing-public':
    case 'rotate-sharing-private':
      assertExactKeys(adapter, ['kind', 'groupId'], 'Migration adapter')
      return
    case 'recipient-grant':
      assertExactKeys(adapter, [
        'kind', 'targetFamily', 'targetObjectId', 'targetObjectVersion',
        'recipientId', 'recipientKeyId', 'recipientPublicKeyB64u',
      ], 'Migration adapter')
      return
    default:
      throw new Error('Migration adapter is unsupported')
  }
}

function canonicalAdapter(adapter: MigrationEntryAdapter, schema: MigrationCatalogueV1['schema']): readonly unknown[] {
  switch (adapter.kind) {
    case 'legacy-object':
      return schema === ACCOUNT_MIGRATION_CATALOGUE_SCHEMA
        ? [adapter.kind] : [adapter.kind, adapter.lookup ? canonicalLookupAdapter(adapter.lookup) : null]
    case 'legacy-metadata-key':
    case 'retire':
    case 'preserve': return [adapter.kind]
    case 'legacy-attachment': return [adapter.kind, adapter.parentFamily, adapter.parentObjectId, adapter.parentObjectVersion]
    case 'key-reference': return [adapter.kind, adapter.targetFamily, adapter.targetObjectId, adapter.targetObjectVersion]
    case 'recreate-sharing-public':
    case 'rotate-sharing-private': return [adapter.kind, adapter.groupId]
    case 'recipient-grant': return [adapter.kind, adapter.targetFamily, adapter.targetObjectId,
      adapter.targetObjectVersion, adapter.recipientId, adapter.recipientKeyId, adapter.recipientPublicKeyB64u]
  }
}

function canonicalCatalogue(catalogue: Omit<MigrationCatalogueV1, 'digestHex'> | MigrationCatalogueV1): readonly unknown[] {
  return [
    catalogue.schema,
    catalogue.deploymentId,
    catalogue.ownerId,
    catalogue.operationId,
    catalogue.sourceRootEpoch,
    catalogue.targetRootEpoch,
    catalogue.purpose,
    catalogue.sourceManifestDigestHex,
    catalogue.entries.map((entry) => [entry.family, entry.objectId, entry.objectVersion,
      entry.disposition, entry.sourceDigestHex, entry.sourceBytes, entry.requiresKey,
      entry.keyPresent, entry.isBlob, entry.blockerCode,
      canonicalAdapter(entry.adapter, catalogue.schema)]),
  ]
}

export async function digestMigrationCatalogue(
  catalogue: Omit<MigrationCatalogueV1, 'digestHex'> | MigrationCatalogueV1,
): Promise<string> {
  return hex(await sha256(canonicalJsonBytes(canonicalCatalogue(catalogue))))
}

function assertEntry(entry: MigrationCatalogueEntryV1, schema: MigrationCatalogueV1['schema']): void {
  assertRecord(entry, 'Migration catalogue entry')
  assertExactKeys(entry, [
    'family', 'objectId', 'objectVersion', 'disposition', 'sourceDigestHex',
    'sourceBytes', 'requiresKey', 'keyPresent', 'isBlob', 'blockerCode', 'adapter',
  ], 'Migration catalogue entry')
  if (!FAMILY.test(entry.family)) throw new Error('Migration entry family is invalid')
  if (typeof entry.objectId !== 'string' || !OBJECT_ID.test(entry.objectId)) {
    throw new Error('Migration entry objectId is invalid')
  }
  assertSafeInteger(entry.objectVersion, 'Migration entry objectVersion', 1)
  if (!['rotate', 'recreate', 'retire', 'preserve'].includes(entry.disposition)) {
    throw new Error('Migration entry disposition is unsupported')
  }
  if (!SHA256_HEX.test(entry.sourceDigestHex)) throw new Error('Migration source digest is invalid')
  assertSafeInteger(entry.sourceBytes, 'Migration sourceBytes')
  if (typeof entry.requiresKey !== 'boolean' || typeof entry.keyPresent !== 'boolean'
    || typeof entry.isBlob !== 'boolean') {
    throw new Error('Migration entry flags are invalid')
  }
  if (entry.blockerCode !== null || (entry.requiresKey && !entry.keyPresent)) {
    throw new Error('Migration catalogue contains a blocked or missing-key entry')
  }
  const adapter = entry.adapter
  assertAdapter(adapter, schema)
  if (schema === ACCOUNT_MIGRATION_CATALOGUE_SCHEMA_V2 && adapter.kind === 'legacy-object') {
    const expected: Record<string, MigrationLookupAdapter['kind']> = {
      content_item: 'item_label',
      content_unmapped_item: 'item_label',
      content_document_folder: 'document_folder_name',
      content_map_tag: 'map_tag_name',
      content_map_view_group: 'map_view_group_name',
    }
    const generic = new Set(['content_annotation', 'content_chat_session', 'content_map_view',
      'content_table_configuration', 'content_unmapped_system_item'])
    const relationship = entry.family === 'content_relationship'
      && (adapter.lookup?.kind === 'relationship_role'
        || adapter.lookup?.kind === 'relationship_containment')
    if ((expected[entry.family] && adapter.lookup?.kind !== expected[entry.family])
      || (entry.family === 'content_relationship' && !relationship)
      || (entry.family === 'content_map_view' && adapter.lookup !== undefined
        && adapter.lookup.kind !== 'map_view_name')
      || (generic.has(entry.family) && entry.family !== 'content_map_view'
        && adapter.lookup !== undefined)
      || (!expected[entry.family] && !generic.has(entry.family)
        && entry.family !== 'content_relationship')) {
      throw new Error('Migration object lookup adapter is unsupported or missing')
    }
  }
  if (adapter.kind === 'legacy-object' && (entry.disposition !== 'rotate' || !entry.requiresKey || entry.isBlob)) {
    throw new Error('Legacy object adapter does not match its manifest entry')
  }
  if (adapter.kind === 'legacy-attachment' && (entry.disposition !== 'rotate' || !entry.requiresKey || !entry.isBlob)) {
    throw new Error('Legacy attachment adapter does not match its manifest entry')
  }
  if (adapter.kind === 'legacy-metadata-key' && (entry.disposition !== 'rotate' || !entry.requiresKey)) {
    throw new Error('Metadata-key adapter does not match its manifest entry')
  }
  if (adapter.kind === 'retire' && entry.disposition !== 'retire') throw new Error('Retire adapter mismatch')
  if (adapter.kind === 'preserve' && entry.disposition !== 'preserve') throw new Error('Preserve adapter mismatch')
  if (adapter.kind === 'recreate-sharing-public' && entry.disposition !== 'recreate') {
    throw new Error('Sharing public-key adapter must recreate authority')
  }
  if (adapter.kind === 'rotate-sharing-private' && entry.disposition !== 'rotate') {
    throw new Error('Sharing private-key adapter must rotate authority')
  }
  if (adapter.kind === 'key-reference' && entry.disposition !== 'rotate') {
    throw new Error('Key reference adapter must rotate authority')
  }
  if (adapter.kind === 'recipient-grant' && entry.disposition !== 'recreate') {
    throw new Error('Recipient-grant adapter must recreate authority')
  }
}

async function validateCatalogue(catalogue: MigrationCatalogueV1): Promise<void> {
  assertRecord(catalogue, 'Account migration catalogue')
  assertExactKeys(catalogue, [
    'schema', 'deploymentId', 'ownerId', 'operationId', 'sourceRootEpoch',
    'targetRootEpoch', 'purpose', 'sourceManifestDigestHex', 'entries', 'digestHex',
  ], 'Account migration catalogue')
  if (!catalogue || (catalogue.schema !== ACCOUNT_MIGRATION_CATALOGUE_SCHEMA
    && catalogue.schema !== ACCOUNT_MIGRATION_CATALOGUE_SCHEMA_V2)) {
    throw new Error('Unsupported account migration catalogue')
  }
  validateAccountContext({ deploymentId: catalogue.deploymentId, ownerId: catalogue.ownerId,
    rootEpoch: catalogue.targetRootEpoch })
  if (!UUID.test(catalogue.operationId)) {
    throw new Error('Migration operationId is invalid')
  }
  assertSafeInteger(catalogue.sourceRootEpoch, 'sourceRootEpoch')
  assertSafeInteger(catalogue.targetRootEpoch, 'targetRootEpoch', 1)
  if (catalogue.targetRootEpoch <= catalogue.sourceRootEpoch) throw new Error('Migration target epoch must advance')
  if (catalogue.purpose !== ACCOUNT_MIGRATION_PURPOSE) throw new Error('Migration purpose is unsupported')
  if (!SHA256_HEX.test(catalogue.sourceManifestDigestHex)) {
    throw new Error('Migration source manifest digest is invalid')
  }
  if (!Array.isArray(catalogue.entries) || catalogue.entries.length < 1 || catalogue.entries.length > 100_000) {
    throw new Error('Migration catalogue size is invalid')
  }
  let previous = ''
  const keys = new Set<string>()
  for (const entry of catalogue.entries) {
    assertEntry(entry, catalogue.schema)
    const key = entryKey(entry)
    if (keys.has(key)) throw new Error('Migration catalogue contains a duplicate entry')
    if (previous && key <= previous) throw new Error('Migration catalogue is not canonically ordered')
    keys.add(key); previous = key
  }
  if (!SHA256_HEX.test(catalogue.digestHex)
    || await digestMigrationCatalogue(catalogue) !== catalogue.digestHex) {
    throw new Error('Migration catalogue digest does not match')
  }
  for (const entry of catalogue.entries) {
    const adapter = entry.adapter
    if ('targetFamily' in adapter) {
      if (!FAMILY.test(adapter.targetFamily) || !OBJECT_ID.test(adapter.targetObjectId)) {
        throw new Error('Migration adapter target is invalid')
      }
      assertSafeInteger(adapter.targetObjectVersion, 'Migration adapter targetObjectVersion', 1)
    }
    if (adapter.kind === 'legacy-attachment') {
      if (!FAMILY.test(adapter.parentFamily) || !OBJECT_ID.test(adapter.parentObjectId)) {
        throw new Error('Migration attachment parent is invalid')
      }
      assertSafeInteger(adapter.parentObjectVersion, 'Migration attachment parentObjectVersion', 1)
    }
    if (adapter.kind === 'recreate-sharing-public' || adapter.kind === 'rotate-sharing-private') {
      if (!UUID.test(adapter.groupId)) throw new Error('Migration sharing groupId is invalid')
    }
    if (adapter.kind === 'recipient-grant') {
      if (!UUID.test(adapter.recipientId) || !UUID.test(adapter.recipientKeyId)) {
        throw new Error('Migration recipient grant identity is invalid')
      }
      decodeBase64Url(adapter.recipientPublicKeyB64u, 32)
    }
    if ('targetFamily' in adapter) {
      const target = `${adapter.targetFamily}${ENTRY_SEPARATOR}${adapter.targetObjectId}${ENTRY_SEPARATOR}${adapter.targetObjectVersion}`
      if (!keys.has(target)) throw new Error('Migration adapter references an absent object')
    }
    if (adapter.kind === 'legacy-attachment') {
      const target = `${adapter.parentFamily}${ENTRY_SEPARATOR}${adapter.parentObjectId}${ENTRY_SEPARATOR}${adapter.parentObjectVersion}`
      if (!keys.has(target)) throw new Error('Migration attachment references an absent parent')
    }
  }
  if (catalogue.schema === ACCOUNT_MIGRATION_CATALOGUE_SCHEMA_V2
    && catalogue.entries.filter((entry) => entry.adapter.kind === 'legacy-metadata-key').length !== 1) {
    throw new Error('Migration lookup authority is missing or duplicated')
  }
  const sharingPublic = catalogue.entries.flatMap((entry) => entry.adapter.kind === 'recreate-sharing-public'
    ? [{ entry, groupId: entry.adapter.groupId }] : [])
  const sharingPrivate = catalogue.entries.flatMap((entry) => entry.adapter.kind === 'rotate-sharing-private'
    ? [{ entry, groupId: entry.adapter.groupId }] : [])
  if (sharingPublic.length !== sharingPrivate.length || sharingPublic.some((entry) =>
    !sharingPrivate.some((candidate) => candidate.groupId === entry.groupId))) {
    throw new Error('Migration sharing hierarchy is incomplete')
  }
  if (sharingPublic.length > 1) throw new Error('Multiple migration sharing hierarchies are unsupported')
}

export async function deriveLegacyMigrationKey(
  password: string,
  salt: Uint8Array,
): Promise<LegacyMigrationKeyHandle> {
  await _sodium.ready
  if (typeof password !== 'string' || password.length < 1) throw new Error('Migration password is required')
  if (!(salt instanceof Uint8Array) || salt.length !== _sodium.crypto_pwhash_SALTBYTES) {
    throw new Error(`Migration salt must be ${_sodium.crypto_pwhash_SALTBYTES} bytes`)
  }
  const passwordBytes = _sodium.from_string(password)
  const key = _sodium.crypto_pwhash(32, passwordBytes, salt,
    _sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE, _sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE,
    _sodium.crypto_pwhash_ALG_DEFAULT)
  try { return new LegacyMigrationKey(key) } finally { key.fill(0); passwordBytes.fill(0) }
}

function copyLegacyKey(handle: LegacyMigrationKeyHandle): Uint8Array {
  if (!(handle instanceof LegacyMigrationKey)) throw new Error('Legacy migration key is not package-owned')
  return handle.copy()
}

async function legacyDecryptBytes(key: Uint8Array, encrypted: string): Promise<Uint8Array> {
  await _sodium.ready
  let combined: Uint8Array
  try { combined = _sodium.from_base64(encrypted) } catch { throw new Error('Legacy envelope is invalid') }
  if (combined.length <= _sodium.crypto_secretbox_NONCEBYTES + _sodium.crypto_secretbox_MACBYTES) {
    throw new Error('Legacy envelope is invalid')
  }
  const nonce = combined.slice(0, _sodium.crypto_secretbox_NONCEBYTES)
  const ciphertext = combined.slice(_sodium.crypto_secretbox_NONCEBYTES)
  const opened = _sodium.crypto_secretbox_open_easy(ciphertext, nonce, key)
  if (!opened) throw new Error('Legacy envelope authentication failed')
  return opened
}

function migrationBinding(catalogue: MigrationCatalogueV1): MigrationBinding {
  return { operationId: catalogue.operationId, sourceRootEpoch: catalogue.sourceRootEpoch,
    targetRootEpoch: catalogue.targetRootEpoch, manifestDigestHex: catalogue.digestHex,
    purpose: catalogue.purpose }
}

async function migrationSecretKey(root: AccountRootHandle, context: ReturnType<typeof createMigrationSecretContext>): Promise<Uint8Array> {
  const rootBytes = copyAccountRoot(root)
  try { return await hkdfSha256(rootBytes, context.bytes(), MIGRATION_SECRET_WRAP_PURPOSE) }
  finally { rootBytes.fill(0) }
}

export async function openMigratedSharingPrivateKeyEnvelope(
  root: AccountRootHandle,
  envelope: ProtocolEnvelopeV2,
  context: ReturnType<typeof createMigrationSecretContext>,
): Promise<RecipientPrivateKeyHandle> {
  if (context.kind !== 'migration-secret') throw new Error('Migration secret context is required')
  if (migrationSecretKind(context) !== 'sharing-private-key') {
    throw new Error('Migration sharing-private-key context is required')
  }
  const key = await migrationSecretKey(root, context)
  let bytes: Uint8Array | undefined
  try {
    bytes = await openProtocolEnvelope(key, envelope, context)
    const publicKey = _sodium.crypto_scalarmult_base(bytes)
    const expectedPublicKey = decodeBase64Url(migrationSecretPublicKey(context), 32)
    try {
      if (!equalBytes(publicKey, expectedPublicKey)) {
        throw new Error('Migrated sharing private key does not match its pinned public key')
      }
    } finally {
      publicKey.fill(0)
      expectedPublicKey.fill(0)
    }
    return new RecipientPrivateKeyHandle(bytes)
  }
  finally { key.fill(0); bytes?.fill(0) }
}

function targetRootContext(catalogue: MigrationCatalogueV1): ReturnType<typeof createMigrationSecretContext> {
  const account = { deploymentId: catalogue.deploymentId, ownerId: catalogue.ownerId,
    rootEpoch: catalogue.targetRootEpoch }
  return createMigrationSecretContext(account, { ...migrationBinding(catalogue),
    secretKind: 'target-root', family: 'account_root', objectId: catalogue.ownerId,
    objectVersion: catalogue.targetRootEpoch })
}

export async function openMigratedAccountRootEnvelope(
  sourceKeyHandle: LegacyMigrationKeyHandle,
  envelope: ProtocolEnvelopeV2,
  catalogue: MigrationCatalogueV1,
): Promise<AccountRootHandle> {
  await validateCatalogue(catalogue)
  const sourceKey = copyLegacyKey(sourceKeyHandle)
  let rootBytes: Uint8Array | undefined
  try {
    rootBytes = await openProtocolEnvelope(sourceKey, envelope, targetRootContext(catalogue))
    return new AccountRootHandle(rootBytes)
  } finally {
    sourceKey.fill(0)
    rootBytes?.fill(0)
  }
}

async function outputDigest(value: readonly unknown[]): Promise<string> {
  return hex(await sha256(canonicalJsonBytes(value)))
}

function canonicalProtocolEnvelope(envelope: ProtocolEnvelopeV2): readonly unknown[] {
  return [envelope.v, envelope.alg, envelope.nonce_b64u, envelope.ciphertext_b64u]
}

function canonicalEncryptedEnvelope(envelope: EncryptedEnvelope): readonly unknown[] {
  return [envelope.algorithm, envelope.nonce, envelope.ciphertext]
}

function canonicalStagedCiphertext(value: StagedMigrationCiphertextV1): readonly unknown[] {
  return [value.v, value.algorithm, value.slot, canonicalEncryptedEnvelope(value.envelope)]
}

function canonicalStagedLookup(value: StagedMigrationLookupV1): readonly unknown[] {
  return [value.family, value.objectId, value.objectVersion, value.lookupHash]
}

function lookupInputFromPayload(adapter: MigrationLookupAdapter, payload: unknown): PrivateLookupInput | null {
  assertRecord(payload, 'Migration lookup payload')
  if (adapter.kind === 'item_label') {
    if (typeof payload.label !== 'string') throw new Error('Migrated item label is missing')
    return { kind: adapter.kind, category: adapter.category, value: payload.label }
  }
  if (adapter.kind === 'document_folder_name') {
    if (typeof payload.name !== 'string') throw new Error('Migrated folder name is missing')
    return { kind: adapter.kind, mapId: adapter.mapId, parentId: adapter.parentId, value: payload.name }
  }
  if (adapter.kind === 'map_tag_name') {
    if (typeof payload.name !== 'string') throw new Error('Migrated tag name is missing')
    return { kind: adapter.kind, mapId: adapter.mapId, value: payload.name }
  }
  if (adapter.kind === 'map_view_name' || adapter.kind === 'map_view_group_name') {
    if (payload.version !== 1 || typeof payload.name !== 'string') {
      throw new Error('Migrated View or Group name is missing')
    }
    return adapter.kind === 'map_view_name'
      ? { kind: adapter.kind, mapId: adapter.mapId, value: payload.name }
      : { kind: adapter.kind, viewId: adapter.viewId, value: payload.name }
  }
  const role = payload.role ?? payload.relationshipType
  const sourceId = payload.sourceId ?? payload.sourceItemId
  const targetId = payload.targetId ?? payload.targetItemId
  if (typeof role !== 'string' || typeof sourceId !== 'string'
    || typeof targetId !== 'string' || payload.mapId !== adapter.mapId
    || (payload.role !== undefined && payload.relationshipType !== undefined
      && payload.role !== payload.relationshipType)
    || (payload.sourceId !== undefined && payload.sourceItemId !== undefined
      && payload.sourceId !== payload.sourceItemId)
    || (payload.targetId !== undefined && payload.targetItemId !== undefined
      && payload.targetId !== payload.targetItemId)) {
    throw new Error('Migrated relationship lookup payload is incomplete')
  }
  if (adapter.kind === 'relationship_containment') {
    if (role !== 'CONTAINS' || sourceId !== adapter.sourceId || targetId !== adapter.targetId) {
      throw new Error('Migrated containment does not match its catalogue')
    }
    return null
  }
  if (role === 'CONTAINS') throw new Error('Containment cannot use a relationship role lookup')
  const forward = sourceId === adapter.lowId && targetId === adapter.highId
  const reverse = sourceId === adapter.highId && targetId === adapter.lowId
  if (!forward && !reverse) throw new Error('Migrated relationship endpoints do not match')
  const symmetricRoles = new Set(['IS_SPOUSE_OR_CIVIL_PARTNER_OF', 'IS_DOMESTIC_PARTNER_OF',
    'IS_FAMILY_RELATED_TO', 'IS_BUSINESS_PARTNER_OF', 'IS_CO_OWNER_WITH'])
  const direction = symmetricRoles.has(role) ? 'symmetric' : forward ? 'forward' : 'reverse'
  if (payload.direction !== undefined && payload.direction !== direction) {
    throw new Error('Migrated relationship direction does not match its endpoints')
  }
  return { kind: adapter.kind, mapId: adapter.mapId, lowId: adapter.lowId,
    highId: adapter.highId, direction: direction as 'forward' | 'reverse' | 'symmetric',
    value: role }
}

async function stagedLookupForObject(
  handle: MetadataLookupKeyHandle,
  entry: MigrationCatalogueEntryV1,
  payload: unknown,
): Promise<StagedMigrationLookupV1 | null> {
  if (entry.adapter.kind !== 'legacy-object' || !entry.adapter.lookup) {
    throw new Error('Migration lookup adapter is missing')
  }
  const input = lookupInputFromPayload(entry.adapter.lookup, payload)
  if (input === null) return null
  const lookupHash = await derivePrivateLookupHash(handle, input)
  if (lookupHash === null) throw new Error('Migration lookup value is empty')
  return { family: entry.family, objectId: entry.objectId,
    objectVersion: entry.objectVersion, lookupHash }
}

function canonicalSealedGrant(value: SealedGrantV2): readonly unknown[] {
  return [value.v, value.alg, value.ciphertext_b64u]
}

function assertStagedCiphertext(
  value: StagedMigrationCiphertextV1,
  label: string,
): void {
  assertRecord(value, label)
  assertExactKeys(value, ['v', 'algorithm', 'slot', 'envelope'], label)
  if (value.v !== 1 || value.algorithm !== 'xsalsa20-poly1305'
    || typeof value.slot !== 'string' || !FAMILY.test(value.slot)) {
    throw new Error(`${label} is unsupported or malformed`)
  }
  assertEncryptedEnvelope(value.envelope, `${label} envelope`)
}

function assertCanonicalOutputOrder(
  previous: string,
  value: Pick<MigrationCatalogueEntryV1, 'family' | 'objectId' | 'objectVersion'>,
  label: string,
): string {
  const key = entryKey(value)
  if (previous && key <= previous) throw new Error(`${label} is duplicated or not canonically ordered`)
  return key
}

export async function reconcileStagedAccountKeyHierarchy(
  sourceKeyHandle: LegacyMigrationKeyHandle,
  catalogue: MigrationCatalogueV1,
  staged: StagedAccountHierarchyV1,
): Promise<ReconciledAccountHierarchyV1> {
  await _sodium.ready
  await validateCatalogue(catalogue)
  const v2 = catalogue.schema === ACCOUNT_MIGRATION_CATALOGUE_SCHEMA_V2
  assertRecord(staged, 'Staged account hierarchy')
  assertExactKeys(staged, [
    'v', 'targetRootEnvelope', 'sourceManifestDigestHex', 'catalogueDigestHex',
    'stagingDigestHex', 'stagedObjects', 'stagedAttachments', 'recipientGrants',
    'metadataLookupKeyEnvelope', 'sharingHierarchy', ...(v2 ? ['stagedLookups'] : []),
  ], 'Staged account hierarchy')
  if (staged.v !== 1
    || staged.sourceManifestDigestHex !== catalogue.sourceManifestDigestHex
    || staged.catalogueDigestHex !== catalogue.digestHex
    || !SHA256_HEX.test(staged.stagingDigestHex)
    || !Array.isArray(staged.stagedObjects)
    || (v2 && !Array.isArray(staged.stagedLookups))
    || !Array.isArray(staged.stagedAttachments)
    || !Array.isArray(staged.recipientGrants)) {
    throw new Error('Staged account hierarchy does not match its catalogue')
  }

  const expectedObjects = catalogue.entries.filter((entry) => entry.adapter.kind === 'legacy-object')
  const expectedLookupObjects = expectedObjects.filter((entry) =>
    entry.adapter.kind === 'legacy-object' && entry.adapter.lookup !== undefined
      && entry.adapter.lookup.kind !== 'relationship_containment')
  const expectedAttachments = catalogue.entries.filter((entry) => entry.adapter.kind === 'legacy-attachment')
  const expectedGrants = catalogue.entries.filter((entry) => entry.adapter.kind === 'recipient-grant')
  const metadataEntries = catalogue.entries.filter((entry) => entry.adapter.kind === 'legacy-metadata-key')
  const sharingPublicEntries = catalogue.entries.filter((entry) => entry.adapter.kind === 'recreate-sharing-public')
  const sharingPrivateEntries = catalogue.entries.filter((entry) => entry.adapter.kind === 'rotate-sharing-private')
  if (staged.stagedObjects.length !== expectedObjects.length
    || (v2 && staged.stagedLookups?.length !== expectedLookupObjects.length)
    || staged.stagedAttachments.length !== expectedAttachments.length
    || staged.recipientGrants.length !== expectedGrants.length
    || (staged.metadataLookupKeyEnvelope !== null) !== (metadataEntries.length === 1)
    || (staged.sharingHierarchy !== null) !== (sharingPublicEntries.length === 1)) {
    throw new Error('Staged account hierarchy is incomplete or contains extras')
  }

  const targetRoot = await openMigratedAccountRootEnvelope(
    sourceKeyHandle,
    staged.targetRootEnvelope,
    catalogue,
  )
  const targetAccount: AccountContext = { deploymentId: catalogue.deploymentId,
    ownerId: catalogue.ownerId, rootEpoch: catalogue.targetRootEpoch }
  const binding = migrationBinding(catalogue)
  const targetOeks = new Map<string, Uint8Array>()
  const expectedLookups: StagedMigrationLookupV1[] = []
  let lookupHandle: MetadataLookupKeyHandle | null = null
  try {
    if (v2) {
      lookupHandle = await openMetadataLookupKey(targetRoot, targetAccount,
        staged.metadataLookupKeyEnvelope!)
    }
    let previous = ''
    for (const value of staged.stagedObjects) {
      assertRecord(value, 'Staged migration object')
      assertExactKeys(value, [
        'v', 'family', 'objectId', 'objectVersion', 'sourceDigestHex',
        'wrappedOek', 'ciphertext', 'outputDigestHex',
      ], 'Staged migration object')
      if (value.v !== 1 || typeof value.family !== 'string' || typeof value.objectId !== 'string'
        || !Number.isSafeInteger(value.objectVersion) || typeof value.sourceDigestHex !== 'string'
        || typeof value.outputDigestHex !== 'string' || !Array.isArray(value.ciphertext)
        || value.ciphertext.length < 1 || value.ciphertext.length > 256) {
        throw new Error('Staged migration object is malformed')
      }
      previous = assertCanonicalOutputOrder(previous, value, 'Staged migration objects')
      const expected = expectedObjects.find((entry) => entryKey(entry) === entryKey(value))
      if (!expected || value.sourceDigestHex !== expected.sourceDigestHex) {
        throw new Error('Staged migration object does not match its catalogue')
      }
      const oek = await openObjectKeyEnvelope(targetRoot, value.wrappedOek,
        createObjectKeyContext(targetAccount, value.objectId))
      try {
        const slots = new Set<string>()
        let lookupPayload: unknown
        for (const cipher of value.ciphertext) {
          assertStagedCiphertext(cipher, 'Staged migration ciphertext')
          if (slots.has(cipher.slot)) throw new Error('Staged migration ciphertext slot is duplicated')
          slots.add(cipher.slot)
          const plaintext = await decryptData(cipher.envelope, oek)
          if (cipher.slot === 'encrypted_data') lookupPayload = plaintext
        }
        if (v2 && expected.adapter.kind === 'legacy-object' && expected.adapter.lookup) {
          if (lookupPayload === undefined || !lookupHandle) {
            throw new Error('Staged migration lookup source is missing')
          }
          const lookup = await stagedLookupForObject(lookupHandle, expected, lookupPayload)
          if (lookup) expectedLookups.push(lookup)
        }
        const digest = await outputDigest([1, catalogue.digestHex, value.family, value.objectId,
          value.objectVersion, value.sourceDigestHex, canonicalProtocolEnvelope(value.wrappedOek),
          value.ciphertext.map(canonicalStagedCiphertext)])
        if (value.outputDigestHex !== digest) throw new Error('Staged migration object digest does not match')
        targetOeks.set(entryKey(value), new Uint8Array(oek))
      } finally { oek.fill(0) }
    }

    if (v2) {
      for (let index = 0; index < expectedLookups.length; index++) {
        const value = staged.stagedLookups![index]
        assertRecord(value, 'Staged migration lookup')
        assertExactKeys(value, ['family', 'objectId', 'objectVersion', 'lookupHash'],
          'Staged migration lookup')
        const expected = expectedLookups[index]
        if (value.family !== expected.family || value.objectId !== expected.objectId
          || value.objectVersion !== expected.objectVersion
          || typeof value.lookupHash !== 'string' || !SHA256_HEX.test(value.lookupHash)
          || value.lookupHash !== expected.lookupHash) {
          throw new Error('Staged migration lookup does not match its encrypted source')
        }
      }
    }

    previous = ''
    for (const value of staged.stagedAttachments) {
      assertRecord(value, 'Staged migration attachment')
      assertExactKeys(value, [
        'v', 'family', 'objectId', 'objectVersion', 'sourceDigestHex', 'parentFamily',
        'parentObjectId', 'parentObjectVersion', 'encryptedFileKey', 'encryptedFileData',
        ...(v2 ? ['encryptedMetadata'] : []),
        'outputDigestHex',
      ], 'Staged migration attachment')
      if (value.v !== 1 || typeof value.family !== 'string' || typeof value.objectId !== 'string'
        || !Number.isSafeInteger(value.objectVersion) || typeof value.sourceDigestHex !== 'string'
        || typeof value.parentFamily !== 'string' || typeof value.parentObjectId !== 'string'
        || !Number.isSafeInteger(value.parentObjectVersion) || typeof value.outputDigestHex !== 'string') {
        throw new Error('Staged migration attachment is malformed')
      }
      previous = assertCanonicalOutputOrder(previous, value, 'Staged migration attachments')
      const expected = expectedAttachments.find((entry) => entryKey(entry) === entryKey(value))
      if (!expected || expected.adapter.kind !== 'legacy-attachment'
        || value.sourceDigestHex !== expected.sourceDigestHex
        || value.parentFamily !== expected.adapter.parentFamily
        || value.parentObjectId !== expected.adapter.parentObjectId
        || value.parentObjectVersion !== expected.adapter.parentObjectVersion) {
        throw new Error('Staged migration attachment does not match its catalogue')
      }
      assertStagedCiphertext(value.encryptedFileKey, 'Staged migration file-key ciphertext')
      assertStagedCiphertext(value.encryptedFileData, 'Staged migration file-data ciphertext')
      if (v2 && value.encryptedMetadata !== null) {
        assertStagedCiphertext(value.encryptedMetadata!, 'Staged migration metadata ciphertext')
        if (value.encryptedMetadata?.slot !== 'encrypted_data') {
          throw new Error('Staged migration metadata slot is invalid')
        }
      }
      if (value.encryptedFileKey.slot !== 'encrypted_file_key'
        || value.encryptedFileData.slot !== 'encrypted_file_data') {
        throw new Error('Staged migration attachment slots are invalid')
      }
      const parentKey = `${value.parentFamily}${ENTRY_SEPARATOR}${value.parentObjectId}${ENTRY_SEPARATOR}${value.parentObjectVersion}`
      const parentOek = targetOeks.get(parentKey)
      if (!parentOek) throw new Error('Staged migration attachment parent key is unavailable')
      if (v2 && value.encryptedMetadata) await decryptData(value.encryptedMetadata.envelope, parentOek)
      const wrapped = await decryptData(value.encryptedFileKey.envelope, parentOek) as { dek?: unknown }
      if (!wrapped || typeof wrapped !== 'object' || Array.isArray(wrapped)
        || Object.keys(wrapped).length !== 1 || !Array.isArray(wrapped.dek) || wrapped.dek.length !== 32
        || wrapped.dek.some((item) => !Number.isInteger(item) || item < 0 || item > 255)) {
        throw new Error('Staged migration attachment key payload is invalid')
      }
      const dek = Uint8Array.from(wrapped.dek)
      try { await decryptData(value.encryptedFileData.envelope, dek) } finally { dek.fill(0) }
      const digest = await outputDigest([1, catalogue.digestHex, value.family, value.objectId,
        value.objectVersion, value.sourceDigestHex, value.parentFamily, value.parentObjectId,
        value.parentObjectVersion, canonicalStagedCiphertext(value.encryptedFileKey),
        canonicalStagedCiphertext(value.encryptedFileData),
        ...(v2 ? [value.encryptedMetadata ? canonicalStagedCiphertext(value.encryptedMetadata) : null] : [])])
      if (value.outputDigestHex !== digest) throw new Error('Staged migration attachment digest does not match')
    }

    if (staged.metadataLookupKeyEnvelope && !v2) {
      const entry = metadataEntries[0]
      const context = createMigrationSecretContext(targetAccount, { ...binding,
        secretKind: 'metadata-lookup-key', family: entry.family,
        objectId: entry.objectId, objectVersion: entry.objectVersion })
      const key = await migrationSecretKey(targetRoot, context)
      let metadataKey: Uint8Array | undefined
      try {
        metadataKey = await openProtocolEnvelope(key, staged.metadataLookupKeyEnvelope, context)
        if (metadataKey.length !== 32) throw new Error('Staged metadata lookup key has invalid length')
      } finally { key.fill(0); metadataKey?.fill(0) }
    }

    if (staged.sharingHierarchy) {
      const value = staged.sharingHierarchy
      assertRecord(value, 'Staged sharing hierarchy')
      assertExactKeys(value, [
        'v', 'groupId', 'publicKeyB64u', 'privateKeyEnvelope', 'outputDigestHex',
      ], 'Staged sharing hierarchy')
      const publicEntry = sharingPublicEntries[0]
      const privateEntry = sharingPrivateEntries[0]
      if (value.v !== 1 || publicEntry.adapter.kind !== 'recreate-sharing-public'
        || privateEntry.adapter.kind !== 'rotate-sharing-private'
        || value.groupId !== publicEntry.adapter.groupId
        || value.groupId !== privateEntry.adapter.groupId
        || typeof value.publicKeyB64u !== 'string' || typeof value.outputDigestHex !== 'string') {
        throw new Error('Staged sharing hierarchy does not match its catalogue')
      }
      decodeBase64Url(value.publicKeyB64u, 32)
      const digest = await outputDigest([1, catalogue.digestHex, value.groupId,
        value.publicKeyB64u, canonicalProtocolEnvelope(value.privateKeyEnvelope)])
      if (value.outputDigestHex !== digest) throw new Error('Staged sharing hierarchy digest does not match')
      const context = createMigrationSecretContext(targetAccount, { ...binding,
        secretKind: 'sharing-private-key', family: privateEntry.family,
        objectId: privateEntry.objectId, objectVersion: privateEntry.objectVersion,
        publicKeyB64u: value.publicKeyB64u })
      const privateKey = await openMigratedSharingPrivateKeyEnvelope(
        targetRoot,
        value.privateKeyEnvelope,
        context,
      )
      privateKey.dispose()
    }

    const unusedGrantEntries = new Set(expectedGrants)
    for (const value of staged.recipientGrants) {
      assertRecord(value, 'Staged migration recipient grant')
      assertExactKeys(value, [
        'v', 'family', 'objectId', 'objectVersion', 'recipientId', 'recipientKeyId',
        'recipientPublicKeyB64u', 'grant', 'outputDigestHex',
      ], 'Staged migration recipient grant')
      if (value.v !== 1 || typeof value.family !== 'string' || typeof value.objectId !== 'string'
        || !Number.isSafeInteger(value.objectVersion) || typeof value.recipientId !== 'string'
        || typeof value.recipientKeyId !== 'string' || typeof value.recipientPublicKeyB64u !== 'string'
        || typeof value.outputDigestHex !== 'string') {
        throw new Error('Staged migration recipient grant is malformed')
      }
      assertRecord(value.grant, 'Staged migration sealed grant')
      assertExactKeys(value.grant, ['v', 'alg', 'ciphertext_b64u'], 'Staged migration sealed grant')
      if (value.grant.v !== 2 || value.grant.alg !== SEALED_GRANT_ALGORITHM
        || typeof value.grant.ciphertext_b64u !== 'string') {
        throw new Error('Staged migration sealed grant is unsupported')
      }
      decodeBase64Url(value.recipientPublicKeyB64u, 32)
      const sealed = decodeBase64Url(value.grant.ciphertext_b64u)
      if (sealed.length <= SEALED_BOX_OVERHEAD_BYTES || sealed.length > 65_536) {
        throw new Error('Staged migration sealed grant has invalid length')
      }
      const matches: MigrationCatalogueEntryV1[] = []
      for (const entry of unusedGrantEntries) {
        if (entry.adapter.kind !== 'recipient-grant'
          || entry.adapter.targetFamily !== value.family
          || entry.adapter.targetObjectId !== value.objectId
          || entry.adapter.targetObjectVersion !== value.objectVersion
          || entry.adapter.recipientId !== value.recipientId
          || entry.adapter.recipientKeyId !== value.recipientKeyId
          || entry.adapter.recipientPublicKeyB64u !== value.recipientPublicKeyB64u) continue
        const context = createMigrationRecipientGrantContext(targetAccount, { ...binding,
          family: value.family, objectId: value.objectId, objectVersion: value.objectVersion,
          recipientId: value.recipientId, recipientKeyId: value.recipientKeyId,
          recipientPublicKeyB64u: value.recipientPublicKeyB64u })
        const digest = await outputDigest([1, catalogue.digestHex, entry.family, entry.objectId,
          entry.sourceDigestHex, context.kind, canonicalSealedGrant(value.grant)])
        if (digest === value.outputDigestHex) matches.push(entry)
      }
      if (matches.length !== 1) throw new Error('Staged migration recipient grant does not match its catalogue')
      unusedGrantEntries.delete(matches[0])
    }
    if (unusedGrantEntries.size !== 0) throw new Error('Staged migration recipient grants are incomplete')

    const stagingDigestHex = await outputDigest([1, catalogue.digestHex,
      canonicalProtocolEnvelope(staged.targetRootEnvelope),
      staged.stagedObjects.map((value) => value.outputDigestHex),
      staged.stagedAttachments.map((value) => value.outputDigestHex),
      staged.recipientGrants.map((value) => value.outputDigestHex),
      staged.metadataLookupKeyEnvelope
        ? canonicalProtocolEnvelope(staged.metadataLookupKeyEnvelope) : null,
      staged.sharingHierarchy?.outputDigestHex ?? null,
      ...(v2 ? [staged.stagedLookups!.map(canonicalStagedLookup)] : [])])
    if (stagingDigestHex !== staged.stagingDigestHex) {
      throw new Error('Staged account hierarchy digest does not match')
    }
    return { v: 1, targetRoot, sourceManifestDigestHex: staged.sourceManifestDigestHex,
      catalogueDigestHex: staged.catalogueDigestHex, stagingDigestHex,
      targetRootEpoch: catalogue.targetRootEpoch,
      stagedObjectCount: staged.stagedObjects.length,
      ...(v2 ? { stagedLookupCount: staged.stagedLookups!.length } : {}),
      stagedAttachmentCount: staged.stagedAttachments.length,
      recipientGrantCount: staged.recipientGrants.length,
      metadataLookupKeyPresent: staged.metadataLookupKeyEnvelope !== null,
      sharingHierarchyPresent: staged.sharingHierarchy !== null }
  } catch (error) {
    targetRoot.dispose()
    throw error
  } finally {
    lookupHandle?.dispose()
    for (const key of targetOeks.values()) key.fill(0)
  }
}

function sourceMap(catalogue: MigrationCatalogueV1, sources: MigrationCatalogueSource[]): Map<string, MigrationCatalogueSource> {
  if (!Array.isArray(sources)) throw new Error('Migration sources must be an array')
  const v2 = catalogue.schema === ACCOUNT_MIGRATION_CATALOGUE_SCHEMA_V2
  const result = new Map<string, MigrationCatalogueSource>()
  for (const source of sources) {
    assertRecord(source, 'Migration source')
    const sharedKeys = ['kind', 'family', 'objectId', 'objectVersion', 'sourceDigestHex']
    if (source.kind === 'legacy-object') {
      assertExactKeys(source, [...sharedKeys, 'encryptedOek', 'payloads',
        ...(v2 && source.family === 'content_relationship' ? ['legacyRelationship'] : [])],
      'Migration source')
      if (typeof source.encryptedOek !== 'string' || !Array.isArray(source.payloads)
        || source.payloads.length < 1 || source.payloads.length > 256) {
        throw new Error('Migration object source is malformed')
      }
      for (const payload of source.payloads) {
        assertRecord(payload, 'Migration object payload')
        assertExactKeys(payload, ['slot', 'envelope'], 'Migration object payload')
        assertEncryptedEnvelope(payload.envelope, 'Migration object envelope')
      }
      if (v2 && source.family === 'content_relationship') {
        assertRecord(source.legacyRelationship, 'Migration relationship source')
        assertExactKeys(source.legacyRelationship, ['mapId', 'sourceId', 'targetId', 'role'],
          'Migration relationship source')
        if (!UUID.test(source.legacyRelationship.mapId)
          || !UUID.test(source.legacyRelationship.sourceId)
          || !UUID.test(source.legacyRelationship.targetId)
          || typeof source.legacyRelationship.role !== 'string') {
          throw new Error('Migration relationship source is malformed')
        }
      }
    } else if (source.kind === 'legacy-attachment') {
      assertExactKeys(source, [...sharedKeys, 'encryptedFileKey', 'encryptedFileData',
        ...(v2 ? ['encryptedMetadata'] : [])], 'Migration source')
      assertEncryptedEnvelope(source.encryptedFileKey, 'Migration attachment key envelope')
      assertEncryptedEnvelope(source.encryptedFileData, 'Migration attachment data envelope')
      if (v2 && source.encryptedMetadata !== null) {
        assertEncryptedEnvelope(source.encryptedMetadata!, 'Migration attachment metadata envelope')
      }
    } else if (source.kind === 'legacy-metadata-key') {
      assertExactKeys(source, [...sharedKeys, 'encryptedMetadataLookupKey'], 'Migration source')
      if (typeof source.encryptedMetadataLookupKey !== 'string') {
        throw new Error('Migration metadata-key source is malformed')
      }
    } else {
      throw new Error('Migration source adapter is unsupported')
    }
    const key = entryKey(source)
    if (result.has(key)) throw new Error('Migration sources contain a duplicate entry')
    const entry = catalogue.entries.find((candidate) => entryKey(candidate) === key)
    if (!entry || entry.adapter.kind !== source.kind || entry.sourceDigestHex !== source.sourceDigestHex) {
      throw new Error('Migration source does not match the immutable catalogue')
    }
    result.set(key, source)
  }
  const required = catalogue.entries.filter((entry) =>
    ['legacy-object', 'legacy-attachment', 'legacy-metadata-key'].includes(entry.adapter.kind))
  if (result.size !== required.length || required.some((entry) => !result.has(entryKey(entry)))) {
    throw new Error('Migration sources are incomplete or contain extras')
  }
  return result
}

export async function rotateAccountKeyHierarchy(
  sourceKeyHandle: LegacyMigrationKeyHandle,
  catalogue: MigrationCatalogueV1,
  sources: MigrationCatalogueSource[],
): Promise<RotatedAccountHierarchyV1> {
  await _sodium.ready
  await validateCatalogue(catalogue)
  const v2 = catalogue.schema === ACCOUNT_MIGRATION_CATALOGUE_SCHEMA_V2
  const sourcesByEntry = sourceMap(catalogue, sources)
  const sourceKey = copyLegacyKey(sourceKeyHandle)
  const targetRoot = await createAccountRoot()
  const targetAccount: AccountContext = { deploymentId: catalogue.deploymentId,
    ownerId: catalogue.ownerId, rootEpoch: catalogue.targetRootEpoch }
  const binding = migrationBinding(catalogue)
  const targetOeks = new Map<string, Uint8Array>()
  const stagedObjects: StagedMigrationObjectV1[] = []
  const stagedLookups: StagedMigrationLookupV1[] = []
  const stagedAttachments: StagedMigrationAttachmentV1[] = []
  const recipientGrants: StagedMigrationRecipientGrantV1[] = []
  let metadataLookupKeyEnvelope: ProtocolEnvelopeV2 | null = null
  let lookupHandle: MetadataLookupKeyHandle | null = null
  let sharingHierarchy: RotatedSharingHierarchyV1 | null = null
  try {
    const metadataEntry = catalogue.entries.find((entry) => entry.adapter.kind === 'legacy-metadata-key')
    if (v2) {
      const source = sourcesByEntry.get(entryKey(metadataEntry!)) as LegacyMetadataKeyMigrationSource
      const oldMetadataKey = await legacyDecryptBytes(sourceKey, source.encryptedMetadataLookupKey)
      try {
        if (oldMetadataKey.length !== 32) throw new Error('Legacy metadata lookup key has invalid length')
      } finally { oldMetadataKey.fill(0) }
      metadataLookupKeyEnvelope = await createMetadataLookupKeyEnvelope(targetRoot, targetAccount)
      lookupHandle = await openMetadataLookupKey(targetRoot, targetAccount, metadataLookupKeyEnvelope)
    }
    for (const entry of catalogue.entries) {
      if (entry.adapter.kind !== 'legacy-object') continue
      const source = sourcesByEntry.get(entryKey(entry)) as LegacyObjectMigrationSource
      const oldOek = await legacyDecryptBytes(sourceKey, source.encryptedOek)
      const newOek = _sodium.randombytes_buf(32)
      try {
        if (oldOek.length !== 32) throw new Error('Legacy object key has invalid length')
        const slots = new Set<string>()
        const ciphertext: StagedMigrationCiphertextV1[] = []
        let lookupPayload: unknown
        for (const payload of source.payloads) {
          if (!/^[a-z][a-z0-9_]{0,63}$/.test(payload.slot) || slots.has(payload.slot)) {
            throw new Error('Migration payload slot is invalid or duplicated')
          }
          slots.add(payload.slot)
          const plaintext = await decryptData(payload.envelope, oldOek)
          if (payload.slot === 'encrypted_data') lookupPayload = plaintext
          ciphertext.push({ v: 1, algorithm: 'xsalsa20-poly1305', slot: payload.slot,
            envelope: await encryptData(plaintext, newOek) })
        }
        if (ciphertext.length < 1) throw new Error('Migration object has no ciphertext payload')
        if (v2 && entry.family === 'content_relationship') {
          assertRecord(lookupPayload, 'Migration relationship payload')
          const publicRelationship = source.legacyRelationship!
          if ((lookupPayload.role ?? lookupPayload.relationshipType) !== publicRelationship.role
            || (lookupPayload.sourceId ?? lookupPayload.sourceItemId) !== publicRelationship.sourceId
            || (lookupPayload.targetId ?? lookupPayload.targetItemId) !== publicRelationship.targetId
            || lookupPayload.mapId !== publicRelationship.mapId) {
            throw new Error('Migrated relationship differs from its retained public row')
          }
        }
        if (v2 && entry.adapter.lookup) {
          if (lookupPayload === undefined || !lookupHandle) {
            throw new Error('Migration lookup source is missing')
          }
          const lookup = await stagedLookupForObject(lookupHandle, entry, lookupPayload)
          if (lookup) stagedLookups.push(lookup)
        }
        const wrappedOek = await wrapObjectKey(targetRoot, newOek,
          createObjectKeyContext(targetAccount, entry.objectId))
        const outputDigestHex = await outputDigest([1, catalogue.digestHex, entry.family, entry.objectId,
          entry.objectVersion, entry.sourceDigestHex, canonicalProtocolEnvelope(wrappedOek),
          ciphertext.map(canonicalStagedCiphertext)])
        stagedObjects.push({ v: 1, family: entry.family, objectId: entry.objectId,
          objectVersion: entry.objectVersion, sourceDigestHex: entry.sourceDigestHex,
          wrappedOek, ciphertext, outputDigestHex })
        targetOeks.set(entryKey(entry), new Uint8Array(newOek))
      } finally { oldOek.fill(0); newOek.fill(0) }
    }

    for (const entry of catalogue.entries) {
      if (entry.adapter.kind !== 'legacy-attachment') continue
      const source = sourcesByEntry.get(entryKey(entry)) as LegacyAttachmentMigrationSource
      const parentKey = `${entry.adapter.parentFamily}${ENTRY_SEPARATOR}${entry.adapter.parentObjectId}${ENTRY_SEPARATOR}${entry.adapter.parentObjectVersion}`
      const parentOek = targetOeks.get(parentKey)
      if (!parentOek) throw new Error('Migration attachment parent key is unavailable')
      const parentEntry = catalogue.entries.find((candidate) => entryKey(candidate) === parentKey)!
      const parentSource = sourcesByEntry.get(parentKey) as LegacyObjectMigrationSource
      const oldParentOek = await legacyDecryptBytes(sourceKey, parentSource.encryptedOek)
      const newDek = _sodium.randombytes_buf(32)
      try {
        const wrapped = await decryptData(source.encryptedFileKey, oldParentOek) as { dek?: unknown }
        if (!wrapped || !Array.isArray(wrapped.dek) || wrapped.dek.length !== 32
          || wrapped.dek.some((value) => !Number.isInteger(value) || value < 0 || value > 255)) {
          throw new Error('Legacy attachment key payload is invalid')
        }
        const oldDek = Uint8Array.from(wrapped.dek)
        try {
          const plaintext = await decryptData(source.encryptedFileData, oldDek)
          const encryptedFileKey: StagedMigrationCiphertextV1 = { v: 1,
            algorithm: 'xsalsa20-poly1305', slot: 'encrypted_file_key',
            envelope: await encryptData({ dek: Array.from(newDek) }, parentOek) }
          const encryptedFileData: StagedMigrationCiphertextV1 = { v: 1,
            algorithm: 'xsalsa20-poly1305', slot: 'encrypted_file_data',
            envelope: await encryptData(plaintext, newDek) }
          const encryptedMetadata: StagedMigrationCiphertextV1 | null = v2 && source.encryptedMetadata
            ? { v: 1, algorithm: 'xsalsa20-poly1305', slot: 'encrypted_data',
              envelope: await encryptData(await decryptData(source.encryptedMetadata, oldParentOek), parentOek) }
            : null
          const outputDigestHex = await outputDigest([1, catalogue.digestHex, entry.family,
            entry.objectId, entry.objectVersion, entry.sourceDigestHex, parentEntry.family,
            parentEntry.objectId, parentEntry.objectVersion,
            canonicalStagedCiphertext(encryptedFileKey),
            canonicalStagedCiphertext(encryptedFileData),
            ...(v2 ? [encryptedMetadata ? canonicalStagedCiphertext(encryptedMetadata) : null] : [])])
          stagedAttachments.push({ v: 1, family: entry.family, objectId: entry.objectId,
            objectVersion: entry.objectVersion, sourceDigestHex: entry.sourceDigestHex,
            parentFamily: parentEntry.family, parentObjectId: parentEntry.objectId,
            parentObjectVersion: parentEntry.objectVersion, encryptedFileKey,
            encryptedFileData, ...(v2 ? { encryptedMetadata } : {}), outputDigestHex })
        } finally { oldDek.fill(0) }
      } finally { oldParentOek.fill(0); newDek.fill(0) }
    }

    if (metadataEntry && !v2) {
      if (catalogue.entries.filter((entry) => entry.adapter.kind === 'legacy-metadata-key').length !== 1) {
        throw new Error('Multiple metadata lookup keys are unsupported')
      }
      const source = sourcesByEntry.get(entryKey(metadataEntry)) as LegacyMetadataKeyMigrationSource
      const oldMetadataKey = await legacyDecryptBytes(sourceKey, source.encryptedMetadataLookupKey)
      const newMetadataKey = _sodium.randombytes_buf(32)
      const context = createMigrationSecretContext(targetAccount, { ...binding,
        secretKind: 'metadata-lookup-key', family: metadataEntry.family,
        objectId: metadataEntry.objectId, objectVersion: metadataEntry.objectVersion })
      const wrapKey = await migrationSecretKey(targetRoot, context)
      try {
        if (oldMetadataKey.length !== 32) throw new Error('Legacy metadata lookup key has invalid length')
        metadataLookupKeyEnvelope = await sealProtocolEnvelope(wrapKey, newMetadataKey, context)
      } finally { oldMetadataKey.fill(0); newMetadataKey.fill(0); wrapKey.fill(0) }
    }

    const sharingPublic = catalogue.entries.find((entry) => entry.adapter.kind === 'recreate-sharing-public')
    const sharingPrivate = catalogue.entries.find((entry) => entry.adapter.kind === 'rotate-sharing-private')
    if (sharingPublic && sharingPrivate
      && sharingPublic.adapter.kind === 'recreate-sharing-public'
      && sharingPrivate.adapter.kind === 'rotate-sharing-private') {
      const keypair = _sodium.crypto_box_keypair()
      const publicKeyB64u = encodeBase64Url(keypair.publicKey)
      const context = createMigrationSecretContext(targetAccount, { ...binding,
        secretKind: 'sharing-private-key', family: sharingPrivate.family,
        objectId: sharingPrivate.objectId, objectVersion: sharingPrivate.objectVersion,
        publicKeyB64u })
      const wrapKey = await migrationSecretKey(targetRoot, context)
      try {
        const privateKeyEnvelope = await sealProtocolEnvelope(wrapKey, keypair.privateKey, context)
        sharingHierarchy = { v: 1, groupId: sharingPublic.adapter.groupId, publicKeyB64u,
          privateKeyEnvelope, outputDigestHex: await outputDigest([1, catalogue.digestHex,
            sharingPublic.adapter.groupId, publicKeyB64u,
            canonicalProtocolEnvelope(privateKeyEnvelope)]) }
      } finally { keypair.privateKey.fill(0); wrapKey.fill(0) }
    }

    for (const entry of catalogue.entries) {
      if (entry.adapter.kind !== 'recipient-grant') continue
      const targetKey = `${entry.adapter.targetFamily}${ENTRY_SEPARATOR}${entry.adapter.targetObjectId}${ENTRY_SEPARATOR}${entry.adapter.targetObjectVersion}`
      const targetOek = targetOeks.get(targetKey)
      if (!targetOek) throw new Error('Migration recipient grant target key is unavailable')
      const context = createMigrationRecipientGrantContext(targetAccount, { ...binding,
        family: entry.adapter.targetFamily, objectId: entry.adapter.targetObjectId,
        objectVersion: entry.adapter.targetObjectVersion, recipientId: entry.adapter.recipientId,
        recipientKeyId: entry.adapter.recipientKeyId,
        recipientPublicKeyB64u: entry.adapter.recipientPublicKeyB64u })
      const grant = await sealContextBoundGrant(targetOek, entry.adapter.recipientPublicKeyB64u, context)
      recipientGrants.push({ v: 1, family: entry.adapter.targetFamily,
        objectId: entry.adapter.targetObjectId, objectVersion: entry.adapter.targetObjectVersion,
        recipientId: entry.adapter.recipientId, recipientKeyId: entry.adapter.recipientKeyId,
        recipientPublicKeyB64u: entry.adapter.recipientPublicKeyB64u, grant,
        outputDigestHex: await outputDigest([1, catalogue.digestHex, entry.family, entry.objectId,
          entry.sourceDigestHex, context.kind, canonicalSealedGrant(grant)]) })
    }

    const targetRootBytes = copyAccountRoot(targetRoot)
    let targetRootEnvelope: ProtocolEnvelopeV2
    try {
      targetRootEnvelope = await sealProtocolEnvelope(sourceKey, targetRootBytes,
        targetRootContext(catalogue))
    } finally { targetRootBytes.fill(0) }
    const stagingDigestHex = await outputDigest([1, catalogue.digestHex,
      canonicalProtocolEnvelope(targetRootEnvelope),
      stagedObjects.map((value) => value.outputDigestHex),
      stagedAttachments.map((value) => value.outputDigestHex),
      recipientGrants.map((value) => value.outputDigestHex),
      metadataLookupKeyEnvelope ? canonicalProtocolEnvelope(metadataLookupKeyEnvelope) : null,
      sharingHierarchy?.outputDigestHex ?? null,
      ...(v2 ? [stagedLookups.map(canonicalStagedLookup)] : [])])
    return { v: 1, targetRoot, targetRootEnvelope,
      sourceManifestDigestHex: catalogue.sourceManifestDigestHex,
      catalogueDigestHex: catalogue.digestHex, stagingDigestHex,
      stagedObjects, ...(v2 ? { stagedLookups } : {}),
      stagedAttachments, recipientGrants, metadataLookupKeyEnvelope,
      sharingHierarchy }
  } catch (error) {
    targetRoot.dispose()
    throw error
  } finally {
    sourceKey.fill(0)
    lookupHandle?.dispose()
    for (const key of targetOeks.values()) key.fill(0)
  }
}
