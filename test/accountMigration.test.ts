import _sodium from 'libsodium-wrappers-sumo'
import { describe, expect, it } from 'vitest'
import {
  ACCOUNT_MIGRATION_CATALOGUE_SCHEMA,
  ACCOUNT_MIGRATION_PURPOSE,
  createMigrationRecipientGrantContext,
  createMigrationSecretContext,
  createObjectKeyContext,
  deriveLegacyMigrationKey,
  digestMigrationCatalogue,
  generateRecipientKeypair,
  openContextBoundGrant,
  openMigratedAccountRootEnvelope,
  openMigratedSharingPrivateKeyEnvelope,
  openObjectKeyEnvelope,
  reconcileStagedAccountKeyHierarchy,
  rotateAccountKeyHierarchy,
  type LegacyMigrationKeyHandle,
  type MigrationCatalogueSource,
  type MigrationCatalogueV1,
  type StagedAccountHierarchyV1,
} from '../src/index'
import { decryptData, encryptData } from '../src/dataEncryption'

const ownerId = '123e4567-e89b-42d3-a456-426614174000'
const operationId = '223e4567-e89b-42d3-a456-426614174000'
const objectId = '323e4567-e89b-42d3-a456-426614174000'
const attachmentId = '423e4567-e89b-42d3-a456-426614174000'
const recipientId = '523e4567-e89b-42d3-a456-426614174000'
const recipientKeyId = '623e4567-e89b-42d3-a456-426614174000'
const sourceDigests = {
  attachment: '11'.repeat(32),
  content: '22'.repeat(32),
  keyVault: '33'.repeat(32),
  retired: '44'.repeat(32),
  recipientGrant: '55'.repeat(32),
  metadata: '66'.repeat(32),
  sharingPrivate: '77'.repeat(32),
  sharingPublic: '88'.repeat(32),
}

function sequence(length: number, offset: number): Uint8Array {
  return Uint8Array.from({ length }, (_, index) => (index + offset) & 0xff)
}

function reorderedJson<T>(value: T): T {
  if (Array.isArray(value)) return value.map(reorderedJson) as T
  if (!value || typeof value !== 'object') return value
  return Object.fromEntries(Object.entries(value as Record<string, unknown>)
    .sort(([left], [right]) => right.localeCompare(left))
    .map(([key, item]) => [key, reorderedJson(item)])) as T
}

function legacyEncryptBytes(key: Uint8Array, plaintext: Uint8Array, nonceOffset: number): string {
  const nonce = sequence(_sodium.crypto_secretbox_NONCEBYTES, nonceOffset)
  const ciphertext = _sodium.crypto_secretbox_easy(plaintext, nonce, key)
  const combined = new Uint8Array(nonce.length + ciphertext.length)
  combined.set(nonce)
  combined.set(ciphertext, nonce.length)
  return _sodium.to_base64(combined)
}

async function fixture(): Promise<{
  catalogue: MigrationCatalogueV1
  sources: MigrationCatalogueSource[]
  sourceKey: LegacyMigrationKeyHandle
  oldContent: { title: string }
  oldFile: { bytes: number[] }
  recipient: Awaited<ReturnType<typeof generateRecipientKeypair>>
}> {
  await _sodium.ready
  const password = 'synthetic retained-account password'
  const salt = sequence(_sodium.crypto_pwhash_SALTBYTES, 7)
  const passwordBytes = _sodium.from_string(password)
  const rawSourceKey = _sodium.crypto_pwhash(
    32,
    passwordBytes,
    salt,
    _sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE,
    _sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE,
    _sodium.crypto_pwhash_ALG_DEFAULT,
  )
  passwordBytes.fill(0)
  const sourceKey = await deriveLegacyMigrationKey(password, salt)
  const oldOek = sequence(32, 41)
  const oldDek = sequence(32, 81)
  const oldMetadataKey = sequence(32, 121)
  const oldContent = { title: 'retained encrypted item' }
  const oldFile = { bytes: [1, 3, 3, 7] }
  const recipient = await generateRecipientKeypair()
  const contentEnvelope = await encryptData(oldContent, oldOek)
  const encryptedFileKey = await encryptData({ dek: Array.from(oldDek) }, oldOek)
  const encryptedFileData = await encryptData(oldFile, oldDek)
  const entries: MigrationCatalogueV1['entries'] = [
    {
      family: 'attachment_blob', objectId: attachmentId, objectVersion: 1,
      disposition: 'rotate', sourceDigestHex: sourceDigests.attachment, sourceBytes: 200,
      requiresKey: true, keyPresent: true, isBlob: true, blockerCode: null,
      adapter: { kind: 'legacy-attachment', parentFamily: 'content_item',
        parentObjectId: objectId, parentObjectVersion: 4 },
    },
    {
      family: 'content_item', objectId, objectVersion: 4,
      disposition: 'rotate', sourceDigestHex: sourceDigests.content, sourceBytes: 100,
      requiresKey: true, keyPresent: true, isBlob: false, blockerCode: null,
      adapter: { kind: 'legacy-object' },
    },
    {
      family: 'key_vault', objectId, objectVersion: 1,
      disposition: 'rotate', sourceDigestHex: sourceDigests.keyVault, sourceBytes: 40,
      requiresKey: true, keyPresent: true, isBlob: false, blockerCode: null,
      adapter: { kind: 'key-reference', targetFamily: 'content_item',
        targetObjectId: objectId, targetObjectVersion: 4 },
    },
    {
      family: 'legacy_system_item', objectId: ownerId, objectVersion: 1,
      disposition: 'retire', sourceDigestHex: sourceDigests.retired, sourceBytes: 12,
      requiresKey: false, keyPresent: true, isBlob: false, blockerCode: null,
      adapter: { kind: 'retire' },
    },
    {
      family: 'outbound_shared_key', objectId: `${objectId}:${recipientId}`, objectVersion: 1,
      disposition: 'recreate', sourceDigestHex: sourceDigests.recipientGrant, sourceBytes: 90,
      requiresKey: true, keyPresent: true, isBlob: false, blockerCode: null,
      adapter: { kind: 'recipient-grant', targetFamily: 'content_item',
        targetObjectId: objectId, targetObjectVersion: 4, recipientId, recipientKeyId,
        recipientPublicKeyB64u: recipient.publicKeyB64u },
    },
    {
      family: 'profile_key', objectId: ownerId, objectVersion: 1,
      disposition: 'rotate', sourceDigestHex: sourceDigests.metadata, sourceBytes: 80,
      requiresKey: true, keyPresent: true, isBlob: false, blockerCode: null,
      adapter: { kind: 'legacy-metadata-key' },
    },
    {
      family: 'sharing_private_key', objectId: ownerId, objectVersion: 1,
      disposition: 'rotate', sourceDigestHex: sourceDigests.sharingPrivate, sourceBytes: 90,
      requiresKey: true, keyPresent: true, isBlob: false, blockerCode: null,
      adapter: { kind: 'rotate-sharing-private', groupId: ownerId },
    },
    {
      family: 'sharing_public_key', objectId: ownerId, objectVersion: 1,
      disposition: 'recreate', sourceDigestHex: sourceDigests.sharingPublic, sourceBytes: 50,
      requiresKey: true, keyPresent: true, isBlob: false, blockerCode: null,
      adapter: { kind: 'recreate-sharing-public', groupId: ownerId },
    },
  ]
  entries.sort((left, right) => {
    const leftKey = `${left.family}\u001f${left.objectId}\u001f${left.objectVersion}`
    const rightKey = `${right.family}\u001f${right.objectId}\u001f${right.objectVersion}`
    return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0
  })
  const catalogue = {
    schema: ACCOUNT_MIGRATION_CATALOGUE_SCHEMA,
    deploymentId: 'atlaset-test',
    ownerId,
    operationId,
    sourceRootEpoch: 0,
    targetRootEpoch: 1,
    purpose: ACCOUNT_MIGRATION_PURPOSE,
    sourceManifestDigestHex: 'aa'.repeat(32),
    entries,
    digestHex: '',
  } satisfies MigrationCatalogueV1
  catalogue.digestHex = await digestMigrationCatalogue(catalogue)
  const sources: MigrationCatalogueSource[] = [
    {
      kind: 'legacy-attachment', family: 'attachment_blob', objectId: attachmentId,
      objectVersion: 1, sourceDigestHex: sourceDigests.attachment,
      encryptedFileKey, encryptedFileData,
    },
    {
      kind: 'legacy-object', family: 'content_item', objectId, objectVersion: 4,
      sourceDigestHex: sourceDigests.content,
      encryptedOek: legacyEncryptBytes(rawSourceKey, oldOek, 3),
      payloads: [{ slot: 'encrypted_data', envelope: contentEnvelope }],
    },
    {
      kind: 'legacy-metadata-key', family: 'profile_key', objectId: ownerId,
      objectVersion: 1, sourceDigestHex: sourceDigests.metadata,
      encryptedMetadataLookupKey: legacyEncryptBytes(rawSourceKey, oldMetadataKey, 17),
    },
  ]
  rawSourceKey.fill(0)
  oldOek.fill(0)
  oldDek.fill(0)
  oldMetadataKey.fill(0)
  return { catalogue, sources, sourceKey, oldContent, oldFile, recipient }
}

describe('account hierarchy migration boundary', () => {
  it('rotates a complete catalogue without exporting raw roots, OEKs, DEKs or metadata keys', async () => {
    const value = await fixture()
    const result = await rotateAccountKeyHierarchy(value.sourceKey, value.catalogue, value.sources)
    expect(result.catalogueDigestHex).toBe(value.catalogue.digestHex)
    expect(result.stagedObjects).toHaveLength(1)
    expect(result.stagedAttachments).toHaveLength(1)
    expect(result.recipientGrants).toHaveLength(1)
    expect(result.metadataLookupKeyEnvelope).not.toBeNull()
    expect(result.sharingHierarchy).not.toBeNull()
    expect(result.targetRootEnvelope.v).toBe(2)
    expect(Object.keys(result.targetRoot)).toEqual([])
    expect(JSON.stringify(result.targetRoot)).toBe('{}')
    expect('metadataLookupKey' in result).toBe(false)

    const stagedObject = result.stagedObjects[0]
    const newOek = await openObjectKeyEnvelope(
      result.targetRoot,
      stagedObject.wrappedOek,
      createObjectKeyContext({ deploymentId: value.catalogue.deploymentId, ownerId,
        rootEpoch: value.catalogue.targetRootEpoch }, objectId),
    )
    const restoredRoot = await openMigratedAccountRootEnvelope(
      value.sourceKey,
      result.targetRootEnvelope,
      value.catalogue,
    )
    const restoredOek = await openObjectKeyEnvelope(
      restoredRoot,
      result.stagedObjects[0].wrappedOek,
      createObjectKeyContext({ deploymentId: value.catalogue.deploymentId, ownerId,
        rootEpoch: value.catalogue.targetRootEpoch }, objectId),
    )
    expect(restoredOek).toEqual(newOek)
    const wrongSourceKey = await deriveLegacyMigrationKey('wrong retained-account password', sequence(16, 7))
    await expect(openMigratedAccountRootEnvelope(
      wrongSourceKey,
      result.targetRootEnvelope,
      value.catalogue,
    )).rejects.toThrow('authentication failed')
    wrongSourceKey.dispose()
    await expect(decryptData(stagedObject.ciphertext[0].envelope, newOek)).resolves.toEqual(value.oldContent)
    const stagedAttachment = result.stagedAttachments[0]
    const wrappedDek = await decryptData(stagedAttachment.encryptedFileKey.envelope, newOek) as { dek: number[] }
    const newDek = Uint8Array.from(wrappedDek.dek)
    await expect(decryptData(stagedAttachment.encryptedFileData.envelope, newDek)).resolves.toEqual(value.oldFile)

    const binding = {
      operationId,
      sourceRootEpoch: value.catalogue.sourceRootEpoch,
      targetRootEpoch: value.catalogue.targetRootEpoch,
      manifestDigestHex: value.catalogue.digestHex,
      purpose: ACCOUNT_MIGRATION_PURPOSE,
    } as const
    const grantContext = createMigrationRecipientGrantContext(
      { deploymentId: value.catalogue.deploymentId, ownerId, rootEpoch: value.catalogue.targetRootEpoch },
      { ...binding, family: 'content_item', objectId, objectVersion: 4, recipientId,
        recipientKeyId, recipientPublicKeyB64u: value.recipient.publicKeyB64u },
    )
    await expect(openContextBoundGrant(
      result.recipientGrants[0].grant,
      value.recipient.publicKeyB64u,
      value.recipient.privateKey,
      grantContext,
    )).resolves.toEqual(newOek)

    const sharing = result.sharingHierarchy!
    const sharingContext = createMigrationSecretContext(
      { deploymentId: value.catalogue.deploymentId, ownerId, rootEpoch: value.catalogue.targetRootEpoch },
      { ...binding, secretKind: 'sharing-private-key', family: 'sharing_private_key',
        objectId: ownerId, objectVersion: 1, publicKeyB64u: sharing.publicKeyB64u },
    )
    const sharingPrivateKey = await openMigratedSharingPrivateKeyEnvelope(
      result.targetRoot,
      sharing.privateKeyEnvelope,
      sharingContext,
    )
    expect(Object.keys(sharingPrivateKey)).toEqual([])
    expect(JSON.stringify(sharingPrivateKey)).toBe('{}')

    newOek.fill(0)
    restoredOek.fill(0)
    newDek.fill(0)
    restoredRoot.dispose()
    sharingPrivateKey.dispose()
    value.recipient.privateKey.dispose()
    result.targetRoot.dispose()
    value.sourceKey.dispose()
  })

  it('cold-reopens and reconciles only a complete exact staged generation', async () => {
    const value = await fixture()
    const rotated = await rotateAccountKeyHierarchy(value.sourceKey, value.catalogue, value.sources)
    const staged = {
      v: 1,
      targetRootEnvelope: rotated.targetRootEnvelope,
      sourceManifestDigestHex: rotated.sourceManifestDigestHex,
      catalogueDigestHex: rotated.catalogueDigestHex,
      stagingDigestHex: rotated.stagingDigestHex,
      stagedObjects: rotated.stagedObjects,
      stagedAttachments: rotated.stagedAttachments,
      recipientGrants: rotated.recipientGrants,
      metadataLookupKeyEnvelope: rotated.metadataLookupKeyEnvelope,
      sharingHierarchy: rotated.sharingHierarchy,
    } satisfies StagedAccountHierarchyV1

    const stored = reorderedJson(staged)
    const reconciled = await reconcileStagedAccountKeyHierarchy(
      value.sourceKey,
      value.catalogue,
      stored,
    )
    expect(reconciled).toMatchObject({
      v: 1,
      sourceManifestDigestHex: value.catalogue.sourceManifestDigestHex,
      catalogueDigestHex: value.catalogue.digestHex,
      stagingDigestHex: rotated.stagingDigestHex,
      targetRootEpoch: value.catalogue.targetRootEpoch,
      stagedObjectCount: 1,
      stagedAttachmentCount: 1,
      recipientGrantCount: 1,
      metadataLookupKeyPresent: true,
      sharingHierarchyPresent: true,
    })
    expect(Object.keys(reconciled.targetRoot)).toEqual([])
    expect(JSON.stringify(reconciled.targetRoot)).toBe('{}')

    await expect(reconcileStagedAccountKeyHierarchy(value.sourceKey, value.catalogue, {
      ...stored,
      stagedObjects: [],
    })).rejects.toThrow('incomplete')
    await expect(reconcileStagedAccountKeyHierarchy(value.sourceKey, value.catalogue, {
      ...stored,
      stagedObjects: [...stored.stagedObjects, stored.stagedObjects[0]],
    })).rejects.toThrow('extras')

    const replacement = await rotateAccountKeyHierarchy(value.sourceKey, value.catalogue, value.sources)
    await expect(reconcileStagedAccountKeyHierarchy(value.sourceKey, value.catalogue, {
      ...stored,
      targetRootEnvelope: replacement.targetRootEnvelope,
    })).rejects.toThrow('authentication failed')

    replacement.targetRoot.dispose()
    reconciled.targetRoot.dispose()
    rotated.targetRoot.dispose()
    value.recipient.privateKey.dispose()
    value.sourceKey.dispose()
  })

  it('rejects incomplete, stale, duplicated and extra-field inputs before returning authority', async () => {
    const value = await fixture()
    await expect(rotateAccountKeyHierarchy(value.sourceKey, value.catalogue, value.sources.slice(1)))
      .rejects.toThrow('incomplete')
    await expect(rotateAccountKeyHierarchy(value.sourceKey, value.catalogue,
      [...value.sources, value.sources[0]])).rejects.toThrow('duplicate')
    await expect(rotateAccountKeyHierarchy(value.sourceKey, value.catalogue,
      value.sources.map((source, index) => index === 0
        ? { ...source, sourceDigestHex: 'ff'.repeat(32) } : source) as MigrationCatalogueSource[]))
      .rejects.toThrow('immutable catalogue')

    const withExtra = structuredClone(value.catalogue) as MigrationCatalogueV1 & { extra?: boolean }
    withExtra.extra = true
    await expect(rotateAccountKeyHierarchy(value.sourceKey, withExtra, value.sources))
      .rejects.toThrow('unsupported or missing fields')

    value.recipient.privateKey.dispose()
    value.sourceKey.dispose()
  })
})
