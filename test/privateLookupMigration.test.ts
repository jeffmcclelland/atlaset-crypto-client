import _sodium from 'libsodium-wrappers-sumo'
import { describe, expect, it } from 'vitest'
import fixtureData from '../tests/private-lookup-handoff/vectors.json'
import {
  deriveLegacyMigrationKey,
  derivePrivateLookupHash,
  digestMigrationCatalogue,
  openMetadataLookupKey,
  reconcileStagedAccountKeyHierarchy,
  rotateAccountKeyHierarchy,
  type MigrationCatalogueV1,
  type MigrationCatalogueSource,
  type PrivateLookupInput,
} from '../src/index'
import { encryptData } from '../src/dataEncryption'

const fixture: any = fixtureData

async function fourFamilyFixture() {
  await _sodium.ready
  const { password, salt, catalogue: baseCatalogue, sources: baseSources } = fixture.migration
  const baseObject = baseCatalogue.entries.find((entry: { family: string }) => entry.family === 'content_item')
  const baseSource = baseSources.find((source: { family: string }) => source.family === 'content_item')
  const combined = _sodium.from_base64(baseSource.encryptedOek)
  const legacyKey = _sodium.crypto_pwhash(32, _sodium.from_string(password), Uint8Array.from(salt),
    _sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE, _sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE,
    _sodium.crypto_pwhash_ALG_DEFAULT)
  const oldOek = _sodium.crypto_secretbox_open_easy(combined.slice(24), combined.slice(0, 24), legacyKey)
  legacyKey.fill(0)
  if (!oldOek) throw new Error('Synthetic OEK did not open')
  const input = (kind: string): PrivateLookupInput => fixture.cases.find(
    (entry: { input: { kind: string } }) => entry.input.kind === kind,
  ).input
  const item = input('item_label')
  const folder = input('document_folder_name')
  const tag = input('map_tag_name')
  const role = input('relationship_role')
  if (item.kind !== 'item_label' || folder.kind !== 'document_folder_name'
    || tag.kind !== 'map_tag_name' || role.kind !== 'relationship_role') {
    throw new Error('Synthetic lookup kinds are invalid')
  }
  const cases = [
    { family: 'content_document_folder', id: 'abcd0000-0000-4000-8000-000000000010',
      lookup: { kind: folder.kind, mapId: folder.mapId, parentId: folder.parentId },
      payload: { name: folder.value }, input: folder },
    { family: 'content_item', id: baseObject.objectId,
      lookup: { kind: item.kind, category: item.category },
      payload: { label: item.value }, input: item },
    { family: 'content_map_tag', id: 'abcd0000-0000-4000-8000-000000000011',
      lookup: { kind: tag.kind, mapId: tag.mapId },
      payload: { name: tag.value }, input: tag },
    { family: 'content_relationship', id: 'abcd0000-0000-4000-8000-000000000012',
      lookup: { kind: role.kind, mapId: role.mapId, lowId: role.lowId, highId: role.highId },
      payload: { role: role.value, sourceId: role.lowId, targetId: role.highId,
        mapId: role.mapId, direction: 'forward' }, input: role },
  ] as const
  const entries = []
  const sources: MigrationCatalogueSource[] = []
  try {
    for (const [index, itemCase] of cases.entries()) {
      const envelope = await encryptData(itemCase.payload, oldOek)
      const sourceDigestHex = `${index + 1}`.repeat(64)
      entries.push({ ...baseObject, family: itemCase.family, objectId: itemCase.id,
        sourceDigestHex, adapter: { kind: 'legacy-object', lookup: itemCase.lookup } })
      sources.push({ ...baseSource, family: itemCase.family, objectId: itemCase.id,
        sourceDigestHex, payloads: [{ slot: 'encrypted_data', envelope }],
        ...(itemCase.family === 'content_relationship' ? { legacyRelationship: {
          mapId: role.mapId, sourceId: role.lowId, targetId: role.highId, role: role.value,
        } } : {}) })
    }
  } finally { oldOek.fill(0) }
  entries.push(baseCatalogue.entries.find((entry: { family: string }) => entry.family === 'profile_key'))
  sources.push(baseSources.find((source: { family: string }) => source.family === 'profile_key'))
  const catalogue = { ...baseCatalogue, entries } as MigrationCatalogueV1
  catalogue.digestHex = await digestMigrationCatalogue(catalogue)
  return { password, salt: Uint8Array.from(salt), catalogue, sources, cases }
}

describe('migration private lookups', () => {
  it('rotates attachment filename ciphertext with its parent key and rejects tampering', async () => {
    const data = await fourFamilyFixture()
    const item = data.catalogue.entries.find((entry) => entry.family === 'content_item')!
    const itemSource = data.sources.find((source) => source.family === 'content_item') as
      Extract<MigrationCatalogueSource, { kind: 'legacy-object' }>
    const key = _sodium.crypto_pwhash(32, _sodium.from_string(data.password), data.salt,
      _sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE, _sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE,
      _sodium.crypto_pwhash_ALG_DEFAULT)
    const combined = _sodium.from_base64(itemSource.encryptedOek)
    const parentOek = _sodium.crypto_secretbox_open_easy(combined.slice(24), combined.slice(0, 24), key)
    key.fill(0)
    if (!parentOek) throw new Error('Synthetic OEK did not open')
    const oldDek = _sodium.randombytes_buf(32)
    const attachmentId = 'abcd0000-0000-4000-8000-000000000023'
    const sourceDigestHex = 'd'.repeat(64)
    try {
      data.catalogue.entries.push({ ...item, family: 'attachment_blob', objectId: attachmentId,
        sourceDigestHex, isBlob: true, adapter: { kind: 'legacy-attachment',
          parentFamily: item.family, parentObjectId: item.objectId,
          parentObjectVersion: item.objectVersion } })
      data.sources.push({ kind: 'legacy-attachment', family: 'attachment_blob',
        objectId: attachmentId, objectVersion: item.objectVersion, sourceDigestHex,
        encryptedFileKey: await encryptData({ dek: Array.from(oldDek) }, parentOek),
        encryptedFileData: await encryptData({ data: 'file' }, oldDek),
        encryptedMetadata: await encryptData({ filename: 'private.pdf' }, parentOek) })
    } finally { oldDek.fill(0); parentOek.fill(0) }
    data.catalogue.entries.sort((left, right) => left.family.localeCompare(right.family)
      || left.objectId.localeCompare(right.objectId))
    data.catalogue.digestHex = await digestMigrationCatalogue(data.catalogue)
    const source = await deriveLegacyMigrationKey(data.password, data.salt)
    try {
      const rotated = await rotateAccountKeyHierarchy(source, data.catalogue, data.sources)
      expect(rotated.stagedAttachments[0].encryptedMetadata?.slot).toBe('encrypted_data')
      const { targetRoot, ...staged } = rotated
      targetRoot.dispose()
      const reconciled = await reconcileStagedAccountKeyHierarchy(source, data.catalogue, staged)
      reconciled.targetRoot.dispose()
      const tampered = structuredClone(staged)
      tampered.stagedAttachments[0].encryptedMetadata = null
      await expect(reconcileStagedAccountKeyHierarchy(source, data.catalogue, tampered))
        .rejects.toThrow(/attachment digest does not match/u)
    } finally { source.dispose() }
  })

  it('derives role direction from authenticated legacy relationship fields and validates containment', async () => {
    const data = await fourFamilyFixture()
    const original = data.sources.find((source) => source.family === 'content_relationship') as
      Extract<MigrationCatalogueSource, { kind: 'legacy-object' }>
    const relationship = data.catalogue.entries.find((entry) => entry.family === 'content_relationship')!
    const roleInput = data.cases[3].input
    if (roleInput.kind !== 'relationship_role') throw new Error('Expected relationship fixture')
    const key = _sodium.crypto_pwhash(32, _sodium.from_string(data.password), data.salt,
      _sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE, _sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE,
      _sodium.crypto_pwhash_ALG_DEFAULT)
    const combined = _sodium.from_base64(original.encryptedOek)
    const oek = _sodium.crypto_secretbox_open_easy(combined.slice(24), combined.slice(0, 24), key)
    key.fill(0)
    if (!oek) throw new Error('Synthetic OEK did not open')
    try {
      const sourceIndex = data.sources.indexOf(original)
      data.sources[sourceIndex] = { ...original, payloads: [{ slot: 'encrypted_data', envelope:
        await encryptData({ relationshipType: roleInput.value, sourceItemId: roleInput.lowId,
          targetItemId: roleInput.highId, mapId: roleInput.mapId }, oek) }] }
      relationship.adapter = { kind: 'legacy-object', lookup: { kind: 'relationship_role',
        mapId: roleInput.mapId, lowId: roleInput.lowId, highId: roleInput.highId } }
      const containmentId = 'abcd0000-0000-4000-8000-000000000022'
      const sourceDigestHex = 'c'.repeat(64)
      data.catalogue.entries.push({ ...relationship, objectId: containmentId, sourceDigestHex,
        adapter: { kind: 'legacy-object', lookup: { kind: 'relationship_containment',
          mapId: roleInput.mapId, sourceId: roleInput.lowId, targetId: roleInput.highId } } })
      data.sources.push({ ...original, objectId: containmentId, sourceDigestHex,
        legacyRelationship: { mapId: roleInput.mapId, sourceId: roleInput.lowId,
          targetId: roleInput.highId, role: 'CONTAINS' },
        payloads: [{ slot: 'encrypted_data', envelope: await encryptData({
          relationshipType: 'CONTAINS', sourceItemId: roleInput.lowId,
          targetItemId: roleInput.highId, mapId: roleInput.mapId }, oek) }] })
    } finally { oek.fill(0) }
    data.catalogue.entries.sort((left, right) => left.family.localeCompare(right.family)
      || left.objectId.localeCompare(right.objectId))
    data.catalogue.digestHex = await digestMigrationCatalogue(data.catalogue)
    const source = await deriveLegacyMigrationKey(data.password, data.salt)
    try {
      const rotated = await rotateAccountKeyHierarchy(source, data.catalogue, data.sources)
      expect(rotated.stagedObjects).toHaveLength(5)
      expect(rotated.stagedLookups).toHaveLength(4)
      const { targetRoot, ...staged } = rotated
      targetRoot.dispose()
      const reconciled = await reconcileStagedAccountKeyHierarchy(source, data.catalogue, staged)
      expect(reconciled.stagedLookupCount).toBe(4)
      reconciled.targetRoot.dispose()
    } finally { source.dispose() }
  })

  it('rotates a supported encrypted View without inventing a View comparison', async () => {
    const data = await fourFamilyFixture()
    const item = data.catalogue.entries.find((entry) => entry.family === 'content_item')!
    const itemSource = data.sources.find((source) => source.family === 'content_item')!
    const viewId = 'abcd0000-0000-4000-8000-000000000020'
    const sourceDigestHex = 'f'.repeat(64)
    data.catalogue.entries.push({ ...item, family: 'content_map_view', objectId: viewId,
      sourceDigestHex, adapter: { kind: 'legacy-object' } })
    data.catalogue.entries.sort((left, right) => left.family.localeCompare(right.family)
      || left.objectId.localeCompare(right.objectId))
    data.sources.push({ ...itemSource, family: 'content_map_view', objectId: viewId,
      sourceDigestHex })
    data.catalogue.digestHex = await digestMigrationCatalogue(data.catalogue)

    const source = await deriveLegacyMigrationKey(data.password, data.salt)
    const rotated = await rotateAccountKeyHierarchy(source, data.catalogue, data.sources)
    expect(rotated.stagedObjects).toHaveLength(5)
    expect(rotated.stagedLookups).toHaveLength(4)
    const { targetRoot, ...staged } = rotated
    targetRoot.dispose()
    const verified = await reconcileStagedAccountKeyHierarchy(source, data.catalogue, staged)
    expect(verified.stagedObjectCount).toBe(5)
    expect(verified.stagedLookupCount).toBe(4)
    verified.targetRoot.dispose()
    source.dispose()
  })

  it('rotates an encrypted chat session without a lookup and rejects a claimed lookup', async () => {
    const data = await fourFamilyFixture()
    const item = data.catalogue.entries.find((entry) => entry.family === 'content_item')!
    const itemSource = data.sources.find((source) => source.family === 'content_item')!
    const chatId = 'abcd0000-0000-4000-8000-000000000024'
    const sourceDigestHex = 'e'.repeat(64)
    const chatEntry = { ...item, family: 'content_chat_session', objectId: chatId,
      sourceDigestHex, adapter: { kind: 'legacy-object' as const } }
    data.catalogue.entries.push(chatEntry)
    data.catalogue.entries.sort((left, right) => left.family.localeCompare(right.family)
      || left.objectId.localeCompare(right.objectId))
    data.sources.push({ ...itemSource, family: 'content_chat_session', objectId: chatId,
      sourceDigestHex })
    data.catalogue.digestHex = await digestMigrationCatalogue(data.catalogue)

    const source = await deriveLegacyMigrationKey(data.password, data.salt)
    try {
      const rotated = await rotateAccountKeyHierarchy(source, data.catalogue, data.sources)
      expect(rotated.stagedObjects).toHaveLength(5)
      expect(rotated.stagedLookups).toHaveLength(4)
      const { targetRoot, ...staged } = rotated
      targetRoot.dispose()
      const verified = await reconcileStagedAccountKeyHierarchy(source, data.catalogue, staged)
      expect(verified.stagedObjectCount).toBe(5)
      verified.targetRoot.dispose()

      data.catalogue.entries.find((entry) => entry.family === 'content_chat_session')!.adapter =
        { kind: 'legacy-object', lookup: { kind: 'map_view_name', mapId: data.catalogue.ownerId } }
      data.catalogue.digestHex = await digestMigrationCatalogue(data.catalogue)
      await expect(rotateAccountKeyHierarchy(source, data.catalogue, data.sources))
        .rejects.toThrow(/lookup adapter is unsupported or missing/u)
    } finally { source.dispose() }
  })

  it('rotates and cold-reconciles all four supported comparison families', async () => {
    const data = await fourFamilyFixture()
    const source = await deriveLegacyMigrationKey(data.password, data.salt)
    const rotated = await rotateAccountKeyHierarchy(source, data.catalogue, data.sources)
    expect(rotated.stagedLookups).toHaveLength(4)
    const { targetRoot, ...staged } = rotated
    targetRoot.dispose()
    const reconciled = await reconcileStagedAccountKeyHierarchy(source, data.catalogue, staged)
    expect(reconciled.stagedLookupCount).toBe(4)
    const account = { deploymentId: data.catalogue.deploymentId, ownerId: data.catalogue.ownerId,
      rootEpoch: data.catalogue.targetRootEpoch }
    const key = await openMetadataLookupKey(reconciled.targetRoot, account,
      staged.metadataLookupKeyEnvelope!)
    try {
      for (const [index, itemCase] of data.cases.entries()) {
        expect(await derivePrivateLookupHash(key, itemCase.input)).toBe(
          staged.stagedLookups![index].lookupHash)
      }
    } finally { key.dispose(); reconciled.targetRoot.dispose(); source.dispose() }
  })

  it('rejects a relationship whose authenticated endpoints disagree with its catalogue', async () => {
    const data = await fourFamilyFixture()
    const relationship = data.sources.find((source) => source.family === 'content_relationship')!
    const original = relationship as Extract<MigrationCatalogueSource, { kind: 'legacy-object' }>
    const invalid = structuredClone(original)
    const key = _sodium.crypto_pwhash(32, _sodium.from_string(data.password), data.salt,
      _sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE, _sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE,
      _sodium.crypto_pwhash_ALG_DEFAULT)
    const combined = _sodium.from_base64(original.encryptedOek)
    const oek = _sodium.crypto_secretbox_open_easy(combined.slice(24), combined.slice(0, 24), key)
    key.fill(0)
    if (!oek) throw new Error('Synthetic OEK did not open')
    try {
      invalid.payloads = [{ slot: 'encrypted_data', envelope: await encryptData(
        { role: data.cases[3].input.value, sourceId: data.catalogue.ownerId,
          targetId: data.catalogue.ownerId, mapId: data.cases[3].input.kind === 'relationship_role'
            ? data.cases[3].input.mapId : '', direction: 'forward' }, oek) }]
    } finally { oek.fill(0) }
    const sources = data.sources.map((source) => source === relationship ? invalid : source)
    invalid.legacyRelationship = { mapId: data.cases[3].input.kind === 'relationship_role'
      ? data.cases[3].input.mapId : '', sourceId: data.catalogue.ownerId,
      targetId: data.catalogue.ownerId, role: data.cases[3].input.value }
    const source = await deriveLegacyMigrationKey(data.password, data.salt)
    try {
      await expect(rotateAccountKeyHierarchy(source, data.catalogue, sources))
        .rejects.toThrow(/endpoints do not match/u)
    } finally { source.dispose() }
  })
})
