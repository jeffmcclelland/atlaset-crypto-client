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
        direction: 'forward' }, input: role },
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
        sourceDigestHex, payloads: [{ slot: 'encrypted_data', envelope }] })
    }
  } finally { oldOek.fill(0) }
  entries.push(baseCatalogue.entries.find((entry: { family: string }) => entry.family === 'profile_key'))
  sources.push(baseSources.find((source: { family: string }) => source.family === 'profile_key'))
  const catalogue = { ...baseCatalogue, entries } as MigrationCatalogueV1
  catalogue.digestHex = await digestMigrationCatalogue(catalogue)
  return { password, salt: Uint8Array.from(salt), catalogue, sources, cases }
}

describe('migration private lookups', () => {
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
        { role: 'OWNS_LEGAL_TITLE', sourceId: data.catalogue.ownerId,
          targetId: data.catalogue.ownerId, direction: 'forward' }, oek) }]
    } finally { oek.fill(0) }
    const sources = data.sources.map((source) => source === relationship ? invalid : source)
    const source = await deriveLegacyMigrationKey(data.password, data.salt)
    try {
      await expect(rotateAccountKeyHierarchy(source, data.catalogue, sources))
        .rejects.toThrow(/endpoints do not match/u)
    } finally { source.dispose() }
  })
})
