import { describe, expect, it } from 'vitest'
import vectorsJson from '../vectors/recovery-v2-candidate-v1.json'
import {
  createContactTransferContext,
  createContactRecipientKeyContext,
  createInheritanceGrantContext,
  createInheritanceRecipientKeyContext,
  createMigrationRecipientGrantContext,
  createMigrationSecretContext,
  createObjectKeyContext,
  createPasswordRootContext,
  createWordRootContext,
  deriveRecoveryProofPublicKey,
  generateRecoveryV2CandidateVectors,
  importOpaqueExportKey,
  importRecipientPrivateKey,
  openContactTransfer,
  openContactRecipientPrivateKeyEnvelope,
  openInheritanceGrant,
  openInheritanceRecipientPrivateKeyEnvelope,
  openContextBoundGrant,
  openMigratedSharingPrivateKeyEnvelope,
  openObjectKeyEnvelope,
  openPasswordEnvelope,
  openRecoveryKit,
  parseTransferCode,
  verifyRecoveryProof,
  verifyInheritanceManifestProof,
  type ProtocolEnvelopeV2,
  type RecoveryProofV2,
  type SealedGrantV2,
} from '../src/index'
import { decodeBase64Url } from '../src/protocolEncoding'
import { accountRootFromBytes } from '../src/accountRoot'

type CandidateVectors = Awaited<ReturnType<typeof generateRecoveryV2CandidateVectors>>
const vectors = vectorsJson as unknown as CandidateVectors

describe('public M1 candidate vectors', () => {
  it('regenerates byte-for-byte semantic vector content from synthetic inputs', async () => {
    await expect(generateRecoveryV2CandidateVectors()).resolves.toEqual(vectors)
  })

  it('opens the password and word envelopes to the same stable root', async () => {
    const exportKey = importOpaqueExportKey(vectors.inputs.opaqueExportKeyB64u)
    const passwordRoot = await openPasswordEnvelope(
      vectors.passwordRoot.envelope as ProtocolEnvelopeV2,
      exportKey,
      createPasswordRootContext(vectors.account, vectors.passwordRoot.credentialGeneration),
    )
    const wordRoot = await openRecoveryKit(
      vectors.recoveryKit.phrase,
      vectors.recoveryKit.envelope as ProtocolEnvelopeV2,
      createWordRootContext(vectors.account, vectors.recoveryKit.kitEpoch),
    )
    await expect(deriveRecoveryProofPublicKey(passwordRoot, vectors.account)).resolves.toBe(
      vectors.recoveryProof.publicKeyB64u,
    )
    await expect(deriveRecoveryProofPublicKey(wordRoot, vectors.account)).resolves.toBe(
      vectors.recoveryProof.publicKeyB64u,
    )
    await expect(
      openObjectKeyEnvelope(
        passwordRoot,
        vectors.objectKey.envelope as ProtocolEnvelopeV2,
        createObjectKeyContext(vectors.account, vectors.objectKey.objectId),
      ),
    ).resolves.toEqual(decodeBase64Url(vectors.inputs.objectOekB64u))
    exportKey.dispose()
    passwordRoot.dispose()
    wordRoot.dispose()
  })

  it('verifies the proof, contact transfer and deterministic recipient sealed-box vector', async () => {
    await expect(
      verifyRecoveryProof(
        vectors.recoveryProof.publicKeyB64u,
        vectors.account,
        vectors.recoveryProof.challenge,
        vectors.recoveryProof.proof as RecoveryProofV2,
        1_900_000_000,
      ),
    ).resolves.toBe(true)

    const transferSecret = await parseTransferCode(vectors.contactTransfer.code)
    const transferContext = createContactTransferContext(vectors.account, {
      relationshipId: '323e4567-e89b-42d3-a456-426614174000',
      helperId: '423e4567-e89b-42d3-a456-426614174000',
      helperKeyId: '523e4567-e89b-42d3-a456-426614174000',
      relationshipEpoch: 2,
      requestId: '623e4567-e89b-42d3-a456-426614174000',
      requestEpoch: 1,
      requestingDeviceKeyDigestB64u: 'CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg',
      expiresAt: 2_000_000_000,
    })
    const transferPayload = await openContactTransfer(
      vectors.contactTransfer.envelope as ProtocolEnvelopeV2,
      transferSecret,
      transferContext,
    )
    expect(transferPayload).toEqual(decodeBase64Url(vectors.inputs.transferPayloadB64u))

    const recipientPrivateKey = importRecipientPrivateKey(vectors.inputs.recipientPrivateKeyB64u)
    const inheritanceContext = createInheritanceGrantContext(vectors.account, {
      recipientId: '823e4567-e89b-42d3-a456-426614174000',
      recipientKeyId: '923e4567-e89b-42d3-a456-426614174000',
      objectId: 'a23e4567-e89b-42d3-a456-426614174000',
      objectVersion: 4,
      scopeEpoch: 2,
      grantEpoch: 8,
    })
    const oek = await openInheritanceGrant(
      vectors.inheritanceGrant.sealed as SealedGrantV2,
      vectors.inputs.recipientPublicKeyB64u,
      recipientPrivateKey,
      inheritanceContext,
    )
    expect(oek).toEqual(decodeBase64Url(vectors.inputs.objectOekB64u))
    transferSecret.dispose()
    recipientPrivateKey.dispose()
  })

  it('cold-opens the deterministic helper-root-bound recipient private-key envelope', async () => {
    const helperRoot = accountRootFromBytes(decodeBase64Url(vectors.inputs.helperRootB64u))
    const key = vectors.contactRecipientKey
    const context = createContactRecipientKeyContext(key.helperAccount, {
      relationshipId: key.relationshipId,
      ownerId: key.ownerId,
      helperId: key.helperId,
      helperKeyId: key.helperKeyId,
      helperPublicKeyB64u: key.helperPublicKeyB64u,
      relationshipEpoch: key.relationshipEpoch,
    })
    const restored = await openContactRecipientPrivateKeyEnvelope(
      helperRoot,
      key.envelope as ProtocolEnvelopeV2,
      context,
    )
    expect(Object.keys(restored)).toEqual([])
    expect(JSON.stringify(restored)).toBe('{}')
    const inheritanceContext = createInheritanceGrantContext(vectors.account, {
      recipientId: '823e4567-e89b-42d3-a456-426614174000',
      recipientKeyId: '923e4567-e89b-42d3-a456-426614174000',
      objectId: 'a23e4567-e89b-42d3-a456-426614174000',
      objectVersion: 4,
      scopeEpoch: 2,
      grantEpoch: 8,
    })
    await expect(openInheritanceGrant(
      vectors.inheritanceGrant.sealed as SealedGrantV2,
      key.helperPublicKeyB64u,
      restored,
      inheritanceContext,
    )).resolves.toEqual(decodeBase64Url(vectors.inputs.objectOekB64u))
    restored.dispose()
    helperRoot.dispose()
  })

  it('cold-opens and verifies the inheritance-only recipient and manifest vectors', async () => {
    const key = vectors.inheritanceRecipientKey
    const recipientRoot = accountRootFromBytes(
      decodeBase64Url(vectors.inputs.inheritanceRecipientRootB64u),
    )
    const context = createInheritanceRecipientKeyContext(key.recipientAccount, {
      ownerId: key.ownerId,
      recipientId: key.recipientId,
      relationshipId: key.relationshipId,
      recipientKeyId: key.recipientKeyId,
      recipientPublicKeyB64u: key.recipientPublicKeyB64u,
      relationshipEpoch: key.relationshipEpoch,
      purpose: key.purpose,
    })
    const restored = await openInheritanceRecipientPrivateKeyEnvelope(
      recipientRoot,
      key.envelope as ProtocolEnvelopeV2,
      context,
    )
    await expect(openInheritanceGrant(
      key.grant as SealedGrantV2,
      key.recipientPublicKeyB64u,
      restored,
      createInheritanceGrantContext(vectors.account, {
        recipientId: key.recipientId,
        recipientKeyId: key.recipientKeyId,
        objectId: vectors.objectKey.objectId,
        objectVersion: 4,
        scopeEpoch: 2,
        grantEpoch: 8,
      }),
    )).resolves.toEqual(decodeBase64Url(vectors.inputs.objectOekB64u))
    await expect(verifyInheritanceManifestProof(
      vectors.inheritanceManifestProof.publicKeyB64u,
      vectors.account,
      vectors.inheritanceManifestProof.challenge,
      vectors.inheritanceManifestProof.proof,
    )).resolves.toBe(true)
    await expect(verifyInheritanceManifestProof(
      vectors.inheritanceManifestProof.publicKeyB64u,
      vectors.account,
      { ...vectors.inheritanceManifestProof.challenge, grantEpoch: 9 },
      vectors.inheritanceManifestProof.proof,
    )).resolves.toBe(false)

    restored.dispose()
    recipientRoot.dispose()
  })

  it('binds migration-only staged outputs without publishing raw metadata or hierarchy keys', async () => {
    const migration = vectors.migration
    expect('metadataLookupKey' in migration).toBe(false)
    expect('targetRoot' in migration).toBe(false)
    const targetRoot = accountRootFromBytes(decodeBase64Url(vectors.inputs.rootB64u))
    const sharingContext = createMigrationSecretContext(vectors.account, {
      ...migration.binding,
      secretKind: 'sharing-private-key',
      family: 'sharing_private_key',
      objectId: vectors.account.ownerId,
      objectVersion: 1,
      publicKeyB64u: migration.sharingHierarchy.publicKeyB64u,
    })
    const sharingPrivateKey = await openMigratedSharingPrivateKeyEnvelope(
      targetRoot,
      migration.sharingHierarchy.privateKeyEnvelope as ProtocolEnvelopeV2,
      sharingContext,
    )
    expect(Object.keys(sharingPrivateKey)).toEqual([])
    expect(JSON.stringify(sharingPrivateKey)).toBe('{}')

    const recipientPrivateKey = importRecipientPrivateKey(
      vectors.inputs.inheritanceRecipientPrivateKeyB64u,
    )
    const recipientContext = createMigrationRecipientGrantContext(vectors.account, {
      ...migration.binding,
      family: 'content_item',
      objectId: migration.recipientGrant.objectId,
      objectVersion: migration.recipientGrant.objectVersion,
      recipientId: migration.recipientGrant.recipientId,
      recipientKeyId: migration.recipientGrant.recipientKeyId,
      recipientPublicKeyB64u: migration.recipientGrant.recipientPublicKeyB64u,
    })
    await expect(openContextBoundGrant(
      migration.recipientGrant.sealed as SealedGrantV2,
      migration.recipientGrant.recipientPublicKeyB64u,
      recipientPrivateKey,
      recipientContext,
    )).resolves.toEqual(decodeBase64Url(vectors.inputs.objectOekB64u))

    recipientPrivateKey.dispose()
    sharingPrivateKey.dispose()
    targetRoot.dispose()
  })
})
