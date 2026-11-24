import { entropyToMnemonic } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import { accountRootFromBytes } from './accountRoot'
import {
  ACCOUNT_MIGRATION_CATALOGUE_SCHEMA,
  ACCOUNT_MIGRATION_PURPOSE,
  digestMigrationCatalogue,
  type MigrationCatalogueV1,
} from './accountMigration'
import {
  createContactTransferContext,
  createContactRecipientKeyContext,
  createInheritanceGrantContext,
  createInheritanceManifestContext,
  createInheritanceManifestKeyContext,
  createInheritanceRecipientKeyContext,
  createMigrationRecipientGrantContext,
  createMigrationSecretContext,
  createObjectKeyContext,
  createOpaqueCredentialContext,
  createPasswordRootContext,
  createRecoveryProofContext,
  createRecoveryProofKeyContext,
  createWordRootContext,
  type AccountContext,
  type RecoveryProofChallenge,
} from './protocolContext'
import {
  recipientKeypairFromSeed,
  sealContextBoundGrantWithSeed,
} from './inheritanceGrants'
import { opaqueProtocolIdentifiers } from './opaqueClient'
import { sealProtocolEnvelopeWithNonce } from './protocolEnvelope'
import { decodeBase64Url, encodeBase64Url, hkdfSha256, utf8 } from './protocolEncoding'
import {
  CONTACT_TRANSFER_PURPOSE,
  CONTACT_RECIPIENT_KEY_WRAP_PURPOSE,
  INHERITANCE_RECIPIENT_KEY_WRAP_PURPOSE,
  MIGRATION_SECRET_WRAP_PURPOSE,
  OBJECT_KEY_WRAP_PURPOSE,
  OPAQUE_CANDIDATE_PROFILE,
  PASSWORD_ROOT_WRAP_PURPOSE,
  WORD_ROOT_WRAP_PURPOSE,
} from './protocolProfile'
import { createInheritanceManifestProof } from './inheritanceManifestProof'
import { createRecoveryProof, deriveRecoveryProofPublicKey } from './recoveryProof'
import { transferCodeFromSecret } from './transferCode'

function sequence(length: number, offset = 0): Uint8Array {
  return Uint8Array.from({ length }, (_, index) => (index + offset) & 0xff)
}

function digest(byte: number): string {
  return encodeBase64Url(new Uint8Array(32).fill(byte))
}

export async function generateRecoveryV2CandidateVectors() {
  const account: AccountContext = {
    deploymentId: 'atlaset-vector',
    ownerId: '123e4567-e89b-42d3-a456-426614174000',
    rootEpoch: 4,
  }
  const rootBytes = sequence(32, 64)
  const root = accountRootFromBytes(rootBytes)
  const exportKeyBytes = sequence(64)
  const passwordContext = createPasswordRootContext(account, 7)
  const opaqueContext = createOpaqueCredentialContext(account, 7)
  const passwordWrappingKey = await hkdfSha256(
    exportKeyBytes,
    passwordContext.bytes(),
    PASSWORD_ROOT_WRAP_PURPOSE,
  )
  const passwordEnvelope = await sealProtocolEnvelopeWithNonce(
    passwordWrappingKey,
    rootBytes,
    passwordContext,
    sequence(24, 31),
  )
  const objectId = 'a23e4567-e89b-42d3-a456-426614174000'
  const objectOek = sequence(32, 101)
  const objectKeyContext = createObjectKeyContext(account, objectId)
  const objectWrappingKey = await hkdfSha256(
    rootBytes,
    objectKeyContext.bytes(),
    OBJECT_KEY_WRAP_PURPOSE,
  )
  const objectKeyEnvelope = await sealProtocolEnvelopeWithNonce(
    objectWrappingKey,
    objectOek,
    objectKeyContext,
    sequence(24, 103),
  )

  const recoveryEntropy = sequence(16, 11)
  const wordContext = createWordRootContext(account, 3)
  const wordWrappingKey = await hkdfSha256(
    recoveryEntropy,
    wordContext.bytes(),
    WORD_ROOT_WRAP_PURPOSE,
  )
  const recoveryEnvelope = await sealProtocolEnvelopeWithNonce(
    wordWrappingKey,
    rootBytes,
    wordContext,
    sequence(24, 55),
  )
  const phrase = entropyToMnemonic(recoveryEntropy, wordlist)

  const challenge: RecoveryProofChallenge = {
    operationId: '723e4567-e89b-42d3-a456-426614174000',
    nonceB64u: digest(1),
    expiresAt: 2_000_000_000,
    expectedSecurityEpoch: 8,
    expectedRelationshipEpoch: 3,
    newCredentialGeneration: 12,
    newOpaqueRegistrationDigestB64u: digest(2),
    newPasswordEnvelopeDigestB64u: digest(3),
    factorResetPolicy: 'replace-all',
    replacementKeyManifestDigestB64u: digest(4),
  }
  const proof = await createRecoveryProof(root, account, challenge)
  const proofPublicKeyB64u = await deriveRecoveryProofPublicKey(root, account)

  const transferSecret = sequence(16, 91)
  const transferCode = await transferCodeFromSecret(transferSecret)
  const transferContext = createContactTransferContext(account, {
    relationshipId: '323e4567-e89b-42d3-a456-426614174000',
    helperId: '423e4567-e89b-42d3-a456-426614174000',
    helperKeyId: '523e4567-e89b-42d3-a456-426614174000',
    relationshipEpoch: 2,
    requestId: '623e4567-e89b-42d3-a456-426614174000',
    requestEpoch: 1,
    requestingDeviceKeyDigestB64u: digest(8),
    expiresAt: 2_000_000_000,
  })
  const transferKey = await hkdfSha256(
    transferSecret,
    transferContext.bytes(),
    CONTACT_TRANSFER_PURPOSE,
  )
  const transferPayload = utf8('synthetic protected contact packet')
  const transferEnvelope = await sealProtocolEnvelopeWithNonce(
    transferKey,
    transferPayload,
    transferContext,
    sequence(24, 79),
  )

  const inheritanceContext = createInheritanceGrantContext(account, {
    recipientId: '823e4567-e89b-42d3-a456-426614174000',
    recipientKeyId: '923e4567-e89b-42d3-a456-426614174000',
    objectId,
    objectVersion: 4,
    scopeEpoch: 2,
    grantEpoch: 8,
  })
  const recipient = await recipientKeypairFromSeed(sequence(32, 17))
  const helperAccount: AccountContext = {
    deploymentId: account.deploymentId,
    ownerId: '423e4567-e89b-42d3-a456-426614174000',
    rootEpoch: 6,
  }
  const helperRootBytes = sequence(32, 181)
  const contactRecipientKeyContext = createContactRecipientKeyContext(helperAccount, {
    relationshipId: '323e4567-e89b-42d3-a456-426614174000',
    ownerId: account.ownerId,
    helperId: helperAccount.ownerId,
    helperKeyId: '523e4567-e89b-42d3-a456-426614174000',
    helperPublicKeyB64u: recipient.publicKeyB64u,
    relationshipEpoch: 2,
  })
  const contactRecipientWrappingKey = await hkdfSha256(
    helperRootBytes,
    contactRecipientKeyContext.bytes(),
    CONTACT_RECIPIENT_KEY_WRAP_PURPOSE,
  )
  const recipientPrivateKeyBytes = decodeBase64Url(recipient.privateKeyB64u, 32)
  const contactRecipientKeyEnvelope = await sealProtocolEnvelopeWithNonce(
    contactRecipientWrappingKey,
    recipientPrivateKeyBytes,
    contactRecipientKeyContext,
    sequence(24, 127),
  )
  const contactRecipientWrappingKeyB64u = encodeBase64Url(contactRecipientWrappingKey)
  const inheritanceRecipientAccount: AccountContext = {
    deploymentId: account.deploymentId,
    ownerId: '823e4567-e89b-42d3-a456-426614174000',
    rootEpoch: 7,
  }
  const inheritanceRecipientRootBytes = sequence(32, 211)
  const inheritanceRecipientRoot = accountRootFromBytes(inheritanceRecipientRootBytes)
  const inheritanceRecipient = await recipientKeypairFromSeed(sequence(32, 37))
  const inheritanceRecipientKeyContext = createInheritanceRecipientKeyContext(
    inheritanceRecipientAccount,
    {
      ownerId: account.ownerId,
      recipientId: inheritanceRecipientAccount.ownerId,
      relationshipId: '323e4567-e89b-42d3-a456-426614174000',
      recipientKeyId: '923e4567-e89b-42d3-a456-426614174000',
      recipientPublicKeyB64u: inheritanceRecipient.publicKeyB64u,
      relationshipEpoch: 3,
      purpose: 'inheritance',
    },
  )
  const inheritanceRecipientWrappingKey = await hkdfSha256(
    inheritanceRecipientRootBytes,
    inheritanceRecipientKeyContext.bytes(),
    INHERITANCE_RECIPIENT_KEY_WRAP_PURPOSE,
  )
  const inheritanceRecipientPrivateKeyBytes = decodeBase64Url(
    inheritanceRecipient.privateKeyB64u,
    32,
  )
  const inheritanceRecipientKeyEnvelope = await sealProtocolEnvelopeWithNonce(
    inheritanceRecipientWrappingKey,
    inheritanceRecipientPrivateKeyBytes,
    inheritanceRecipientKeyContext,
    sequence(24, 139),
  )
  const inheritanceRecipientGrant = await sealContextBoundGrantWithSeed(
    objectOek,
    inheritanceRecipient.publicKeyB64u,
    inheritanceContext,
    sequence(32, 73),
  )
  const inheritanceManifestChallenge = {
    manifestDigestB64u: digest(10),
    objectId,
    objectVersion: 4,
    recipientId: inheritanceRecipientAccount.ownerId,
    recipientKeyId: '923e4567-e89b-42d3-a456-426614174000',
    recipientPublicKeyB64u: inheritanceRecipient.publicKeyB64u,
    relationshipId: '323e4567-e89b-42d3-a456-426614174000',
    relationshipEpoch: 3,
    scopeEpoch: 2,
    grantEpoch: 8,
    purpose: 'inheritance' as const,
  }
  const inheritanceManifestProof = await createInheritanceManifestProof(
    root,
    account,
    inheritanceManifestChallenge,
  )
  const sealedGrant = await sealContextBoundGrantWithSeed(
    objectOek,
    recipient.publicKeyB64u,
    inheritanceContext,
    sequence(32, 49),
  )

  const migrationCatalogue = {
    schema: ACCOUNT_MIGRATION_CATALOGUE_SCHEMA,
    deploymentId: account.deploymentId,
    ownerId: account.ownerId,
    operationId: 'b23e4567-e89b-42d3-a456-426614174000',
    sourceRootEpoch: 3,
    targetRootEpoch: account.rootEpoch,
    purpose: ACCOUNT_MIGRATION_PURPOSE,
    entries: [{
      family: 'legacy_system_item',
      objectId: 'c23e4567-e89b-42d3-a456-426614174000',
      objectVersion: 1,
      disposition: 'retire',
      sourceDigestHex: '11'.repeat(32),
      sourceBytes: 64,
      requiresKey: false,
      keyPresent: true,
      isBlob: false,
      blockerCode: null,
      adapter: { kind: 'retire' },
    }],
    sourceManifestDigestHex: 'aa'.repeat(32),
    digestHex: '',
  } satisfies MigrationCatalogueV1
  migrationCatalogue.digestHex = await digestMigrationCatalogue(migrationCatalogue)
  const migrationBinding = {
    operationId: migrationCatalogue.operationId,
    sourceRootEpoch: migrationCatalogue.sourceRootEpoch,
    targetRootEpoch: migrationCatalogue.targetRootEpoch,
    manifestDigestHex: migrationCatalogue.digestHex,
    purpose: ACCOUNT_MIGRATION_PURPOSE,
  } as const
  const migrationMetadataContext = createMigrationSecretContext(account, {
    ...migrationBinding,
    secretKind: 'metadata-lookup-key',
    family: 'profile_key',
    objectId: account.ownerId,
    objectVersion: 1,
  })
  const migrationMetadataWrappingKey = await hkdfSha256(
    rootBytes,
    migrationMetadataContext.bytes(),
    MIGRATION_SECRET_WRAP_PURPOSE,
  )
  const migrationMetadataEnvelope = await sealProtocolEnvelopeWithNonce(
    migrationMetadataWrappingKey,
    sequence(32, 151),
    migrationMetadataContext,
    sequence(24, 173),
  )
  const migrationSharingKeypair = await recipientKeypairFromSeed(sequence(32, 57))
  const migrationSharingContext = createMigrationSecretContext(account, {
    ...migrationBinding,
    secretKind: 'sharing-private-key',
    family: 'sharing_private_key',
    objectId: account.ownerId,
    objectVersion: 1,
    publicKeyB64u: migrationSharingKeypair.publicKeyB64u,
  })
  const migrationSharingWrappingKey = await hkdfSha256(
    rootBytes,
    migrationSharingContext.bytes(),
    MIGRATION_SECRET_WRAP_PURPOSE,
  )
  const migrationSharingPrivateKey = decodeBase64Url(migrationSharingKeypair.privateKeyB64u, 32)
  const migrationSharingEnvelope = await sealProtocolEnvelopeWithNonce(
    migrationSharingWrappingKey,
    migrationSharingPrivateKey,
    migrationSharingContext,
    sequence(24, 197),
  )
  const migrationRecipientContext = createMigrationRecipientGrantContext(account, {
    ...migrationBinding,
    family: 'content_item',
    objectId,
    objectVersion: 4,
    recipientId: inheritanceRecipientAccount.ownerId,
    recipientKeyId: '923e4567-e89b-42d3-a456-426614174000',
    recipientPublicKeyB64u: inheritanceRecipient.publicKeyB64u,
  })
  const migrationRecipientGrant = await sealContextBoundGrantWithSeed(
    objectOek,
    inheritanceRecipient.publicKeyB64u,
    migrationRecipientContext,
    sequence(32, 93),
  )

  const contexts = {
    opaqueCredentialB64u: encodeBase64Url(opaqueContext.bytes()),
    passwordRootB64u: encodeBase64Url(passwordContext.bytes()),
    objectKeyB64u: encodeBase64Url(objectKeyContext.bytes()),
    wordRootB64u: encodeBase64Url(wordContext.bytes()),
    recoveryProofKeyB64u: encodeBase64Url(createRecoveryProofKeyContext(account).bytes()),
    recoveryProofB64u: encodeBase64Url(createRecoveryProofContext(account, challenge).bytes()),
    contactTransferB64u: encodeBase64Url(transferContext.bytes()),
    contactRecipientKeyB64u: encodeBase64Url(contactRecipientKeyContext.bytes()),
    inheritanceRecipientKeyB64u: encodeBase64Url(inheritanceRecipientKeyContext.bytes()),
    inheritanceGrantB64u: encodeBase64Url(inheritanceContext.bytes()),
    inheritanceManifestKeyB64u: encodeBase64Url(createInheritanceManifestKeyContext(account).bytes()),
    inheritanceManifestB64u: encodeBase64Url(
      createInheritanceManifestContext(account, inheritanceManifestChallenge).bytes(),
    ),
    migrationMetadataKeyB64u: encodeBase64Url(migrationMetadataContext.bytes()),
    migrationSharingPrivateKeyB64u: encodeBase64Url(migrationSharingContext.bytes()),
    migrationRecipientGrantB64u: encodeBase64Url(migrationRecipientContext.bytes()),
  }

  root.dispose()
  transferCode.secret.dispose()
  passwordWrappingKey.fill(0)
  wordWrappingKey.fill(0)
  transferKey.fill(0)
  objectWrappingKey.fill(0)
  contactRecipientWrappingKey.fill(0)
  recipientPrivateKeyBytes.fill(0)
  inheritanceRecipientRoot.dispose()
  inheritanceRecipientWrappingKey.fill(0)
  inheritanceRecipientPrivateKeyBytes.fill(0)
  migrationMetadataWrappingKey.fill(0)
  migrationSharingWrappingKey.fill(0)
  migrationSharingPrivateKey.fill(0)

  return {
    schema: 'atlaset-recovery-v2-candidate-v1',
    status: 'candidate-requires-independent-review',
    syntheticPublicInputsOnly: true,
    profile: OPAQUE_CANDIDATE_PROFILE,
    account,
    inputs: {
      rootB64u: encodeBase64Url(rootBytes),
      opaqueExportKeyB64u: encodeBase64Url(exportKeyBytes),
      recoveryEntropyB64u: encodeBase64Url(recoveryEntropy),
      transferSecretB64u: encodeBase64Url(transferSecret),
      transferPayloadB64u: encodeBase64Url(transferPayload),
      objectOekB64u: encodeBase64Url(objectOek),
      helperRootB64u: encodeBase64Url(helperRootBytes),
      recipientPrivateKeyB64u: recipient.privateKeyB64u,
      recipientPublicKeyB64u: recipient.publicKeyB64u,
      inheritanceRecipientRootB64u: encodeBase64Url(inheritanceRecipientRootBytes),
      inheritanceRecipientPrivateKeyB64u: inheritanceRecipient.privateKeyB64u,
      inheritanceRecipientPublicKeyB64u: inheritanceRecipient.publicKeyB64u,
    },
    contexts,
    opaque: {
      identifiers: opaqueProtocolIdentifiers(opaqueContext),
      exportKeyDecodedBytes: 64,
      transportContainsExportKey: false,
    },
    passwordRoot: {
      credentialGeneration: 7,
      wrappingKeyB64u: encodeBase64Url(
        await hkdfSha256(exportKeyBytes, passwordContext.bytes(), PASSWORD_ROOT_WRAP_PURPOSE),
      ),
      envelope: passwordEnvelope,
    },
    objectKey: {
      objectId,
      wrappingKeyB64u: encodeBase64Url(
        await hkdfSha256(rootBytes, objectKeyContext.bytes(), OBJECT_KEY_WRAP_PURPOSE),
      ),
      envelope: objectKeyEnvelope,
    },
    recoveryKit: {
      kitEpoch: 3,
      phrase,
      wrappingKeyB64u: encodeBase64Url(
        await hkdfSha256(recoveryEntropy, wordContext.bytes(), WORD_ROOT_WRAP_PURPOSE),
      ),
      envelope: recoveryEnvelope,
    },
    recoveryProof: { challenge, publicKeyB64u: proofPublicKeyB64u, proof },
    contactTransfer: { code: transferCode.code, envelope: transferEnvelope },
    contactRecipientKey: {
      helperAccount,
      relationshipId: '323e4567-e89b-42d3-a456-426614174000',
      ownerId: account.ownerId,
      helperId: helperAccount.ownerId,
      helperKeyId: '523e4567-e89b-42d3-a456-426614174000',
      helperPublicKeyB64u: recipient.publicKeyB64u,
      relationshipEpoch: 2,
      wrappingKeyB64u: contactRecipientWrappingKeyB64u,
      envelope: contactRecipientKeyEnvelope,
    },
    inheritanceRecipientKey: {
      recipientAccount: inheritanceRecipientAccount,
      ownerId: account.ownerId,
      recipientId: inheritanceRecipientAccount.ownerId,
      relationshipId: '323e4567-e89b-42d3-a456-426614174000',
      recipientKeyId: '923e4567-e89b-42d3-a456-426614174000',
      recipientPublicKeyB64u: inheritanceRecipient.publicKeyB64u,
      relationshipEpoch: 3,
      purpose: 'inheritance',
      envelope: inheritanceRecipientKeyEnvelope,
      grant: inheritanceRecipientGrant,
    },
    inheritanceManifestProof: {
      challenge: inheritanceManifestChallenge,
      publicKeyB64u: inheritanceManifestProof.publicKeyB64u,
      proof: inheritanceManifestProof.proof,
    },
    migration: {
      catalogue: migrationCatalogue,
      binding: migrationBinding,
      metadataLookupKeyEnvelope: migrationMetadataEnvelope,
      sharingHierarchy: {
        publicKeyB64u: migrationSharingKeypair.publicKeyB64u,
        privateKeyEnvelope: migrationSharingEnvelope,
      },
      recipientGrant: {
        recipientId: inheritanceRecipientAccount.ownerId,
        recipientKeyId: '923e4567-e89b-42d3-a456-426614174000',
        recipientPublicKeyB64u: inheritanceRecipient.publicKeyB64u,
        objectId,
        objectVersion: 4,
        sealed: migrationRecipientGrant,
      },
    },
    inheritanceGrant: { context: inheritanceContext.kind, sealed: sealedGrant },
    requiredNegativeCases: [
      'unknown-profile',
      'credential-generation-downgrade',
      'wrong-purpose-context',
      'noncanonical-base64url',
      'malformed-or-extra-envelope-fields',
      'invalid-bip39-checksum',
      'invalid-transfer-checksum-or-padding',
      'recovery-mutation-substitution',
      'recipient-or-grant-context-substitution',
      'contact-recipient-owner-helper-key-epoch-or-purpose-substitution',
      'inheritance-recipient-owner-recipient-key-epoch-or-purpose-substitution',
      'inheritance-manifest-object-recipient-key-scope-grant-relationship-or-root-epoch-substitution',
      'migration-manifest-operation-source-target-family-object-version-or-purpose-substitution',
      'migration-missing-extra-duplicate-stale-or-unsupported-catalogue-entry',
      'migration-raw-root-oek-dek-metadata-key-or-app-local-fallback',
    ],
  } as const
}
