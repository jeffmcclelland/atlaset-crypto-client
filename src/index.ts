export {
  RECOVERY_PROTOCOL_VERSION,
  OPAQUE_CANDIDATE_PROFILE_ID,
  OPAQUE_CANDIDATE_PROFILE,
} from './protocolProfile'

export {
  ProtocolContext,
  createOpaqueCredentialContext,
  createPasswordRootContext,
  createObjectKeyContext,
  createMetadataLookupKeyContext,
  createContactRecipientKeyContext,
  createInheritanceRecipientKeyContext,
  createWordRootContext,
  createRecoveryProofKeyContext,
  createRecoveryProofContext,
  createContactRootContext,
  createContactTransferContext,
  createInheritanceGrantContext,
  createInheritanceManifestKeyContext,
  createInheritanceManifestContext,
  createMigrationSecretContext,
  createMigrationRecipientGrantContext,
  migrationSecretKind,
  migrationSecretPublicKey,
  type ProtocolContextKind,
  type AccountContext,
  type RecoveryProofChallenge,
  type ContactRootContextInput,
  type ContactRecipientKeyContextInput,
  type InheritanceRecipientKeyContextInput,
  type ContactTransferContextInput,
  type InheritanceGrantContextInput,
  type InheritanceManifestChallenge,
  type MigrationBinding,
  type MigrationSecretContextInput,
  type MigrationRecipientGrantContextInput,
} from './protocolContext'

export {
  AccountRootHandle,
  OpaqueExportKeyHandle,
  TransferSecretHandle,
  RecipientPrivateKeyHandle,
} from './secretHandles'

export {
  opaqueProtocolIdentifiers,
  importOpaqueExportKey,
  startOpaqueRegistration,
  startOpaqueLogin,
  OpaqueRegistrationHandle,
  OpaqueLoginHandle,
  type OpaqueProtocolIdentifiers,
  type OpaqueRegistrationStart,
  type OpaqueRegistrationFinish,
  type OpaqueLoginStart,
  type OpaqueLoginFinish,
} from './opaqueClient'

export {
  PROTOCOL_ENVELOPE_ALGORITHM,
  MAX_PROTOCOL_PLAINTEXT_BYTES,
  sealProtocolEnvelope,
  openProtocolEnvelope,
  digestProtocolEnvelope,
  type ProtocolEnvelopeV2,
} from './protocolEnvelope'

export {
  createAccountRoot,
  createPasswordEnvelope,
  openPasswordEnvelope,
  rewrapAccountRoot,
} from './accountRoot'

export { wrapObjectKey, openObjectKeyEnvelope } from './objectKeys'
export {
  createMetadataLookupKeyEnvelope,
  openMetadataLookupKey,
  derivePrivateLookupHash,
  type MetadataLookupKeyHandle,
  type PrivateLookupInput,
} from './metadataLookup'

export {
  ACCOUNT_MIGRATION_CATALOGUE_SCHEMA,
  ACCOUNT_MIGRATION_CATALOGUE_SCHEMA_V2,
  ACCOUNT_MIGRATION_PURPOSE,
  deriveLegacyMigrationKey,
  digestMigrationCatalogue,
  rotateAccountKeyHierarchy,
  reconcileStagedAccountKeyHierarchy,
  openMigratedAccountRootEnvelope,
  openMigratedSharingPrivateKeyEnvelope,
  type LegacyMigrationKeyHandle,
  type MigrationEntryAdapter,
  type MigrationLookupAdapter,
  type MigrationCatalogueEntryV1,
  type MigrationCatalogueV1,
  type MigrationCatalogueSource,
  type LegacyObjectMigrationSource,
  type LegacyAttachmentMigrationSource,
  type LegacyMetadataKeyMigrationSource,
  type StagedMigrationCiphertextV1,
  type StagedMigrationObjectV1,
  type StagedMigrationLookupV1,
  type StagedMigrationAttachmentV1,
  type StagedMigrationRecipientGrantV1,
  type RotatedSharingHierarchyV1,
  type RotatedAccountHierarchyV1,
  type StagedAccountHierarchyV1,
  type ReconciledAccountHierarchyV1,
} from './accountMigration'

export {
  wrapContactRecipientPrivateKey,
  openContactRecipientPrivateKeyEnvelope,
} from './contactRecipientKeys'

export {
  wrapInheritanceRecipientPrivateKey,
  openInheritanceRecipientPrivateKeyEnvelope,
} from './inheritanceRecipientKeys'

export { createRecoveryKit, openRecoveryKit, type RecoveryKit } from './recoveryKit'

export {
  RECOVERY_PROOF_ALGORITHM,
  deriveRecoveryProofPublicKey,
  createRecoveryProof,
  verifyRecoveryProof,
  type RecoveryProofV2,
} from './recoveryProof'

export {
  INHERITANCE_MANIFEST_PROOF_ALGORITHM,
  createInheritanceManifestProof,
  verifyInheritanceManifestProof,
  type InheritanceManifestProofV2,
  type CreatedInheritanceManifestProof,
} from './inheritanceManifestProof'

export {
  createTransferCode,
  parseTransferCode,
  encryptContactTransfer,
  openContactTransfer,
  type TransferCode,
} from './transferCode'

export {
  SEALED_GRANT_ALGORITHM,
  generateRecipientKeypair,
  importRecipientPrivateKey,
  sealContextBoundGrant,
  openContextBoundGrant,
  createInheritanceGrant,
  openInheritanceGrant,
  type RecipientKeypair,
  type SealedGrantV2,
} from './inheritanceGrants'

export {
  createContactPacket,
  openContactContribution,
  openContactPacket,
  type ContactPacket,
} from './recoveryContact'

export { generateRecoveryV2CandidateVectors } from './publicVectors'
