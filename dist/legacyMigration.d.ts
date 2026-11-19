/**
 * Legacy v0.2 primitives are retained only for explicit migration code. New
 * recovery and inheritance paths must import from the package root instead.
 */
export { deriveMEKFromPassword } from './keyDerivation';
export { OEKManager, oekManager } from './oekManager';
export { encryptData, decryptData, type EncryptedEnvelope } from './dataEncryption';
export { createRecoveryShares, reconstructMEK, type RecoveryShare, type ReconstructMEKOptions, } from './shamir';
export { generateSharingKeypair, wrapOEKForRecipient, unwrapOEKForRecipient, type SharingKeypair, } from './sharingCrypto';
//# sourceMappingURL=legacyMigration.d.ts.map