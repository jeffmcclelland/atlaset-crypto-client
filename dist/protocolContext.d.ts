declare const CONTEXT_CONSTRUCTOR: unique symbol;
export type ProtocolContextKind = 'opaque-credential' | 'password-root' | 'object-key' | 'metadata-lookup-key' | 'contact-recipient-key' | 'inheritance-recipient-key' | 'word-root' | 'recovery-proof-key' | 'recovery-proof' | 'inheritance-manifest-key' | 'inheritance-manifest' | 'migration-secret' | 'migration-recipient-grant' | 'contact-root' | 'contact-transfer' | 'inheritance-grant';
export interface AccountContext {
    deploymentId: string;
    ownerId: string;
    rootEpoch: number;
}
export declare class ProtocolContext<K extends ProtocolContextKind = ProtocolContextKind> {
    #private;
    readonly kind: K;
    constructor(constructorToken: typeof CONTEXT_CONSTRUCTOR, kind: K, bytes: Uint8Array);
    bytes(): Uint8Array;
    equals(other: ProtocolContext): boolean;
}
export declare function assertCanonicalUuid(value: string, label: string): void;
export declare function assertSafeEpoch(value: number, label: string): void;
export declare function assertDigest(value: string, label: string): void;
export declare function validateAccountContext(account: AccountContext): void;
export declare function createOpaqueCredentialContext(account: AccountContext, credentialGeneration: number): ProtocolContext<'opaque-credential'>;
export declare function createPasswordRootContext(account: AccountContext, credentialGeneration: number): ProtocolContext<'password-root'>;
export declare function createObjectKeyContext(account: AccountContext, objectId: string): ProtocolContext<'object-key'>;
export declare function createMetadataLookupKeyContext(account: AccountContext): ProtocolContext<'metadata-lookup-key'>;
export interface ContactRecipientKeyContextInput {
    relationshipId: string;
    ownerId: string;
    helperId: string;
    helperKeyId: string;
    helperPublicKeyB64u: string;
    relationshipEpoch: number;
}
export declare function createContactRecipientKeyContext(helperAccount: AccountContext, input: ContactRecipientKeyContextInput): ProtocolContext<'contact-recipient-key'>;
export declare function contactRecipientPublicKey(context: ProtocolContext<'contact-recipient-key'>): string;
export interface InheritanceRecipientKeyContextInput {
    ownerId: string;
    recipientId: string;
    relationshipId: string;
    recipientKeyId: string;
    recipientPublicKeyB64u: string;
    relationshipEpoch: number;
    purpose: 'inheritance';
}
export declare function createInheritanceRecipientKeyContext(recipientAccount: AccountContext, input: InheritanceRecipientKeyContextInput): ProtocolContext<'inheritance-recipient-key'>;
export declare function inheritanceRecipientPublicKey(context: ProtocolContext<'inheritance-recipient-key'>): string;
export declare function createWordRootContext(account: AccountContext, kitEpoch: number): ProtocolContext<'word-root'>;
export declare function createRecoveryProofKeyContext(account: AccountContext): ProtocolContext<'recovery-proof-key'>;
export declare function createInheritanceManifestKeyContext(account: AccountContext): ProtocolContext<'inheritance-manifest-key'>;
export interface InheritanceManifestChallenge {
    manifestDigestB64u: string;
    objectId: string;
    objectVersion: number;
    recipientId: string;
    recipientKeyId: string;
    recipientPublicKeyB64u: string;
    relationshipId: string;
    relationshipEpoch: number;
    scopeEpoch: number;
    grantEpoch: number;
    purpose: 'inheritance';
}
export declare function createInheritanceManifestContext(account: AccountContext, challenge: InheritanceManifestChallenge): ProtocolContext<'inheritance-manifest'>;
export interface RecoveryProofChallenge {
    operationId: string;
    nonceB64u: string;
    expiresAt: number;
    expectedSecurityEpoch: number;
    expectedRelationshipEpoch: number;
    newCredentialGeneration: number;
    newOpaqueRegistrationDigestB64u: string;
    newPasswordEnvelopeDigestB64u: string;
    factorResetPolicy: 'replace-all' | 'preserve';
    replacementKeyManifestDigestB64u: string;
}
export declare function createRecoveryProofContext(account: AccountContext, challenge: RecoveryProofChallenge): ProtocolContext<'recovery-proof'>;
export interface ContactRootContextInput {
    relationshipId: string;
    helperId: string;
    helperKeyId: string;
    relationshipEpoch: number;
}
export declare function createContactRootContext(account: AccountContext, input: ContactRootContextInput): ProtocolContext<'contact-root'>;
export interface ContactTransferContextInput extends ContactRootContextInput {
    requestId: string;
    requestEpoch: number;
    requestingDeviceKeyDigestB64u: string;
    expiresAt: number;
}
export declare function createContactTransferContext(account: AccountContext, input: ContactTransferContextInput): ProtocolContext<'contact-transfer'>;
export interface InheritanceGrantContextInput {
    recipientId: string;
    recipientKeyId: string;
    objectId: string;
    objectVersion: number;
    scopeEpoch: number;
    grantEpoch: number;
}
export declare function createInheritanceGrantContext(account: AccountContext, input: InheritanceGrantContextInput): ProtocolContext<'inheritance-grant'>;
export interface MigrationBinding {
    operationId: string;
    sourceRootEpoch: number;
    targetRootEpoch: number;
    manifestDigestHex: string;
    purpose: 'retained-account-hierarchy-rotation';
}
interface MigrationSecretContextBase extends MigrationBinding {
    family: string;
    objectId: string;
    objectVersion: number;
}
export type MigrationSecretContextInput = MigrationSecretContextBase & ({
    secretKind: 'target-root';
    publicKeyB64u?: never;
} | {
    secretKind: 'metadata-lookup-key';
    publicKeyB64u?: never;
} | {
    secretKind: 'sharing-private-key';
    publicKeyB64u: string;
});
export declare function createMigrationSecretContext(account: AccountContext, input: MigrationSecretContextInput): ProtocolContext<'migration-secret'>;
export declare function migrationSecretKind(context: ProtocolContext<'migration-secret'>): MigrationSecretContextInput['secretKind'];
export declare function migrationSecretPublicKey(context: ProtocolContext<'migration-secret'>): string;
export interface MigrationRecipientGrantContextInput extends MigrationBinding {
    family: string;
    objectId: string;
    objectVersion: number;
    recipientId: string;
    recipientKeyId: string;
    recipientPublicKeyB64u: string;
}
export declare function createMigrationRecipientGrantContext(account: AccountContext, input: MigrationRecipientGrantContextInput): ProtocolContext<'migration-recipient-grant'>;
export {};
//# sourceMappingURL=protocolContext.d.ts.map