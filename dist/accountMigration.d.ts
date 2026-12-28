import { type EncryptedEnvelope } from './dataEncryption';
import { type SealedGrantV2 } from './inheritanceGrants';
import { createMigrationSecretContext } from './protocolContext';
import { type ProtocolEnvelopeV2 } from './protocolEnvelope';
import { AccountRootHandle, RecipientPrivateKeyHandle } from './secretHandles';
export declare const ACCOUNT_MIGRATION_CATALOGUE_SCHEMA: "atlaset-account-migration-catalogue-v1";
export declare const ACCOUNT_MIGRATION_CATALOGUE_SCHEMA_V2: "atlaset-account-migration-catalogue-v2";
export declare const ACCOUNT_MIGRATION_PURPOSE: "retained-account-hierarchy-rotation";
type MigrationDisposition = 'rotate' | 'recreate' | 'retire' | 'preserve';
export type MigrationLookupAdapter = {
    kind: 'item_label';
    category: 'map_node' | 'attachment';
} | {
    kind: 'document_folder_name';
    mapId: string;
    parentId: string;
} | {
    kind: 'map_tag_name';
    mapId: string;
} | {
    kind: 'map_view_name';
    mapId: string;
} | {
    kind: 'map_view_group_name';
    viewId: string;
} | {
    kind: 'relationship_role';
    mapId: string;
    lowId: string;
    highId: string;
} | {
    kind: 'relationship_containment';
    mapId: string;
    sourceId: string;
    targetId: string;
};
export type MigrationEntryAdapter = {
    kind: 'legacy-object';
    lookup?: MigrationLookupAdapter;
} | {
    kind: 'legacy-attachment';
    parentFamily: string;
    parentObjectId: string;
    parentObjectVersion: number;
} | {
    kind: 'legacy-metadata-key';
} | {
    kind: 'key-reference';
    targetFamily: string;
    targetObjectId: string;
    targetObjectVersion: number;
} | {
    kind: 'recreate-sharing-public';
    groupId: string;
} | {
    kind: 'rotate-sharing-private';
    groupId: string;
} | {
    kind: 'recipient-grant';
    targetFamily: string;
    targetObjectId: string;
    targetObjectVersion: number;
    recipientId: string;
    recipientKeyId: string;
    recipientPublicKeyB64u: string;
} | {
    kind: 'retire';
} | {
    kind: 'preserve';
};
export interface MigrationCatalogueEntryV1 {
    family: string;
    objectId: string;
    objectVersion: number;
    disposition: MigrationDisposition;
    sourceDigestHex: string;
    sourceBytes: number;
    requiresKey: boolean;
    keyPresent: boolean;
    isBlob: boolean;
    blockerCode: string | null;
    adapter: MigrationEntryAdapter;
}
export interface MigrationCatalogueV1 {
    schema: typeof ACCOUNT_MIGRATION_CATALOGUE_SCHEMA | typeof ACCOUNT_MIGRATION_CATALOGUE_SCHEMA_V2;
    deploymentId: string;
    ownerId: string;
    operationId: string;
    sourceRootEpoch: number;
    targetRootEpoch: number;
    purpose: typeof ACCOUNT_MIGRATION_PURPOSE;
    sourceManifestDigestHex: string;
    entries: MigrationCatalogueEntryV1[];
    digestHex: string;
}
export interface LegacyObjectMigrationSource {
    kind: 'legacy-object';
    family: string;
    objectId: string;
    objectVersion: number;
    sourceDigestHex: string;
    encryptedOek: string;
    payloads: Array<{
        slot: string;
        envelope: EncryptedEnvelope;
    }>;
    legacyRelationship?: {
        mapId: string;
        sourceId: string;
        targetId: string;
        role: string;
    };
}
export interface LegacyAttachmentMigrationSource {
    kind: 'legacy-attachment';
    family: string;
    objectId: string;
    objectVersion: number;
    sourceDigestHex: string;
    encryptedFileKey: EncryptedEnvelope;
    encryptedFileData: EncryptedEnvelope;
    encryptedMetadata?: EncryptedEnvelope | null;
}
export interface LegacyMetadataKeyMigrationSource {
    kind: 'legacy-metadata-key';
    family: string;
    objectId: string;
    objectVersion: number;
    sourceDigestHex: string;
    encryptedMetadataLookupKey: string;
}
export type MigrationCatalogueSource = LegacyObjectMigrationSource | LegacyAttachmentMigrationSource | LegacyMetadataKeyMigrationSource;
export interface StagedMigrationCiphertextV1 {
    v: 1;
    algorithm: 'xsalsa20-poly1305';
    slot: string;
    envelope: EncryptedEnvelope;
}
export interface StagedMigrationObjectV1 {
    v: 1;
    family: string;
    objectId: string;
    objectVersion: number;
    sourceDigestHex: string;
    wrappedOek: ProtocolEnvelopeV2;
    ciphertext: StagedMigrationCiphertextV1[];
    outputDigestHex: string;
}
export interface StagedMigrationAttachmentV1 {
    v: 1;
    family: string;
    objectId: string;
    objectVersion: number;
    sourceDigestHex: string;
    parentFamily: string;
    parentObjectId: string;
    parentObjectVersion: number;
    encryptedFileKey: StagedMigrationCiphertextV1;
    encryptedFileData: StagedMigrationCiphertextV1;
    encryptedMetadata?: StagedMigrationCiphertextV1 | null;
    outputDigestHex: string;
}
export interface StagedMigrationRecipientGrantV1 {
    v: 1;
    family: string;
    objectId: string;
    objectVersion: number;
    recipientId: string;
    recipientKeyId: string;
    recipientPublicKeyB64u: string;
    grant: SealedGrantV2;
    outputDigestHex: string;
}
export interface RotatedSharingHierarchyV1 {
    v: 1;
    groupId: string;
    publicKeyB64u: string;
    privateKeyEnvelope: ProtocolEnvelopeV2;
    outputDigestHex: string;
}
export interface RotatedAccountHierarchyV1 {
    v: 1;
    targetRoot: AccountRootHandle;
    targetRootEnvelope: ProtocolEnvelopeV2;
    sourceManifestDigestHex: string;
    catalogueDigestHex: string;
    stagingDigestHex: string;
    stagedObjects: StagedMigrationObjectV1[];
    stagedLookups?: StagedMigrationLookupV1[];
    stagedAttachments: StagedMigrationAttachmentV1[];
    recipientGrants: StagedMigrationRecipientGrantV1[];
    metadataLookupKeyEnvelope: ProtocolEnvelopeV2 | null;
    sharingHierarchy: RotatedSharingHierarchyV1 | null;
}
export interface StagedAccountHierarchyV1 {
    v: 1;
    targetRootEnvelope: ProtocolEnvelopeV2;
    sourceManifestDigestHex: string;
    catalogueDigestHex: string;
    stagingDigestHex: string;
    stagedObjects: StagedMigrationObjectV1[];
    stagedLookups?: StagedMigrationLookupV1[];
    stagedAttachments: StagedMigrationAttachmentV1[];
    recipientGrants: StagedMigrationRecipientGrantV1[];
    metadataLookupKeyEnvelope: ProtocolEnvelopeV2 | null;
    sharingHierarchy: RotatedSharingHierarchyV1 | null;
}
export interface ReconciledAccountHierarchyV1 {
    v: 1;
    targetRoot: AccountRootHandle;
    sourceManifestDigestHex: string;
    catalogueDigestHex: string;
    stagingDigestHex: string;
    targetRootEpoch: number;
    stagedObjectCount: number;
    stagedLookupCount?: number;
    stagedAttachmentCount: number;
    recipientGrantCount: number;
    metadataLookupKeyPresent: boolean;
    sharingHierarchyPresent: boolean;
}
export interface StagedMigrationLookupV1 {
    family: string;
    objectId: string;
    objectVersion: number;
    lookupHash: string;
}
export interface LegacyMigrationKeyHandle {
    readonly isDisposed: boolean;
    dispose(): void;
}
export declare function digestMigrationCatalogue(catalogue: Omit<MigrationCatalogueV1, 'digestHex'> | MigrationCatalogueV1): Promise<string>;
export declare function deriveLegacyMigrationKey(password: string, salt: Uint8Array): Promise<LegacyMigrationKeyHandle>;
export declare function openMigratedSharingPrivateKeyEnvelope(root: AccountRootHandle, envelope: ProtocolEnvelopeV2, context: ReturnType<typeof createMigrationSecretContext>): Promise<RecipientPrivateKeyHandle>;
export declare function openMigratedAccountRootEnvelope(sourceKeyHandle: LegacyMigrationKeyHandle, envelope: ProtocolEnvelopeV2, catalogue: MigrationCatalogueV1): Promise<AccountRootHandle>;
export declare function reconcileStagedAccountKeyHierarchy(sourceKeyHandle: LegacyMigrationKeyHandle, catalogue: MigrationCatalogueV1, staged: StagedAccountHierarchyV1): Promise<ReconciledAccountHierarchyV1>;
export declare function rotateAccountKeyHierarchy(sourceKeyHandle: LegacyMigrationKeyHandle, catalogue: MigrationCatalogueV1, sources: MigrationCatalogueSource[]): Promise<RotatedAccountHierarchyV1>;
export {};
//# sourceMappingURL=accountMigration.d.ts.map