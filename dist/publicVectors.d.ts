import { type AccountContext, type RecoveryProofChallenge } from './protocolContext';
export declare function generateRecoveryV2CandidateVectors(): Promise<{
    readonly schema: "atlaset-recovery-v2-candidate-v1";
    readonly status: "candidate-requires-independent-review";
    readonly syntheticPublicInputsOnly: true;
    readonly profile: Readonly<{
        readonly id: "atlaset-opaque-v2-serenity-1.1.0-ristretto255-sha512-argon2id-m65536-t3-p4";
        readonly status: "candidate-requires-independent-review";
        readonly implementation: "@serenity-kit/opaque";
        readonly implementationVersion: "1.1.0";
        readonly upstreamSourceCommit: "ca1cb22f03b9e456159ce367e2975124f87f5ad8";
        readonly npmIntegrity: "sha512-Y6v/+hRMn0MdMEk5+/ArM0vPIiFfFEbdTZc7oAx+cWyvGODGezAQ/sMjXBVogf7NsS9z9EV0Ve5paZCVULuedw==";
        readonly protocol: "OPAQUE";
        readonly protocolVersion: "RFC 9807";
        readonly oprfGroup: "ristretto255-SHA512";
        readonly ake: "3DH-ristretto255-SHA512";
        readonly keyStretching: "memory-constrained";
        readonly keyStretchingParameters: Readonly<{
            algorithm: "argon2id";
            memoryKiB: 65536;
            iterations: 3;
            parallelism: 4;
        }>;
        readonly exportKey: Readonly<{
            bytes: 64;
            encoding: "base64url-no-padding";
        }>;
        readonly passwordEncoding: "unmodified-JavaScript-string-to-upstream-UTF8";
    }>;
    readonly account: AccountContext;
    readonly inputs: {
        readonly rootB64u: string;
        readonly opaqueExportKeyB64u: string;
        readonly recoveryEntropyB64u: string;
        readonly transferSecretB64u: string;
        readonly transferPayloadB64u: string;
        readonly objectOekB64u: string;
        readonly helperRootB64u: string;
        readonly recipientPrivateKeyB64u: string;
        readonly recipientPublicKeyB64u: string;
        readonly inheritanceRecipientRootB64u: string;
        readonly inheritanceRecipientPrivateKeyB64u: string;
        readonly inheritanceRecipientPublicKeyB64u: string;
    };
    readonly contexts: {
        opaqueCredentialB64u: string;
        passwordRootB64u: string;
        objectKeyB64u: string;
        wordRootB64u: string;
        recoveryProofKeyB64u: string;
        recoveryProofB64u: string;
        contactTransferB64u: string;
        contactRecipientKeyB64u: string;
        inheritanceRecipientKeyB64u: string;
        inheritanceGrantB64u: string;
        inheritanceManifestKeyB64u: string;
        inheritanceManifestB64u: string;
        migrationMetadataKeyB64u: string;
        migrationSharingPrivateKeyB64u: string;
        migrationRecipientGrantB64u: string;
    };
    readonly opaque: {
        readonly identifiers: import("./opaqueClient").OpaqueProtocolIdentifiers;
        readonly exportKeyDecodedBytes: 64;
        readonly transportContainsExportKey: false;
    };
    readonly passwordRoot: {
        readonly credentialGeneration: 7;
        readonly wrappingKeyB64u: string;
        readonly envelope: import("./protocolEnvelope").ProtocolEnvelopeV2;
    };
    readonly objectKey: {
        readonly objectId: "a23e4567-e89b-42d3-a456-426614174000";
        readonly wrappingKeyB64u: string;
        readonly envelope: import("./protocolEnvelope").ProtocolEnvelopeV2;
    };
    readonly recoveryKit: {
        readonly kitEpoch: 3;
        readonly phrase: string;
        readonly wrappingKeyB64u: string;
        readonly envelope: import("./protocolEnvelope").ProtocolEnvelopeV2;
    };
    readonly recoveryProof: {
        readonly challenge: RecoveryProofChallenge;
        readonly publicKeyB64u: string;
        readonly proof: import("./recoveryProof").RecoveryProofV2;
    };
    readonly contactTransfer: {
        readonly code: string;
        readonly envelope: import("./protocolEnvelope").ProtocolEnvelopeV2;
    };
    readonly contactRecipientKey: {
        readonly helperAccount: AccountContext;
        readonly relationshipId: "323e4567-e89b-42d3-a456-426614174000";
        readonly ownerId: string;
        readonly helperId: string;
        readonly helperKeyId: "523e4567-e89b-42d3-a456-426614174000";
        readonly helperPublicKeyB64u: string;
        readonly relationshipEpoch: 2;
        readonly wrappingKeyB64u: string;
        readonly envelope: import("./protocolEnvelope").ProtocolEnvelopeV2;
    };
    readonly inheritanceRecipientKey: {
        readonly recipientAccount: AccountContext;
        readonly ownerId: string;
        readonly recipientId: string;
        readonly relationshipId: "323e4567-e89b-42d3-a456-426614174000";
        readonly recipientKeyId: "923e4567-e89b-42d3-a456-426614174000";
        readonly recipientPublicKeyB64u: string;
        readonly relationshipEpoch: 3;
        readonly purpose: "inheritance";
        readonly envelope: import("./protocolEnvelope").ProtocolEnvelopeV2;
        readonly grant: import("./inheritanceGrants").SealedGrantV2;
    };
    readonly inheritanceManifestProof: {
        readonly challenge: {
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
            purpose: "inheritance";
        };
        readonly publicKeyB64u: string;
        readonly proof: import("./inheritanceManifestProof").InheritanceManifestProofV2;
    };
    readonly migration: {
        readonly catalogue: {
            schema: "atlaset-account-migration-catalogue-v1";
            deploymentId: string;
            ownerId: string;
            operationId: string;
            sourceRootEpoch: number;
            targetRootEpoch: number;
            purpose: "retained-account-hierarchy-rotation";
            entries: {
                family: string;
                objectId: string;
                objectVersion: number;
                disposition: "retire";
                sourceDigestHex: string;
                sourceBytes: number;
                requiresKey: false;
                keyPresent: true;
                isBlob: false;
                blockerCode: null;
                adapter: {
                    kind: "retire";
                };
            }[];
            sourceManifestDigestHex: string;
            digestHex: string;
        };
        readonly binding: {
            readonly operationId: string;
            readonly sourceRootEpoch: number;
            readonly targetRootEpoch: number;
            readonly manifestDigestHex: string;
            readonly purpose: "retained-account-hierarchy-rotation";
        };
        readonly metadataLookupKeyEnvelope: import("./protocolEnvelope").ProtocolEnvelopeV2;
        readonly sharingHierarchy: {
            readonly publicKeyB64u: string;
            readonly privateKeyEnvelope: import("./protocolEnvelope").ProtocolEnvelopeV2;
        };
        readonly recipientGrant: {
            readonly recipientId: string;
            readonly recipientKeyId: "923e4567-e89b-42d3-a456-426614174000";
            readonly recipientPublicKeyB64u: string;
            readonly objectId: "a23e4567-e89b-42d3-a456-426614174000";
            readonly objectVersion: 4;
            readonly sealed: import("./inheritanceGrants").SealedGrantV2;
        };
    };
    readonly inheritanceGrant: {
        readonly context: "inheritance-grant";
        readonly sealed: import("./inheritanceGrants").SealedGrantV2;
    };
    readonly requiredNegativeCases: readonly ["unknown-profile", "credential-generation-downgrade", "wrong-purpose-context", "noncanonical-base64url", "malformed-or-extra-envelope-fields", "invalid-bip39-checksum", "invalid-transfer-checksum-or-padding", "recovery-mutation-substitution", "recipient-or-grant-context-substitution", "contact-recipient-owner-helper-key-epoch-or-purpose-substitution", "inheritance-recipient-owner-recipient-key-epoch-or-purpose-substitution", "inheritance-manifest-object-recipient-key-scope-grant-relationship-or-root-epoch-substitution", "migration-manifest-operation-source-target-family-object-version-or-purpose-substitution", "migration-missing-extra-duplicate-stale-or-unsupported-catalogue-entry", "migration-raw-root-oek-dek-metadata-key-or-app-local-fallback"];
}>;
//# sourceMappingURL=publicVectors.d.ts.map