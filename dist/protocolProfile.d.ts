export declare const RECOVERY_PROTOCOL_VERSION: 2;
export declare const OPAQUE_CANDIDATE_PROFILE_ID: "atlaset-opaque-v2-serenity-1.1.0-ristretto255-sha512-argon2id-m65536-t3-p4";
/**
 * Review-gated candidate. These values are passed explicitly where the upstream
 * API permits it; the suite fields document the pinned Serenity build and must
 * receive exact-candidate owner review before this profile is frozen or published.
 */
export declare const OPAQUE_CANDIDATE_PROFILE: Readonly<{
    readonly id: "atlaset-opaque-v2-serenity-1.1.0-ristretto255-sha512-argon2id-m65536-t3-p4";
    readonly status: "candidate-requires-owner-review";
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
export declare const PASSWORD_ROOT_WRAP_PURPOSE: "atlaset/password-root-wrap/v2";
export declare const OBJECT_KEY_WRAP_PURPOSE: "atlaset/object-key-wrap/v2";
export declare const METADATA_LOOKUP_KEY_WRAP_PURPOSE: "atlaset/metadata-lookup-key-wrap/v2";
export declare const CONTACT_RECIPIENT_KEY_WRAP_PURPOSE: "atlaset/contact-recipient-key-wrap/v2";
export declare const INHERITANCE_RECIPIENT_KEY_WRAP_PURPOSE: "atlaset/inheritance-recipient-key-wrap/v2";
export declare const WORD_ROOT_WRAP_PURPOSE: "atlaset/word-root-wrap/v2";
export declare const RECOVERY_PROOF_PURPOSE: "atlaset/recovery-proof/v2";
export declare const INHERITANCE_MANIFEST_PROOF_PURPOSE: "atlaset/inheritance-manifest-proof/v2";
export declare const MIGRATION_SECRET_WRAP_PURPOSE: "atlaset/migration-secret-wrap/v1";
export declare const SERVER_ROOT_WRAP_PURPOSE: "atlaset/server-root-wrap/v1";
export declare const CONTACT_TRANSFER_PURPOSE: "atlaset/contact-transfer/v1";
//# sourceMappingURL=protocolProfile.d.ts.map