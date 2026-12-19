export const RECOVERY_PROTOCOL_VERSION = 2 as const

export const OPAQUE_CANDIDATE_PROFILE_ID =
  'atlaset-opaque-v2-serenity-1.1.0-ristretto255-sha512-argon2id-m65536-t3-p4' as const

/**
 * Review-gated candidate. These values are passed explicitly where the upstream
 * API permits it; the suite fields document the pinned Serenity build and must
 * receive exact-candidate owner review before this profile is frozen or published.
 */
export const OPAQUE_CANDIDATE_PROFILE = Object.freeze({
  id: OPAQUE_CANDIDATE_PROFILE_ID,
  status: 'candidate-requires-owner-review',
  implementation: '@serenity-kit/opaque',
  implementationVersion: '1.1.0',
  upstreamSourceCommit: 'ca1cb22f03b9e456159ce367e2975124f87f5ad8',
  npmIntegrity:
    'sha512-Y6v/+hRMn0MdMEk5+/ArM0vPIiFfFEbdTZc7oAx+cWyvGODGezAQ/sMjXBVogf7NsS9z9EV0Ve5paZCVULuedw==',
  protocol: 'OPAQUE',
  protocolVersion: 'RFC 9807',
  oprfGroup: 'ristretto255-SHA512',
  ake: '3DH-ristretto255-SHA512',
  keyStretching: 'memory-constrained',
  keyStretchingParameters: Object.freeze({
    algorithm: 'argon2id',
    memoryKiB: 65_536,
    iterations: 3,
    parallelism: 4,
  }),
  exportKey: Object.freeze({ bytes: 64, encoding: 'base64url-no-padding' }),
  passwordEncoding: 'unmodified-JavaScript-string-to-upstream-UTF8',
} as const)

export const PASSWORD_ROOT_WRAP_PURPOSE = 'atlaset/password-root-wrap/v2' as const
export const OBJECT_KEY_WRAP_PURPOSE = 'atlaset/object-key-wrap/v2' as const
export const METADATA_LOOKUP_KEY_WRAP_PURPOSE = 'atlaset/metadata-lookup-key-wrap/v2' as const
export const CONTACT_RECIPIENT_KEY_WRAP_PURPOSE = 'atlaset/contact-recipient-key-wrap/v2' as const
export const INHERITANCE_RECIPIENT_KEY_WRAP_PURPOSE = 'atlaset/inheritance-recipient-key-wrap/v2' as const
export const WORD_ROOT_WRAP_PURPOSE = 'atlaset/word-root-wrap/v2' as const
export const RECOVERY_PROOF_PURPOSE = 'atlaset/recovery-proof/v2' as const
export const INHERITANCE_MANIFEST_PROOF_PURPOSE = 'atlaset/inheritance-manifest-proof/v2' as const
export const MIGRATION_SECRET_WRAP_PURPOSE = 'atlaset/migration-secret-wrap/v1' as const
export const SERVER_ROOT_WRAP_PURPOSE = 'atlaset/server-root-wrap/v1' as const
export const CONTACT_TRANSFER_PURPOSE = 'atlaset/contact-transfer/v1' as const

