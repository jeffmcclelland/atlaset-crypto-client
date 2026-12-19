import { OPAQUE_CANDIDATE_PROFILE_ID, RECOVERY_PROTOCOL_VERSION } from './protocolProfile'
import {
  canonicalJsonBytes,
  copyBytes,
  decodeBase64Url,
  equalBytes,
} from './protocolEncoding'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const DEPLOYMENT_ID = /^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/
const CONTEXT_CONSTRUCTOR = Symbol('atlaset-protocol-context-constructor')

export type ProtocolContextKind =
  | 'opaque-credential'
  | 'password-root'
  | 'object-key'
  | 'metadata-lookup-key'
  | 'contact-recipient-key'
  | 'inheritance-recipient-key'
  | 'word-root'
  | 'recovery-proof-key'
  | 'recovery-proof'
  | 'inheritance-manifest-key'
  | 'inheritance-manifest'
  | 'migration-secret'
  | 'migration-recipient-grant'
  | 'contact-root'
  | 'contact-transfer'
  | 'inheritance-grant'

export interface AccountContext {
  deploymentId: string
  ownerId: string
  rootEpoch: number
}

export class ProtocolContext<K extends ProtocolContextKind = ProtocolContextKind> {
  readonly kind: K
  #bytes: Uint8Array

  constructor(constructorToken: typeof CONTEXT_CONSTRUCTOR, kind: K, bytes: Uint8Array) {
    if (constructorToken !== CONTEXT_CONSTRUCTOR) {
      throw new Error('Protocol contexts must be created by a fixed-schema context builder')
    }
    this.kind = kind
    this.#bytes = copyBytes(bytes)
    Object.freeze(this)
  }

  bytes(): Uint8Array {
    return copyBytes(this.#bytes)
  }

  equals(other: ProtocolContext): boolean {
    return equalBytes(this.#bytes, other.#bytes)
  }
}

function createContext<K extends ProtocolContextKind>(
  kind: K,
  account: AccountContext,
  fields: readonly unknown[],
): ProtocolContext<K> {
  validateAccountContext(account)
  return new ProtocolContext(
    CONTEXT_CONSTRUCTOR,
    kind,
    canonicalJsonBytes([
      'atlaset',
      RECOVERY_PROTOCOL_VERSION,
      account.deploymentId,
      kind,
      account.ownerId,
      account.rootEpoch,
      ...fields,
    ]),
  )
}

export function assertCanonicalUuid(value: string, label: string): void {
  if (typeof value !== 'string' || !UUID.test(value)) {
    throw new Error(`${label} must be a canonical lowercase UUID`)
  }
}

export function assertSafeEpoch(value: number, label: string): void {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`${label} must be a safe non-negative integer`)
  }
}

export function assertDigest(value: string, label: string): void {
  try {
    decodeBase64Url(value, 32)
  } catch {
    throw new Error(`${label} must be a canonical 32-byte base64url digest`)
  }
}

export function validateAccountContext(account: AccountContext): void {
  if (typeof account.deploymentId !== 'string' || !DEPLOYMENT_ID.test(account.deploymentId)) {
    throw new Error('deploymentId must be a canonical deployment identifier')
  }
  assertCanonicalUuid(account.ownerId, 'ownerId')
  assertSafeEpoch(account.rootEpoch, 'rootEpoch')
}

export function createOpaqueCredentialContext(
  account: AccountContext,
  credentialGeneration: number,
): ProtocolContext<'opaque-credential'> {
  assertSafeEpoch(credentialGeneration, 'credentialGeneration')
  return createContext('opaque-credential', account, [
    OPAQUE_CANDIDATE_PROFILE_ID,
    credentialGeneration,
  ])
}

export function createPasswordRootContext(
  account: AccountContext,
  credentialGeneration: number,
): ProtocolContext<'password-root'> {
  assertSafeEpoch(credentialGeneration, 'credentialGeneration')
  return createContext('password-root', account, [
    OPAQUE_CANDIDATE_PROFILE_ID,
    credentialGeneration,
  ])
}

export function createObjectKeyContext(
  account: AccountContext,
  objectId: string,
): ProtocolContext<'object-key'> {
  assertCanonicalUuid(objectId, 'objectId')
  return createContext('object-key', account, [objectId])
}

export function createMetadataLookupKeyContext(
  account: AccountContext,
): ProtocolContext<'metadata-lookup-key'> {
  return createContext('metadata-lookup-key', account, [])
}

export interface ContactRecipientKeyContextInput {
  relationshipId: string
  ownerId: string
  helperId: string
  helperKeyId: string
  helperPublicKeyB64u: string
  relationshipEpoch: number
}

const contactRecipientPublicKeys = new WeakMap<
  ProtocolContext<'contact-recipient-key'>,
  string
>()

export function createContactRecipientKeyContext(
  helperAccount: AccountContext,
  input: ContactRecipientKeyContextInput,
): ProtocolContext<'contact-recipient-key'> {
  assertCanonicalUuid(input.relationshipId, 'relationshipId')
  assertCanonicalUuid(input.ownerId, 'ownerId')
  assertCanonicalUuid(input.helperId, 'helperId')
  assertCanonicalUuid(input.helperKeyId, 'helperKeyId')
  decodeBase64Url(input.helperPublicKeyB64u, 32)
  assertSafeEpoch(input.relationshipEpoch, 'relationshipEpoch')
  if (helperAccount.ownerId !== input.helperId) {
    throw new Error('helperId must match the helper AccountRoot owner')
  }
  const context = createContext('contact-recipient-key', helperAccount, [
    input.ownerId,
    input.relationshipId,
    input.helperId,
    input.helperKeyId,
    input.helperPublicKeyB64u,
    input.relationshipEpoch,
    'recovery',
  ])
  contactRecipientPublicKeys.set(context, input.helperPublicKeyB64u)
  return context
}

export function contactRecipientPublicKey(
  context: ProtocolContext<'contact-recipient-key'>,
): string {
  const publicKey = contactRecipientPublicKeys.get(context)
  if (!publicKey) {
    throw new Error('Contact recipient-key context must come from its fixed-schema builder')
  }
  return publicKey
}

export interface InheritanceRecipientKeyContextInput {
  ownerId: string
  recipientId: string
  relationshipId: string
  recipientKeyId: string
  recipientPublicKeyB64u: string
  relationshipEpoch: number
  purpose: 'inheritance'
}

const inheritanceRecipientPublicKeys = new WeakMap<
  ProtocolContext<'inheritance-recipient-key'>,
  string
>()

export function createInheritanceRecipientKeyContext(
  recipientAccount: AccountContext,
  input: InheritanceRecipientKeyContextInput,
): ProtocolContext<'inheritance-recipient-key'> {
  assertCanonicalUuid(input.ownerId, 'ownerId')
  assertCanonicalUuid(input.recipientId, 'recipientId')
  assertCanonicalUuid(input.relationshipId, 'relationshipId')
  assertCanonicalUuid(input.recipientKeyId, 'recipientKeyId')
  decodeBase64Url(input.recipientPublicKeyB64u, 32)
  assertSafeEpoch(input.relationshipEpoch, 'relationshipEpoch')
  if (input.purpose !== 'inheritance') throw new Error('purpose must be inheritance')
  if (recipientAccount.ownerId !== input.recipientId) {
    throw new Error('recipientId must match the recipient AccountRoot owner')
  }
  const context = createContext('inheritance-recipient-key', recipientAccount, [
    input.ownerId,
    input.recipientId,
    input.relationshipId,
    input.recipientKeyId,
    input.recipientPublicKeyB64u,
    input.relationshipEpoch,
    input.purpose,
  ])
  inheritanceRecipientPublicKeys.set(context, input.recipientPublicKeyB64u)
  return context
}

export function inheritanceRecipientPublicKey(
  context: ProtocolContext<'inheritance-recipient-key'>,
): string {
  const publicKey = inheritanceRecipientPublicKeys.get(context)
  if (!publicKey) {
    throw new Error('Inheritance recipient-key context must come from its fixed-schema builder')
  }
  return publicKey
}

export function createWordRootContext(
  account: AccountContext,
  kitEpoch: number,
): ProtocolContext<'word-root'> {
  assertSafeEpoch(kitEpoch, 'kitEpoch')
  return createContext('word-root', account, [kitEpoch])
}

export function createRecoveryProofKeyContext(
  account: AccountContext,
): ProtocolContext<'recovery-proof-key'> {
  return createContext('recovery-proof-key', account, [])
}

export function createInheritanceManifestKeyContext(
  account: AccountContext,
): ProtocolContext<'inheritance-manifest-key'> {
  return createContext('inheritance-manifest-key', account, ['inheritance'])
}

export interface InheritanceManifestChallenge {
  manifestDigestB64u: string
  objectId: string
  objectVersion: number
  recipientId: string
  recipientKeyId: string
  recipientPublicKeyB64u: string
  relationshipId: string
  relationshipEpoch: number
  scopeEpoch: number
  grantEpoch: number
  purpose: 'inheritance'
}

export function createInheritanceManifestContext(
  account: AccountContext,
  challenge: InheritanceManifestChallenge,
): ProtocolContext<'inheritance-manifest'> {
  assertDigest(challenge.manifestDigestB64u, 'manifestDigestB64u')
  assertCanonicalUuid(challenge.objectId, 'objectId')
  assertSafeEpoch(challenge.objectVersion, 'objectVersion')
  assertCanonicalUuid(challenge.recipientId, 'recipientId')
  assertCanonicalUuid(challenge.recipientKeyId, 'recipientKeyId')
  decodeBase64Url(challenge.recipientPublicKeyB64u, 32)
  assertCanonicalUuid(challenge.relationshipId, 'relationshipId')
  assertSafeEpoch(challenge.relationshipEpoch, 'relationshipEpoch')
  assertSafeEpoch(challenge.scopeEpoch, 'scopeEpoch')
  assertSafeEpoch(challenge.grantEpoch, 'grantEpoch')
  if (challenge.purpose !== 'inheritance') throw new Error('purpose must be inheritance')
  return createContext('inheritance-manifest', account, [
    challenge.manifestDigestB64u,
    challenge.objectId,
    challenge.objectVersion,
    challenge.recipientId,
    challenge.recipientKeyId,
    challenge.recipientPublicKeyB64u,
    challenge.relationshipId,
    challenge.relationshipEpoch,
    challenge.scopeEpoch,
    challenge.grantEpoch,
    challenge.purpose,
  ])
}

export interface RecoveryProofChallenge {
  operationId: string
  nonceB64u: string
  expiresAt: number
  expectedSecurityEpoch: number
  expectedRelationshipEpoch: number
  newCredentialGeneration: number
  newOpaqueRegistrationDigestB64u: string
  newPasswordEnvelopeDigestB64u: string
  factorResetPolicy: 'replace-all' | 'preserve'
  replacementKeyManifestDigestB64u: string
}

export function createRecoveryProofContext(
  account: AccountContext,
  challenge: RecoveryProofChallenge,
): ProtocolContext<'recovery-proof'> {
  assertCanonicalUuid(challenge.operationId, 'operationId')
  decodeBase64Url(challenge.nonceB64u, 32)
  assertSafeEpoch(challenge.expiresAt, 'expiresAt')
  assertSafeEpoch(challenge.expectedSecurityEpoch, 'expectedSecurityEpoch')
  assertSafeEpoch(challenge.expectedRelationshipEpoch, 'expectedRelationshipEpoch')
  assertSafeEpoch(challenge.newCredentialGeneration, 'newCredentialGeneration')
  assertDigest(challenge.newOpaqueRegistrationDigestB64u, 'newOpaqueRegistrationDigestB64u')
  assertDigest(challenge.newPasswordEnvelopeDigestB64u, 'newPasswordEnvelopeDigestB64u')
  if (!['replace-all', 'preserve'].includes(challenge.factorResetPolicy)) {
    throw new Error('factorResetPolicy must be replace-all or preserve')
  }
  assertDigest(challenge.replacementKeyManifestDigestB64u, 'replacementKeyManifestDigestB64u')
  return createContext('recovery-proof', account, [
    challenge.operationId,
    challenge.nonceB64u,
    challenge.expiresAt,
    challenge.expectedSecurityEpoch,
    challenge.expectedRelationshipEpoch,
    challenge.newCredentialGeneration,
    challenge.newOpaqueRegistrationDigestB64u,
    challenge.newPasswordEnvelopeDigestB64u,
    challenge.factorResetPolicy,
    challenge.replacementKeyManifestDigestB64u,
  ])
}

export interface ContactRootContextInput {
  relationshipId: string
  helperId: string
  helperKeyId: string
  relationshipEpoch: number
}

export function createContactRootContext(
  account: AccountContext,
  input: ContactRootContextInput,
): ProtocolContext<'contact-root'> {
  assertCanonicalUuid(input.relationshipId, 'relationshipId')
  assertCanonicalUuid(input.helperId, 'helperId')
  assertCanonicalUuid(input.helperKeyId, 'helperKeyId')
  assertSafeEpoch(input.relationshipEpoch, 'relationshipEpoch')
  return createContext('contact-root', account, [
    input.relationshipId,
    input.helperId,
    input.helperKeyId,
    input.relationshipEpoch,
  ])
}

export interface ContactTransferContextInput extends ContactRootContextInput {
  requestId: string
  requestEpoch: number
  requestingDeviceKeyDigestB64u: string
  expiresAt: number
}

export function createContactTransferContext(
  account: AccountContext,
  input: ContactTransferContextInput,
): ProtocolContext<'contact-transfer'> {
  const rootContext = createContactRootContext(account, input)
  void rootContext
  assertCanonicalUuid(input.requestId, 'requestId')
  assertSafeEpoch(input.requestEpoch, 'requestEpoch')
  assertDigest(input.requestingDeviceKeyDigestB64u, 'requestingDeviceKeyDigestB64u')
  assertSafeEpoch(input.expiresAt, 'expiresAt')
  return createContext('contact-transfer', account, [
    input.relationshipId,
    input.helperId,
    input.helperKeyId,
    input.relationshipEpoch,
    input.requestId,
    input.requestEpoch,
    input.requestingDeviceKeyDigestB64u,
    input.expiresAt,
  ])
}

export interface InheritanceGrantContextInput {
  recipientId: string
  recipientKeyId: string
  objectId: string
  objectVersion: number
  scopeEpoch: number
  grantEpoch: number
}

export function createInheritanceGrantContext(
  account: AccountContext,
  input: InheritanceGrantContextInput,
): ProtocolContext<'inheritance-grant'> {
  assertCanonicalUuid(input.recipientId, 'recipientId')
  assertCanonicalUuid(input.recipientKeyId, 'recipientKeyId')
  assertCanonicalUuid(input.objectId, 'objectId')
  assertSafeEpoch(input.objectVersion, 'objectVersion')
  assertSafeEpoch(input.scopeEpoch, 'scopeEpoch')
  assertSafeEpoch(input.grantEpoch, 'grantEpoch')
  return createContext('inheritance-grant', account, [
    input.recipientId,
    input.recipientKeyId,
    input.objectId,
    input.objectVersion,
    input.scopeEpoch,
    input.grantEpoch,
  ])
}

export interface MigrationBinding {
  operationId: string
  sourceRootEpoch: number
  targetRootEpoch: number
  manifestDigestHex: string
  purpose: 'retained-account-hierarchy-rotation'
}

function assertMigrationBinding(account: AccountContext, binding: MigrationBinding): void {
  assertCanonicalUuid(binding.operationId, 'operationId')
  assertSafeEpoch(binding.sourceRootEpoch, 'sourceRootEpoch')
  assertSafeEpoch(binding.targetRootEpoch, 'targetRootEpoch')
  if (binding.targetRootEpoch <= binding.sourceRootEpoch || account.rootEpoch !== binding.targetRootEpoch) {
    throw new Error('Migration target root epoch must advance and match the account context')
  }
  if (!/^[0-9a-f]{64}$/.test(binding.manifestDigestHex)) {
    throw new Error('manifestDigestHex must be a lowercase SHA-256 digest')
  }
  if (binding.purpose !== 'retained-account-hierarchy-rotation') {
    throw new Error('Migration purpose is unsupported')
  }
}

interface MigrationSecretContextBase extends MigrationBinding {
  family: string
  objectId: string
  objectVersion: number
}

export type MigrationSecretContextInput = MigrationSecretContextBase & (
  | { secretKind: 'target-root'; publicKeyB64u?: never }
  | { secretKind: 'metadata-lookup-key'; publicKeyB64u?: never }
  | { secretKind: 'sharing-private-key'; publicKeyB64u: string }
)

const migrationSecretKinds = new WeakMap<ProtocolContext<'migration-secret'>, MigrationSecretContextInput['secretKind']>()
const migrationSecretPublicKeys = new WeakMap<ProtocolContext<'migration-secret'>, string>()

export function createMigrationSecretContext(
  account: AccountContext,
  input: MigrationSecretContextInput,
): ProtocolContext<'migration-secret'> {
  assertMigrationBinding(account, input)
  if (!/^[a-z][a-z0-9_]{0,63}$/.test(input.family)) throw new Error('Migration family is invalid')
  if (typeof input.objectId !== 'string' || input.objectId.length < 1 || input.objectId.length > 256) {
    throw new Error('Migration objectId is invalid')
  }
  assertSafeEpoch(input.objectVersion, 'objectVersion')
  if (input.secretKind === 'sharing-private-key') {
    decodeBase64Url(input.publicKeyB64u, 32)
  }
  const context = createContext('migration-secret', account, [
    input.operationId,
    input.sourceRootEpoch,
    input.targetRootEpoch,
    input.manifestDigestHex,
    input.family,
    input.objectId,
    input.objectVersion,
    input.secretKind,
    input.secretKind === 'sharing-private-key' ? input.publicKeyB64u : null,
    input.purpose,
  ])
  migrationSecretKinds.set(context, input.secretKind)
  if (input.secretKind === 'sharing-private-key') {
    migrationSecretPublicKeys.set(context, input.publicKeyB64u)
  }
  return context
}

export function migrationSecretKind(context: ProtocolContext<'migration-secret'>): MigrationSecretContextInput['secretKind'] {
  const kind = migrationSecretKinds.get(context)
  if (!kind) throw new Error('Migration secret context must come from its fixed-schema builder')
  return kind
}

export function migrationSecretPublicKey(context: ProtocolContext<'migration-secret'>): string {
  const publicKey = migrationSecretPublicKeys.get(context)
  if (!publicKey) throw new Error('Migration sharing-key context has no pinned public key')
  return publicKey
}

export interface MigrationRecipientGrantContextInput extends MigrationBinding {
  family: string
  objectId: string
  objectVersion: number
  recipientId: string
  recipientKeyId: string
  recipientPublicKeyB64u: string
}

export function createMigrationRecipientGrantContext(
  account: AccountContext,
  input: MigrationRecipientGrantContextInput,
): ProtocolContext<'migration-recipient-grant'> {
  assertMigrationBinding(account, input)
  if (!/^[a-z][a-z0-9_]{0,63}$/.test(input.family)) throw new Error('Migration family is invalid')
  if (typeof input.objectId !== 'string' || input.objectId.length < 1 || input.objectId.length > 256) {
    throw new Error('Migration objectId is invalid')
  }
  assertSafeEpoch(input.objectVersion, 'objectVersion')
  assertCanonicalUuid(input.recipientId, 'recipientId')
  assertCanonicalUuid(input.recipientKeyId, 'recipientKeyId')
  decodeBase64Url(input.recipientPublicKeyB64u, 32)
  return createContext('migration-recipient-grant', account, [
    input.operationId,
    input.sourceRootEpoch,
    input.targetRootEpoch,
    input.manifestDigestHex,
    input.family,
    input.objectId,
    input.objectVersion,
    input.recipientId,
    input.recipientKeyId,
    input.recipientPublicKeyB64u,
    input.purpose,
  ])
}
