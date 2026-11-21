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
  | 'contact-recipient-key'
  | 'inheritance-recipient-key'
  | 'word-root'
  | 'recovery-proof-key'
  | 'recovery-proof'
  | 'inheritance-manifest-key'
  | 'inheritance-manifest'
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
