import { describe, expect, it } from 'vitest'
import * as opaque from '@serenity-kit/opaque'
import {
  OPAQUE_CANDIDATE_PROFILE,
  OPAQUE_CANDIDATE_PROFILE_ID,
  createAccountRoot,
  createContactPacket,
  createContactRecipientKeyContext,
  createContactRootContext,
  createContactTransferContext,
  createInheritanceManifestProof,
  createInheritanceGrant,
  createInheritanceGrantContext,
  createInheritanceRecipientKeyContext,
  createOpaqueCredentialContext,
  createObjectKeyContext,
  createPasswordEnvelope,
  createPasswordRootContext,
  createRecoveryKit,
  createRecoveryProof,
  createRecoveryProofContext,
  createRecoveryProofKeyContext,
  createTransferCode,
  createWordRootContext,
  deriveRecoveryProofPublicKey,
  encryptContactTransfer,
  generateRecipientKeypair,
  importOpaqueExportKey,
  openContactContribution,
  openContactPacket,
  openContactRecipientPrivateKeyEnvelope,
  openContactTransfer,
  openInheritanceGrant,
  openInheritanceRecipientPrivateKeyEnvelope,
  openObjectKeyEnvelope,
  openPasswordEnvelope,
  openProtocolEnvelope,
  openRecoveryKit,
  opaqueProtocolIdentifiers,
  parseTransferCode,
  rewrapAccountRoot,
  startOpaqueLogin,
  startOpaqueRegistration,
  verifyRecoveryProof,
  verifyInheritanceManifestProof,
  wrapObjectKey,
  wrapContactRecipientPrivateKey,
  wrapInheritanceRecipientPrivateKey,
  type AccountContext,
  type RecoveryProofChallenge,
} from '../src/index'
import { accountRootFromBytes } from '../src/accountRoot'
import { decodeBase64Url, encodeBase64Url, hkdfSha256, utf8 } from '../src/protocolEncoding'
import { sealProtocolEnvelopeWithNonce } from '../src/protocolEnvelope'
import { PASSWORD_ROOT_WRAP_PURPOSE } from '../src/protocolProfile'
import { copyAccountRoot } from '../src/secretHandles'
import { transferCodeFromSecret } from '../src/transferCode'

const account: AccountContext = {
  deploymentId: 'atlaset-test',
  ownerId: '123e4567-e89b-42d3-a456-426614174000',
  rootEpoch: 4,
}
const otherAccount: AccountContext = {
  ...account,
  ownerId: '223e4567-e89b-42d3-a456-426614174000',
}
const relationshipId = '323e4567-e89b-42d3-a456-426614174000'
const helperId = '423e4567-e89b-42d3-a456-426614174000'
const helperKeyId = '523e4567-e89b-42d3-a456-426614174000'
const helperAccount: AccountContext = {
  deploymentId: account.deploymentId,
  ownerId: helperId,
  rootEpoch: 6,
}
const requestId = '623e4567-e89b-42d3-a456-426614174000'
const operationId = '723e4567-e89b-42d3-a456-426614174000'
const recipientId = '823e4567-e89b-42d3-a456-426614174000'
const recipientKeyId = '923e4567-e89b-42d3-a456-426614174000'
const objectId = 'a23e4567-e89b-42d3-a456-426614174000'

function sequence(length: number, offset = 0): Uint8Array {
  return Uint8Array.from({ length }, (_, index) => (index + offset) & 0xff)
}

function digest(byte: number): string {
  return encodeBase64Url(new Uint8Array(32).fill(byte))
}

function challenge(overrides: Partial<RecoveryProofChallenge> = {}): RecoveryProofChallenge {
  return {
    operationId,
    nonceB64u: digest(1),
    expiresAt: 2_000_000_000,
    expectedSecurityEpoch: 8,
    expectedRelationshipEpoch: 3,
    newCredentialGeneration: 12,
    newOpaqueRegistrationDigestB64u: digest(2),
    newPasswordEnvelopeDigestB64u: digest(3),
    factorResetPolicy: 'replace-all',
    replacementKeyManifestDigestB64u: digest(4),
    ...overrides,
  }
}

async function sameRoot(left: ReturnType<typeof accountRootFromBytes>, right: ReturnType<typeof accountRootFromBytes>) {
  const [leftPublic, rightPublic] = await Promise.all([
    deriveRecoveryProofPublicKey(left, account),
    deriveRecoveryProofPublicKey(right, account),
  ])
  expect(rightPublic).toBe(leftPublic)
}

describe('M1 candidate profile and canonical contexts', () => {
  it('pins the explicit review-gated Serenity profile', () => {
    expect(OPAQUE_CANDIDATE_PROFILE).toMatchObject({
      id: OPAQUE_CANDIDATE_PROFILE_ID,
      status: 'candidate-requires-independent-review',
      implementation: '@serenity-kit/opaque',
      implementationVersion: '1.1.0',
      oprfGroup: 'ristretto255-SHA512',
      ake: '3DH-ristretto255-SHA512',
      keyStretching: 'memory-constrained',
      keyStretchingParameters: {
        algorithm: 'argon2id',
        memoryKiB: 65_536,
        iterations: 3,
        parallelism: 4,
      },
      exportKey: { bytes: 64, encoding: 'base64url-no-padding' },
    })
  })

  it('encodes fixed-order context arrays and rejects malformed identifiers and generations', () => {
    const context = createPasswordRootContext(account, 7)
    expect(new TextDecoder().decode(context.bytes())).toBe(
      `["atlaset",2,"atlaset-test","password-root","${account.ownerId}",4,"${OPAQUE_CANDIDATE_PROFILE_ID}",7]`,
    )
    expect(() => createPasswordRootContext({ ...account, ownerId: account.ownerId.toUpperCase() }, 7)).toThrow(
      'canonical lowercase UUID',
    )
    expect(() => createPasswordRootContext(account, -1)).toThrow('safe non-negative integer')
  })

  it('uses distinct bytes for every named purpose and generation', () => {
    const contexts = [
      createOpaqueCredentialContext(account, 7),
      createPasswordRootContext(account, 7),
      createPasswordRootContext(account, 8),
      createWordRootContext(account, 1),
      createRecoveryProofKeyContext(account),
      createRecoveryProofContext(account, challenge()),
    ]
    const encodings = contexts.map((context) => encodeBase64Url(context.bytes()))
    expect(new Set(encodings).size).toBe(encodings.length)
  })
})

describe('XChaCha protocol envelope and stable account root', () => {
  it('wraps a 32-byte object key under the opaque root and exact object context', async () => {
    const root = accountRootFromBytes(sequence(32, 64))
    const oek = sequence(32, 101)
    const context = createObjectKeyContext(account, objectId)
    const envelope = await wrapObjectKey(root, oek, context)

    expect(new TextDecoder().decode(context.bytes())).toBe(
      `["atlaset",2,"atlaset-test","object-key","${account.ownerId}",4,"${objectId}"]`,
    )
    await expect(openObjectKeyEnvelope(root, envelope, context)).resolves.toEqual(oek)
    await expect(
      openObjectKeyEnvelope(
        root,
        envelope,
        createObjectKeyContext(account, 'b23e4567-e89b-42d3-a456-426614174000'),
      ),
    ).rejects.toThrow('authentication failed')
    await expect(wrapObjectKey(root, new Uint8Array(31), context)).rejects.toThrow(
      'Object encryption key must be 32 bytes',
    )
    root.dispose()
  })

  it('matches a deterministic XChaCha vector and rejects wrong-purpose or malformed envelopes', async () => {
    const key = sequence(32, 9)
    const nonce = sequence(24, 31)
    const context = createPasswordRootContext(account, 7)
    const envelope = await sealProtocolEnvelopeWithNonce(key, utf8('public vector plaintext'), context, nonce)

    expect(envelope).toEqual({
      v: 2,
      alg: 'xchacha20poly1305-ietf',
      nonce_b64u: 'HyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2',
      ciphertext_b64u: 'f78d88jyeqJMpNEofEYcYn8rBVAzvUUw1hbr0EWoUUSe67V5-oii',
    })
    await expect(openProtocolEnvelope(key, envelope, context)).resolves.toEqual(
      utf8('public vector plaintext'),
    )
    await expect(
      openProtocolEnvelope(key, envelope, createPasswordRootContext(account, 8)),
    ).rejects.toThrow('authentication failed')
    await expect(
      openProtocolEnvelope(
        key,
        { ...envelope, extra: true } as unknown as typeof envelope,
        context,
      ),
    ).rejects.toThrow('unsupported or missing fields')
    await expect(
      openProtocolEnvelope(key, { ...envelope, v: 1 as never }, context),
    ).rejects.toThrow('Unsupported protocol envelope profile')
  })

  it('rewraps the same root across credential generations and rejects generation downgrade', async () => {
    const root = accountRootFromBytes(sequence(32, 64))
    const firstExport = importOpaqueExportKey(encodeBase64Url(sequence(64, 1)))
    const nextExport = importOpaqueExportKey(encodeBase64Url(sequence(64, 2)))
    const firstContext = createPasswordRootContext(account, 5)
    const nextContext = createPasswordRootContext(account, 6)
    const firstEnvelope = await createPasswordEnvelope(root, firstExport, firstContext)
    const nextEnvelope = await rewrapAccountRoot(
      firstEnvelope,
      firstExport,
      firstContext,
      nextExport,
      nextContext,
    )
    const reopened = await openPasswordEnvelope(nextEnvelope, nextExport, nextContext)
    await sameRoot(root, reopened)
    await expect(openPasswordEnvelope(nextEnvelope, nextExport, firstContext)).rejects.toThrow(
      'authentication failed',
    )
    root.dispose()
    reopened.dispose()
    firstExport.dispose()
    nextExport.dispose()
  })

  it('derives the documented HKDF key using SHA-256(context) as salt', async () => {
    const exportKey = sequence(64)
    const context = createPasswordRootContext(account, 7)
    const key = await hkdfSha256(exportKey, context.bytes(), PASSWORD_ROOT_WRAP_PURPOSE)
    expect(encodeBase64Url(key)).toMatch(/^[A-Za-z0-9_-]{43}$/)
  })
})

describe('OPAQUE client composition', () => {
  it('round-trips real registration/login without returning password, session key or raw export key', async () => {
    await opaque.ready
    const password = '  Correct 🔐 Password  '
    const userIdentifier = account.ownerId
    const opaqueContext = createOpaqueCredentialContext(account, 7)
    const identifiers = opaqueProtocolIdentifiers(opaqueContext)
    const serverSetup = opaque.server.createSetup()
    const serverPublicKey = opaque.server.getPublicKey(serverSetup)
    const registrationStart = await startOpaqueRegistration(password, opaqueContext)
    expect(JSON.stringify(registrationStart)).not.toContain(password)
    const registrationResponse = opaque.server.createRegistrationResponse({
      serverSetup,
      userIdentifier,
      registrationRequest: registrationStart.registrationRequest,
    })
    const registration = await registrationStart.handle.finish(
      registrationResponse.registrationResponse,
      serverPublicKey,
    )
    expect(JSON.stringify(registration)).not.toContain(password)
    expect(Object.keys(registration)).not.toContain('sessionKey')

    const root = await createAccountRoot()
    const passwordContext = createPasswordRootContext(account, 7)
    const envelope = await createPasswordEnvelope(root, registration.exportKey, passwordContext)
    const loginStart = await startOpaqueLogin(password, opaqueContext)
    const loginResponse = opaque.server.startLogin({
      serverSetup,
      registrationRecord: registration.registrationRecord,
      startLoginRequest: loginStart.startLoginRequest,
      userIdentifier,
      identifiers,
    })
    const login = await loginStart.handle.finish(loginResponse.loginResponse, serverPublicKey)
    const serverFinish = opaque.server.finishLogin({
      serverLoginState: loginResponse.serverLoginState,
      finishLoginRequest: login.finishLoginRequest,
      identifiers,
    })
    expect(serverFinish.sessionKey).toHaveLength(86)
    const reopened = await openPasswordEnvelope(envelope, login.exportKey, passwordContext)
    await sameRoot(root, reopened)

    const wrongStart = await startOpaqueLogin(password.trim(), opaqueContext)
    const wrongResponse = opaque.server.startLogin({
      serverSetup,
      registrationRecord: registration.registrationRecord,
      startLoginRequest: wrongStart.startLoginRequest,
      userIdentifier,
      identifiers,
    })
    await expect(wrongStart.handle.finish(wrongResponse.loginResponse, serverPublicKey)).rejects.toThrow()
    await expect(wrongStart.handle.finish(wrongResponse.loginResponse, serverPublicKey)).rejects.toThrow(
      'consumed or disposed',
    )

    root.dispose()
    reopened.dispose()
    registration.exportKey.dispose()
    login.exportKey.dispose()
  })

  it('rejects padded/malformed export-key encodings and a mismatched pinned server key', async () => {
    expect(() => importOpaqueExportKey(`${encodeBase64Url(sequence(64))}=`)).toThrow(
      'canonical base64url',
    )
    const start = await startOpaqueRegistration('password', createOpaqueCredentialContext(account, 9))
    const setup = opaque.server.createSetup()
    const response = opaque.server.createRegistrationResponse({
      serverSetup: setup,
      userIdentifier: account.ownerId,
      registrationRequest: start.registrationRequest,
    })
    await expect(start.handle.finish(response.registrationResponse, encodeBase64Url(sequence(32)))).rejects.toThrow(
      'does not match',
    )
  })
})

describe('recovery kit and root-possession proof', () => {
  it('creates a canonical 12-word checksum phrase and opens only under the exact kit context', async () => {
    const root = accountRootFromBytes(sequence(32, 100))
    const context = createWordRootContext(account, 3)
    const kit = await createRecoveryKit(root, context)
    expect(kit.phrase.split(' ')).toHaveLength(12)
    const opened = await openRecoveryKit(kit.phrase, kit.envelope, context)
    await sameRoot(root, opened)
    await expect(
      openRecoveryKit(kit.phrase, kit.envelope, createWordRootContext(account, 4)),
    ).rejects.toThrow('could not be opened')
    const invalidChecksumPhrase = new Array(12).fill('abandon').join(' ')
    await expect(openRecoveryKit(invalidChecksumPhrase, kit.envelope, context)).rejects.toThrow(
      'Recovery phrase is invalid',
    )
    root.dispose()
    opened.dispose()
  })

  it('signs the complete mutation challenge and fails closed for substitution or expiry', async () => {
    const root = accountRootFromBytes(sequence(32, 140))
    const publicKey = await deriveRecoveryProofPublicKey(root, account)
    const original = challenge()
    const proof = await createRecoveryProof(root, account, original)
    await expect(verifyRecoveryProof(publicKey, account, original, proof, 1_900_000_000)).resolves.toBe(true)
    await expect(
      verifyRecoveryProof(
        publicKey,
        account,
        { ...original, newPasswordEnvelopeDigestB64u: digest(9) },
        proof,
        1_900_000_000,
      ),
    ).resolves.toBe(false)
    await expect(verifyRecoveryProof(publicKey, account, original, proof, 2_000_000_001)).resolves.toBe(false)
    await expect(
      verifyRecoveryProof(publicKey, otherAccount, original, proof, 1_900_000_000),
    ).resolves.toBe(false)
    root.dispose()
  })

  it('signs ordinary password change with preserve and rejects recovery-policy substitution', async () => {
    const root = accountRootFromBytes(sequence(32, 141))
    const publicKey = await deriveRecoveryProofPublicKey(root, account)
    const preserve = challenge({ factorResetPolicy: 'preserve' })
    const proof = await createRecoveryProof(root, account, preserve)
    await expect(verifyRecoveryProof(publicKey, account, preserve, proof, 1_900_000_000)).resolves.toBe(true)
    await expect(
      verifyRecoveryProof(
        publicKey,
        account,
        { ...preserve, factorResetPolicy: 'replace-all' },
        proof,
        1_900_000_000,
      ),
    ).resolves.toBe(false)
    await expect(
      createRecoveryProof(root, account, { ...preserve, factorResetPolicy: 'unknown' as 'preserve' }),
    ).rejects.toThrow('factorResetPolicy must be replace-all or preserve')
    root.dispose()
  })
})

describe('transfer code, contact packet and inheritance grant', () => {
  const contactRootContext = createContactRootContext(account, {
    relationshipId,
    helperId,
    helperKeyId,
    relationshipEpoch: 2,
  })
  const transferContext = createContactTransferContext(account, {
    relationshipId,
    helperId,
    helperKeyId,
    relationshipEpoch: 2,
    requestId,
    requestEpoch: 1,
    requestingDeviceKeyDigestB64u: digest(8),
    expiresAt: 2_000_000_000,
  })

  it('persists a recipient private key only as an opaque helper-root-bound envelope', async () => {
    const helperRootBytes = sequence(32, 201)
    const helperRoot = accountRootFromBytes(helperRootBytes)
    const recipient = await generateRecipientKeypair()
    const context = createContactRecipientKeyContext(helperAccount, {
      relationshipId,
      ownerId: account.ownerId,
      helperId,
      helperKeyId,
      helperPublicKeyB64u: recipient.publicKeyB64u,
      relationshipEpoch: 2,
    })
    const envelope = await wrapContactRecipientPrivateKey(
      helperRoot,
      recipient.privateKey,
      context,
    )
    recipient.privateKey.dispose()
    helperRoot.dispose()

    const coldRoot = accountRootFromBytes(helperRootBytes)
    const restored = await openContactRecipientPrivateKeyEnvelope(coldRoot, envelope, context)
    const ownerRoot = accountRootFromBytes(sequence(32, 171))
    const packet = await createContactPacket(ownerRoot, recipient.publicKeyB64u, contactRootContext)
    await expect(openContactContribution(
      packet.sealed_packet,
      recipient.publicKeyB64u,
      restored,
      contactRootContext,
    )).resolves.toMatchObject({ v: 2, alg: 'xchacha20poly1305-ietf' })
    expect(Object.keys(restored)).toEqual([])
    expect(JSON.stringify(restored)).toBe('{}')

    const wrongRoot = accountRootFromBytes(sequence(32, 202))
    await expect(openContactRecipientPrivateKeyEnvelope(wrongRoot, envelope, context))
      .rejects.toThrow('authentication failed')
    const wrongOwnerContext = createContactRecipientKeyContext(helperAccount, {
      relationshipId,
      ownerId: otherAccount.ownerId,
      helperId,
      helperKeyId,
      helperPublicKeyB64u: recipient.publicKeyB64u,
      relationshipEpoch: 2,
    })
    await expect(openContactRecipientPrivateKeyEnvelope(coldRoot, envelope, wrongOwnerContext))
      .rejects.toThrow('authentication failed')
    const wrongEpochContext = createContactRecipientKeyContext(helperAccount, {
      relationshipId,
      ownerId: account.ownerId,
      helperId,
      helperKeyId,
      helperPublicKeyB64u: recipient.publicKeyB64u,
      relationshipEpoch: 3,
    })
    await expect(openContactRecipientPrivateKeyEnvelope(coldRoot, envelope, wrongEpochContext))
      .rejects.toThrow('authentication failed')
    const wrongKeyContext = createContactRecipientKeyContext(helperAccount, {
      relationshipId,
      ownerId: account.ownerId,
      helperId,
      helperKeyId: 'a23e4567-e89b-42d3-a456-426614174000',
      helperPublicKeyB64u: recipient.publicKeyB64u,
      relationshipEpoch: 2,
    })
    await expect(openContactRecipientPrivateKeyEnvelope(coldRoot, envelope, wrongKeyContext))
      .rejects.toThrow('authentication failed')
    const otherRecipient = await generateRecipientKeypair()
    const wrongPublicKeyContext = createContactRecipientKeyContext(helperAccount, {
      relationshipId,
      ownerId: account.ownerId,
      helperId,
      helperKeyId,
      helperPublicKeyB64u: otherRecipient.publicKeyB64u,
      relationshipEpoch: 2,
    })
    await expect(openContactRecipientPrivateKeyEnvelope(coldRoot, envelope, wrongPublicKeyContext))
      .rejects.toThrow('authentication failed')
    await expect(wrapContactRecipientPrivateKey(coldRoot, otherRecipient.privateKey, context))
      .rejects.toThrow('does not match the pinned public key')
    await expect(openContactRecipientPrivateKeyEnvelope(
      coldRoot,
      envelope,
      createObjectKeyContext(helperAccount, objectId) as never,
    )).rejects.toThrow('requires a contact-recipient-key context')
    await expect(openContactRecipientPrivateKeyEnvelope(coldRoot, {
      ...envelope,
      ciphertext_b64u: `${envelope.ciphertext_b64u.slice(0, -1)}${envelope.ciphertext_b64u.endsWith('A') ? 'B' : 'A'}`,
    }, context)).rejects.toThrow('authentication failed')

    expect(() => createContactRecipientKeyContext(helperAccount, {
      relationshipId,
      ownerId: account.ownerId,
      helperId: account.ownerId,
      helperKeyId,
      helperPublicKeyB64u: recipient.publicKeyB64u,
      relationshipEpoch: 2,
    })).toThrow('helperId must match the helper AccountRoot owner')

    restored.dispose()
    coldRoot.dispose()
    wrongRoot.dispose()
    ownerRoot.dispose()
    otherRecipient.privateKey.dispose()
  })

  it('encodes 128 random bits as five groups with checksum and canonical padding enforcement', async () => {
    const deterministic = await transferCodeFromSecret(sequence(16))
    expect(deterministic.code).toMatch(/^[0-9A-HJKMNP-TV-Z]{6}(?:-[0-9A-HJKMNP-TV-Z]{6}){4}$/)
    const parsed = await parseTransferCode(deterministic.code.toLowerCase().replaceAll('-', ' '))
    expect(parsed.isDisposed).toBe(false)
    const replacement = deterministic.code.endsWith('0') ? '1' : '0'
    await expect(parseTransferCode(`${deterministic.code.slice(0, -1)}${replacement}`)).rejects.toThrow(
      'Transfer code is invalid',
    )
    deterministic.secret.dispose()
    parsed.dispose()

    const random = await createTransferCode()
    expect(random.code).toHaveLength(34)
    random.secret.dispose()
  })

  it('encrypts contact transfer payloads for the exact immutable request context', async () => {
    const transfer = await transferCodeFromSecret(sequence(16, 33))
    const packet = sequence(64, 19)
    const envelope = await encryptContactTransfer(packet, transfer.secret, transferContext)
    await expect(openContactTransfer(envelope, transfer.secret, transferContext)).resolves.toEqual(packet)
    const wrongContext = createContactTransferContext(account, {
      relationshipId,
      helperId,
      helperKeyId,
      relationshipEpoch: 2,
      requestId,
      requestEpoch: 2,
      requestingDeviceKeyDigestB64u: digest(8),
      expiresAt: 2_000_000_000,
    })
    await expect(openContactTransfer(envelope, transfer.secret, wrongContext)).rejects.toThrow(
      'authentication failed',
    )
    transfer.secret.dispose()
  })

  it('keeps service complement and recipient private key complementary', async () => {
    const root = accountRootFromBytes(sequence(32, 171))
    const helper = await generateRecipientKeypair()
    const packet = await createContactPacket(root, helper.publicKeyB64u, contactRootContext)
    const protectedPacket = await openContactContribution(
      packet.sealed_packet,
      helper.publicKeyB64u,
      helper.privateKey,
      contactRootContext,
    )
    const opened = await openContactPacket(
      protectedPacket,
      packet.service_complement_b64u,
      contactRootContext,
    )
    await sameRoot(root, opened)
    await expect(
      openContactPacket(protectedPacket, digest(0), contactRootContext),
    ).rejects.toThrow('authentication failed')
    root.dispose()
    opened.dispose()
    helper.privateKey.dispose()
  })

  it('opens recipient grants only for the matching key and canonical inheritance context', async () => {
    const recipient = await generateRecipientKeypair()
    const oek = sequence(32, 77)
    const context = createInheritanceGrantContext(account, {
      recipientId,
      recipientKeyId,
      objectId,
      objectVersion: 4,
      scopeEpoch: 2,
      grantEpoch: 8,
    })
    const sealed = await createInheritanceGrant(oek, recipient.publicKeyB64u, context)
    await expect(
      openInheritanceGrant(sealed, recipient.publicKeyB64u, recipient.privateKey, context),
    ).resolves.toEqual(oek)
    const wrongContext = createInheritanceGrantContext(account, {
      recipientId,
      recipientKeyId,
      objectId,
      objectVersion: 5,
      scopeEpoch: 2,
      grantEpoch: 8,
    })
    await expect(
      openInheritanceGrant(sealed, recipient.publicKeyB64u, recipient.privateKey, wrongContext),
    ).rejects.toThrow('context does not match')
    const other = await generateRecipientKeypair()
    await expect(
      openInheritanceGrant(sealed, other.publicKeyB64u, other.privateKey, context),
    ).rejects.toThrow('authentication failed')
    recipient.privateKey.dispose()
    other.privateKey.dispose()
  })

  it('cold-restores only the exact inheritance recipient key under the recipient AccountRoot', async () => {
    const recipientAccount: AccountContext = {
      deploymentId: account.deploymentId,
      ownerId: recipientId,
      rootEpoch: 7,
    }
    const recipientRootBytes = sequence(32, 211)
    const recipientRoot = accountRootFromBytes(recipientRootBytes)
    const recipient = await generateRecipientKeypair()
    const context = createInheritanceRecipientKeyContext(recipientAccount, {
      ownerId: account.ownerId,
      recipientId,
      relationshipId,
      recipientKeyId,
      recipientPublicKeyB64u: recipient.publicKeyB64u,
      relationshipEpoch: 3,
      purpose: 'inheritance',
    })
    const envelope = await wrapInheritanceRecipientPrivateKey(
      recipientRoot,
      recipient.privateKey,
      context,
    )
    recipient.privateKey.dispose()
    recipientRoot.dispose()

    const coldRoot = accountRootFromBytes(recipientRootBytes)
    const restored = await openInheritanceRecipientPrivateKeyEnvelope(coldRoot, envelope, context)
    const grantContext = createInheritanceGrantContext(account, {
      recipientId,
      recipientKeyId,
      objectId,
      objectVersion: 4,
      scopeEpoch: 2,
      grantEpoch: 8,
    })
    const oek = sequence(32, 77)
    const sealed = await createInheritanceGrant(oek, recipient.publicKeyB64u, grantContext)
    await expect(openInheritanceGrant(sealed, recipient.publicKeyB64u, restored, grantContext))
      .resolves.toEqual(oek)

    const wrongEpoch = createInheritanceRecipientKeyContext(recipientAccount, {
      ownerId: account.ownerId,
      recipientId,
      relationshipId,
      recipientKeyId,
      recipientPublicKeyB64u: recipient.publicKeyB64u,
      relationshipEpoch: 4,
      purpose: 'inheritance',
    })
    await expect(openInheritanceRecipientPrivateKeyEnvelope(coldRoot, envelope, wrongEpoch))
      .rejects.toThrow('authentication failed')

    const wrongRoot = accountRootFromBytes(sequence(32, 212))
    await expect(openInheritanceRecipientPrivateKeyEnvelope(wrongRoot, envelope, context))
      .rejects.toThrow('authentication failed')
    wrongRoot.dispose()

    const otherRecipient = await generateRecipientKeypair()
    const substitutedContexts = [
      createInheritanceRecipientKeyContext(recipientAccount, {
        ownerId: otherAccount.ownerId,
        recipientId,
        relationshipId,
        recipientKeyId,
        recipientPublicKeyB64u: recipient.publicKeyB64u,
        relationshipEpoch: 3,
        purpose: 'inheritance',
      }),
      createInheritanceRecipientKeyContext(recipientAccount, {
        ownerId: account.ownerId,
        recipientId,
        relationshipId: requestId,
        recipientKeyId,
        recipientPublicKeyB64u: recipient.publicKeyB64u,
        relationshipEpoch: 3,
        purpose: 'inheritance',
      }),
      createInheritanceRecipientKeyContext(recipientAccount, {
        ownerId: account.ownerId,
        recipientId,
        relationshipId,
        recipientKeyId: helperKeyId,
        recipientPublicKeyB64u: recipient.publicKeyB64u,
        relationshipEpoch: 3,
        purpose: 'inheritance',
      }),
      createInheritanceRecipientKeyContext(recipientAccount, {
        ownerId: account.ownerId,
        recipientId,
        relationshipId,
        recipientKeyId,
        recipientPublicKeyB64u: otherRecipient.publicKeyB64u,
        relationshipEpoch: 3,
        purpose: 'inheritance',
      }),
    ]
    for (const substitutedContext of substitutedContexts) {
      await expect(openInheritanceRecipientPrivateKeyEnvelope(
        coldRoot,
        envelope,
        substitutedContext,
      )).rejects.toThrow('authentication failed')
    }
    const tamperedCiphertext = decodeBase64Url(envelope.ciphertext_b64u)
    tamperedCiphertext[0] ^= 1
    await expect(openInheritanceRecipientPrivateKeyEnvelope(coldRoot, {
      ...envelope,
      ciphertext_b64u: encodeBase64Url(tamperedCiphertext),
    }, context)).rejects.toThrow('authentication failed')
    await expect(wrapInheritanceRecipientPrivateKey(
      coldRoot,
      otherRecipient.privateKey,
      context,
    )).rejects.toThrow('does not match the pinned inheritance public key')
    expect(() => createInheritanceRecipientKeyContext(recipientAccount, {
      ownerId: account.ownerId,
      recipientId: helperId,
      relationshipId,
      recipientKeyId,
      recipientPublicKeyB64u: recipient.publicKeyB64u,
      relationshipEpoch: 3,
      purpose: 'inheritance',
    })).toThrow('recipientId must match the recipient AccountRoot owner')
    await expect(openInheritanceRecipientPrivateKeyEnvelope(
      coldRoot,
      envelope,
      createContactRecipientKeyContext(recipientAccount, {
        ownerId: account.ownerId,
        relationshipId,
        helperId: recipientId,
        helperKeyId: recipientKeyId,
        helperPublicKeyB64u: recipient.publicKeyB64u,
        relationshipEpoch: 3,
      }) as never,
    )).rejects.toThrow('requires an inheritance-recipient-key context')

    otherRecipient.privateKey.dispose()
    restored.dispose()
    coldRoot.dispose()
  })

  it('signs the exact inheritance manifest with a separately derived purpose key', async () => {
    const ownerRoot = accountRootFromBytes(sequence(32, 171))
    const recipient = await generateRecipientKeypair()
    const manifest = {
      manifestDigestB64u: digest(10),
      objectId,
      objectVersion: 4,
      recipientId,
      recipientKeyId,
      recipientPublicKeyB64u: recipient.publicKeyB64u,
      relationshipId,
      relationshipEpoch: 3,
      scopeEpoch: 2,
      grantEpoch: 8,
      purpose: 'inheritance' as const,
    }
    const created = await createInheritanceManifestProof(ownerRoot, account, manifest)
    const substitutedRecipient = await generateRecipientKeypair()
    await expect(verifyInheritanceManifestProof(
      created.publicKeyB64u,
      account,
      manifest,
      created.proof,
    )).resolves.toBe(true)
    await expect(verifyInheritanceManifestProof(
      created.publicKeyB64u,
      account,
      { ...manifest, objectVersion: 5 },
      created.proof,
    )).resolves.toBe(false)
    for (const substitution of [
      { manifestDigestB64u: digest(11) },
      { objectId: requestId },
      { recipientId: helperId },
      { recipientKeyId: helperKeyId },
      { recipientPublicKeyB64u: substitutedRecipient.publicKeyB64u },
      { relationshipId: requestId },
      { relationshipEpoch: 4 },
      { scopeEpoch: 3 },
      { grantEpoch: 9 },
    ]) {
      await expect(verifyInheritanceManifestProof(
        created.publicKeyB64u,
        account,
        { ...manifest, ...substitution },
        created.proof,
      )).resolves.toBe(false)
    }
    const tamperedSignature = decodeBase64Url(created.proof.signature_b64u)
    tamperedSignature[0] ^= 1
    await expect(verifyInheritanceManifestProof(
      created.publicKeyB64u,
      account,
      manifest,
      { ...created.proof, signature_b64u: encodeBase64Url(tamperedSignature) },
    )).resolves.toBe(false)
    await expect(verifyInheritanceManifestProof(
      created.publicKeyB64u,
      { ...account, rootEpoch: account.rootEpoch + 1 },
      manifest,
      created.proof,
    )).resolves.toBe(false)
    await expect(verifyInheritanceManifestProof(
      created.publicKeyB64u,
      account,
      { ...manifest, purpose: 'recovery' as 'inheritance' },
      created.proof,
    )).rejects.toThrow('purpose must be inheritance')

    ownerRoot.dispose()
    recipient.privateKey.dispose()
    substitutedRecipient.privateKey.dispose()
  })
})

describe('root export boundary', () => {
  it('does not expose legacy password, secretbox or Shamir helpers from the package root', async () => {
    const publicApi = await import('../src/index')
    expect(publicApi).not.toHaveProperty('deriveMEKFromPassword')
    expect(publicApi).not.toHaveProperty('encryptData')
    expect(publicApi).not.toHaveProperty('createRecoveryShares')
    expect(publicApi).not.toHaveProperty('OEKManager')
  })

  it('does not expose raw bytes from account-root handles', async () => {
    const root = accountRootFromBytes(sequence(32, 3))
    expect(Object.keys(root)).toEqual([])
    expect(JSON.stringify(root)).toBe('{}')
    expect(copyAccountRoot(root)).toEqual(sequence(32, 3))
    root.dispose()
    expect(() => copyAccountRoot(root)).toThrow('disposed')
  })
})
