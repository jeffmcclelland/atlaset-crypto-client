import * as opaque from '@serenity-kit/opaque'
import vectorsJson from '../../vectors/recovery-v2-candidate-v1.json'
import {
  createAccountRoot,
  createContactTransferContext,
  createContactRecipientKeyContext,
  createInheritanceGrantContext,
  createInheritanceRecipientKeyContext,
  createMigrationRecipientGrantContext,
  createMigrationSecretContext,
  createOpaqueCredentialContext,
  createObjectKeyContext,
  createPasswordEnvelope,
  createPasswordRootContext,
  createRecoveryProof,
  createWordRootContext,
  deriveRecoveryProofPublicKey,
  generateRecoveryV2CandidateVectors,
  importOpaqueExportKey,
  importRecipientPrivateKey,
  openContactTransfer,
  openContactRecipientPrivateKeyEnvelope,
  openInheritanceGrant,
  openInheritanceRecipientPrivateKeyEnvelope,
  openContextBoundGrant,
  openMigratedSharingPrivateKeyEnvelope,
  openObjectKeyEnvelope,
  openPasswordEnvelope,
  openRecoveryKit,
  opaqueProtocolIdentifiers,
  parseTransferCode,
  startOpaqueLogin,
  startOpaqueRegistration,
  verifyRecoveryProof,
  verifyInheritanceManifestProof,
  type ProtocolEnvelopeV2,
  type RecoveryProofV2,
  type SealedGrantV2,
} from '../../src/index'
import { decodeBase64Url } from '../../src/protocolEncoding'
import { accountRootFromBytes } from '../../src/accountRoot'

type CandidateVectors = Awaited<ReturnType<typeof generateRecoveryV2CandidateVectors>>
const vectors = vectorsJson as unknown as CandidateVectors

declare global {
  interface Window {
    __atlasetVectorResult?: Promise<{
      ok: boolean
      checks?: string[]
      error?: string
    }>
  }
}

async function run() {
  const checks: string[] = []
  const check = (name: string, condition: boolean) => {
    if (!condition) throw new Error(`Browser vector check failed: ${name}`)
    checks.push(name)
  }

  const regenerated = await generateRecoveryV2CandidateVectors()
  check('deterministic vector regeneration', JSON.stringify(regenerated) === JSON.stringify(vectors))

  const exportKey = importOpaqueExportKey(vectors.inputs.opaqueExportKeyB64u)
  const passwordRoot = await openPasswordEnvelope(
    vectors.passwordRoot.envelope as ProtocolEnvelopeV2,
    exportKey,
    createPasswordRootContext(vectors.account, vectors.passwordRoot.credentialGeneration),
  )
  const wordRoot = await openRecoveryKit(
    vectors.recoveryKit.phrase,
    vectors.recoveryKit.envelope as ProtocolEnvelopeV2,
    createWordRootContext(vectors.account, vectors.recoveryKit.kitEpoch),
  )
  check(
    'password envelope root proof key',
    (await deriveRecoveryProofPublicKey(passwordRoot, vectors.account)) ===
      vectors.recoveryProof.publicKeyB64u,
  )
  check(
    'word envelope root proof key',
    (await deriveRecoveryProofPublicKey(wordRoot, vectors.account)) ===
      vectors.recoveryProof.publicKeyB64u,
  )
  const objectOek = await openObjectKeyEnvelope(
    passwordRoot,
    vectors.objectKey.envelope as ProtocolEnvelopeV2,
    createObjectKeyContext(vectors.account, vectors.objectKey.objectId),
  )
  check(
    'root-bound object-key envelope',
    JSON.stringify([...objectOek]) === JSON.stringify([...decodeBase64Url(vectors.inputs.objectOekB64u)]),
  )
  check(
    'recovery proof verification',
    await verifyRecoveryProof(
      vectors.recoveryProof.publicKeyB64u,
      vectors.account,
      vectors.recoveryProof.challenge,
      vectors.recoveryProof.proof as RecoveryProofV2,
      1_900_000_000,
    ),
  )
  const preserveChallenge = {
    ...vectors.recoveryProof.challenge,
    factorResetPolicy: 'preserve' as const,
  }
  const preserveProof = await createRecoveryProof(passwordRoot, vectors.account, preserveChallenge)
  check(
    'password-change preserve proof verification',
    await verifyRecoveryProof(
      vectors.recoveryProof.publicKeyB64u,
      vectors.account,
      preserveChallenge,
      preserveProof,
      1_900_000_000,
    ),
  )
  check(
    'password-change proof rejects replace-all substitution',
    !(await verifyRecoveryProof(
      vectors.recoveryProof.publicKeyB64u,
      vectors.account,
      { ...preserveChallenge, factorResetPolicy: 'replace-all' },
      preserveProof,
      1_900_000_000,
    )),
  )

  const transferSecret = await parseTransferCode(vectors.contactTransfer.code)
  const transferPayload = await openContactTransfer(
    vectors.contactTransfer.envelope as ProtocolEnvelopeV2,
    transferSecret,
    createContactTransferContext(vectors.account, {
      relationshipId: '323e4567-e89b-42d3-a456-426614174000',
      helperId: '423e4567-e89b-42d3-a456-426614174000',
      helperKeyId: '523e4567-e89b-42d3-a456-426614174000',
      relationshipEpoch: 2,
      requestId: '623e4567-e89b-42d3-a456-426614174000',
      requestEpoch: 1,
      requestingDeviceKeyDigestB64u: 'CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg',
      expiresAt: 2_000_000_000,
    }),
  )
  check(
    'contact transfer vector',
    JSON.stringify([...transferPayload]) ===
      JSON.stringify([...decodeBase64Url(vectors.inputs.transferPayloadB64u)]),
  )

  const recipientPrivateKey = importRecipientPrivateKey(vectors.inputs.recipientPrivateKeyB64u)
  const oek = await openInheritanceGrant(
    vectors.inheritanceGrant.sealed as SealedGrantV2,
    vectors.inputs.recipientPublicKeyB64u,
    recipientPrivateKey,
    createInheritanceGrantContext(vectors.account, {
      recipientId: '823e4567-e89b-42d3-a456-426614174000',
      recipientKeyId: '923e4567-e89b-42d3-a456-426614174000',
      objectId: 'a23e4567-e89b-42d3-a456-426614174000',
      objectVersion: 4,
      scopeEpoch: 2,
      grantEpoch: 8,
    }),
  )
  check(
    'recipient sealed-box vector',
    JSON.stringify([...oek]) === JSON.stringify([...decodeBase64Url(vectors.inputs.objectOekB64u)]),
  )

  const helperRoot = accountRootFromBytes(decodeBase64Url(vectors.inputs.helperRootB64u))
  const contactRecipient = vectors.contactRecipientKey
  const restoredRecipientKey = await openContactRecipientPrivateKeyEnvelope(
    helperRoot,
    contactRecipient.envelope as ProtocolEnvelopeV2,
    createContactRecipientKeyContext(contactRecipient.helperAccount, {
      relationshipId: contactRecipient.relationshipId,
      ownerId: contactRecipient.ownerId,
      helperId: contactRecipient.helperId,
      helperKeyId: contactRecipient.helperKeyId,
      helperPublicKeyB64u: contactRecipient.helperPublicKeyB64u,
      relationshipEpoch: contactRecipient.relationshipEpoch,
    }),
  )
  const reopenedRecipientOek = await openInheritanceGrant(
    vectors.inheritanceGrant.sealed as SealedGrantV2,
    contactRecipient.helperPublicKeyB64u,
    restoredRecipientKey,
    createInheritanceGrantContext(vectors.account, {
      recipientId: '823e4567-e89b-42d3-a456-426614174000',
      recipientKeyId: '923e4567-e89b-42d3-a456-426614174000',
      objectId: 'a23e4567-e89b-42d3-a456-426614174000',
      objectVersion: 4,
      scopeEpoch: 2,
      grantEpoch: 8,
    }),
  )
  check(
    'helper-root-bound recipient private-key envelope',
    Object.keys(restoredRecipientKey).length === 0 &&
      JSON.stringify([...reopenedRecipientOek]) === JSON.stringify([...decodeBase64Url(vectors.inputs.objectOekB64u)]),
  )

  const inheritanceRecipient = vectors.inheritanceRecipientKey
  const inheritanceRecipientRoot = accountRootFromBytes(
    decodeBase64Url(vectors.inputs.inheritanceRecipientRootB64u),
  )
  const restoredInheritanceRecipientKey = await openInheritanceRecipientPrivateKeyEnvelope(
    inheritanceRecipientRoot,
    inheritanceRecipient.envelope as ProtocolEnvelopeV2,
    createInheritanceRecipientKeyContext(inheritanceRecipient.recipientAccount, {
      ownerId: inheritanceRecipient.ownerId,
      recipientId: inheritanceRecipient.recipientId,
      relationshipId: inheritanceRecipient.relationshipId,
      recipientKeyId: inheritanceRecipient.recipientKeyId,
      recipientPublicKeyB64u: inheritanceRecipient.recipientPublicKeyB64u,
      relationshipEpoch: inheritanceRecipient.relationshipEpoch,
      purpose: inheritanceRecipient.purpose,
    }),
  )
  const inheritanceRecipientOek = await openInheritanceGrant(
    inheritanceRecipient.grant as SealedGrantV2,
    inheritanceRecipient.recipientPublicKeyB64u,
    restoredInheritanceRecipientKey,
    createInheritanceGrantContext(vectors.account, {
      recipientId: inheritanceRecipient.recipientId,
      recipientKeyId: inheritanceRecipient.recipientKeyId,
      objectId: vectors.objectKey.objectId,
      objectVersion: 4,
      scopeEpoch: 2,
      grantEpoch: 8,
    }),
  )
  check(
    'inheritance recipient-root-bound private-key envelope',
    Object.keys(restoredInheritanceRecipientKey).length === 0 &&
      JSON.stringify([...inheritanceRecipientOek]) ===
        JSON.stringify([...decodeBase64Url(vectors.inputs.objectOekB64u)]),
  )
  check(
    'inheritance manifest proof',
    await verifyInheritanceManifestProof(
      vectors.inheritanceManifestProof.publicKeyB64u,
      vectors.account,
      vectors.inheritanceManifestProof.challenge,
      vectors.inheritanceManifestProof.proof,
    ),
  )
  check(
    'inheritance manifest rejects grant-epoch substitution',
    !(await verifyInheritanceManifestProof(
      vectors.inheritanceManifestProof.publicKeyB64u,
      vectors.account,
      { ...vectors.inheritanceManifestProof.challenge, grantEpoch: 9 },
      vectors.inheritanceManifestProof.proof,
    )),
  )

  const migration = vectors.migration
  const migratedSharingPrivateKey = await openMigratedSharingPrivateKeyEnvelope(
    passwordRoot,
    migration.sharingHierarchy.privateKeyEnvelope as ProtocolEnvelopeV2,
    createMigrationSecretContext(vectors.account, {
      ...migration.binding,
      secretKind: 'sharing-private-key',
      family: 'sharing_private_key',
      objectId: vectors.account.ownerId,
      objectVersion: 1,
      publicKeyB64u: migration.sharingHierarchy.publicKeyB64u,
    }),
  )
  check(
    'migration sharing key remains an opaque package handle',
    Object.keys(migratedSharingPrivateKey).length === 0 &&
      JSON.stringify(migratedSharingPrivateKey) === '{}',
  )
  const migratedRecipientOek = await openContextBoundGrant(
    migration.recipientGrant.sealed as SealedGrantV2,
    migration.recipientGrant.recipientPublicKeyB64u,
    restoredInheritanceRecipientKey,
    createMigrationRecipientGrantContext(vectors.account, {
      ...migration.binding,
      family: 'content_item',
      objectId: migration.recipientGrant.objectId,
      objectVersion: migration.recipientGrant.objectVersion,
      recipientId: migration.recipientGrant.recipientId,
      recipientKeyId: migration.recipientGrant.recipientKeyId,
      recipientPublicKeyB64u: migration.recipientGrant.recipientPublicKeyB64u,
    }),
  )
  check(
    'migration staged grant is bound to the exact catalogue and recipient',
    JSON.stringify([...migratedRecipientOek]) ===
      JSON.stringify([...decodeBase64Url(vectors.inputs.objectOekB64u)]),
  )

  await opaque.ready
  const password = '  Browser OPAQUE 🔐 vector  '
  const opaqueContext = createOpaqueCredentialContext(vectors.account, 13)
  const identifiers = opaqueProtocolIdentifiers(opaqueContext)
  const setup = opaque.server.createSetup()
  const serverPublicKey = opaque.server.getPublicKey(setup)
  const registrationStart = await startOpaqueRegistration(password, opaqueContext)
  const registrationResponse = opaque.server.createRegistrationResponse({
    serverSetup: setup,
    userIdentifier: vectors.account.ownerId,
    registrationRequest: registrationStart.registrationRequest,
  })
  const registration = await registrationStart.handle.finish(
    registrationResponse.registrationResponse,
    serverPublicKey,
  )
  const liveRoot = await createAccountRoot()
  const livePasswordContext = createPasswordRootContext(vectors.account, 13)
  const liveEnvelope = await createPasswordEnvelope(
    liveRoot,
    registration.exportKey,
    livePasswordContext,
  )
  const loginStart = await startOpaqueLogin(password, opaqueContext)
  const loginResponse = opaque.server.startLogin({
    serverSetup: setup,
    registrationRecord: registration.registrationRecord,
    startLoginRequest: loginStart.startLoginRequest,
    userIdentifier: vectors.account.ownerId,
    identifiers,
  })
  const login = await loginStart.handle.finish(loginResponse.loginResponse, serverPublicKey)
  opaque.server.finishLogin({
    serverLoginState: loginResponse.serverLoginState,
    finishLoginRequest: login.finishLoginRequest,
    identifiers,
  })
  const reopenedLiveRoot = await openPasswordEnvelope(
    liveEnvelope,
    login.exportKey,
    livePasswordContext,
  )
  check(
    'real browser OPAQUE export-key/root interoperability',
    (await deriveRecoveryProofPublicKey(liveRoot, vectors.account)) ===
      (await deriveRecoveryProofPublicKey(reopenedLiveRoot, vectors.account)),
  )

  exportKey.dispose()
  passwordRoot.dispose()
  wordRoot.dispose()
  transferSecret.dispose()
  recipientPrivateKey.dispose()
  restoredRecipientKey.dispose()
  helperRoot.dispose()
  restoredInheritanceRecipientKey.dispose()
  migratedSharingPrivateKey.dispose()
  inheritanceRecipientRoot.dispose()
  registration.exportKey.dispose()
  login.exportKey.dispose()
  liveRoot.dispose()
  reopenedLiveRoot.dispose()

  return { ok: true, checks }
}

window.__atlasetVectorResult = run().catch((error: unknown) => ({
  ok: false,
  error: error instanceof Error ? error.message : 'Unknown browser vector failure',
}))
