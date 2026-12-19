import { createServer } from 'node:http'
import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { chromium } from 'playwright'
import { verifyBrowserRelease } from './browser-release-verify-lib.mjs'

const releaseDir = resolve(process.cwd(), 'browser-release')
const { manifest } = await verifyBrowserRelease({ releaseDir })
const artifact = await readFile(resolve(releaseDir, manifest.artifact.file))
const observations = []

const server = createServer((request, response) => {
  const url = new URL(request.url ?? '/', 'http://127.0.0.1')
  observations.push(url.pathname)
  if (url.pathname === '/valid' || url.pathname === '/tampered' || url.pathname === '/missing') {
    const assetPath = url.pathname === '/missing' ? '/missing-asset.js' : '/asset.js'
    response.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'none'",
      'Cache-Control': 'no-store',
    })
    response.end(`<!doctype html><meta charset="utf-8"><script src="${assetPath}" integrity="${manifest.artifact.integrity}"></script>`)
    return
  }
  if (url.pathname === '/asset.js') {
    response.writeHead(200, { 'Content-Type': 'application/javascript', 'Cache-Control': 'no-store' })
    response.end(request.headers.referer?.endsWith('/tampered')
      ? Buffer.concat([artifact, Buffer.from('\n/* tampered */\n')])
      : artifact)
    return
  }
  response.writeHead(404, { 'Content-Type': 'text/plain' })
  response.end('not found')
})

let browser
try {
  await new Promise((resolveListen, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolveListen)
  })
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('Browser release server did not bind')
  const origin = `http://127.0.0.1:${address.port}`
  browser = await chromium.launch({ headless: true })

  const valid = await browser.newPage()
  await valid.goto(`${origin}/valid`, { waitUntil: 'networkidle' })
  const validResult = await valid.evaluate(async () => {
    const release = globalThis.__ATLASSET_CRYPTO_RELEASE__
    if (!release) return { ok: false, reason: 'release global missing' }
    const account = {
      deploymentId: 'atlaset-m2-test',
      ownerId: '123e4567-e89b-42d3-a456-426614174000',
      rootEpoch: 4,
    }
    const context = release.api.createOpaqueCredentialContext(account, 7)
    const start = await release.api.startOpaqueRegistration('browser artifact password', context)
    start.handle.dispose()
    const root = await release.api.createAccountRoot()
    const publicKey = await release.api.deriveRecoveryProofPublicKey(root, account)
    const objectContext = release.api.createObjectKeyContext(
      account,
      'a23e4567-e89b-42d3-a456-426614174000',
    )
    const objectKey = new Uint8Array(32).fill(7)
    const objectEnvelope = await release.api.wrapObjectKey(root, objectKey, objectContext)
    const reopenedObjectKey = await release.api.openObjectKeyEnvelope(root, objectEnvelope, objectContext)
    const migrationCatalogue = {
      schema: release.api.ACCOUNT_MIGRATION_CATALOGUE_SCHEMA,
      deploymentId: account.deploymentId,
      ownerId: account.ownerId,
      operationId: 'b23e4567-e89b-42d3-a456-426614174000',
      sourceRootEpoch: 3,
      targetRootEpoch: account.rootEpoch,
      purpose: release.api.ACCOUNT_MIGRATION_PURPOSE,
      entries: [{
        family: 'legacy_system_item',
        objectId: 'c23e4567-e89b-42d3-a456-426614174000',
        objectVersion: 1,
        disposition: 'retire',
        sourceDigestHex: '11'.repeat(32),
        sourceBytes: 64,
        requiresKey: false,
        keyPresent: true,
        isBlob: false,
        blockerCode: null,
        adapter: { kind: 'retire' },
      }],
      sourceManifestDigestHex: 'aa'.repeat(32),
      digestHex: '',
    }
    migrationCatalogue.digestHex = await release.api.digestMigrationCatalogue(migrationCatalogue)
    const legacyMigrationKey = await release.api.deriveLegacyMigrationKey(
      'synthetic artifact migration password',
      new Uint8Array(16).fill(7),
    )
    const migrated = await release.api.rotateAccountKeyHierarchy(
      legacyMigrationKey,
      migrationCatalogue,
      [],
    )
    const restoredMigratedRoot = await release.api.openMigratedAccountRootEnvelope(
      legacyMigrationKey,
      migrated.targetRootEnvelope,
      migrationCatalogue,
    )
    const reconciledMigration = await release.api.reconcileStagedAccountKeyHierarchy(
      legacyMigrationKey,
      migrationCatalogue,
      {
        v: 1,
        targetRootEnvelope: migrated.targetRootEnvelope,
        sourceManifestDigestHex: migrated.sourceManifestDigestHex,
        catalogueDigestHex: migrated.catalogueDigestHex,
        stagingDigestHex: migrated.stagingDigestHex,
        stagedObjects: migrated.stagedObjects,
        stagedAttachments: migrated.stagedAttachments,
        recipientGrants: migrated.recipientGrants,
        metadataLookupKeyEnvelope: migrated.metadataLookupKeyEnvelope,
        sharingHierarchy: migrated.sharingHierarchy,
      },
    )
    const helperAccount = {
      deploymentId: account.deploymentId,
      ownerId: '423e4567-e89b-42d3-a456-426614174000',
      rootEpoch: 6,
    }
    const relationship = {
      relationshipId: '323e4567-e89b-42d3-a456-426614174000',
      ownerId: account.ownerId,
      helperId: helperAccount.ownerId,
      helperKeyId: '523e4567-e89b-42d3-a456-426614174000',
      relationshipEpoch: 2,
    }
    const helperRoot = await release.api.createAccountRoot()
    const recipient = await release.api.generateRecipientKeypair()
    const recipientContext = release.api.createContactRecipientKeyContext(helperAccount, {
      ...relationship,
      helperPublicKeyB64u: recipient.publicKeyB64u,
    })
    const recipientEnvelope = await release.api.wrapContactRecipientPrivateKey(
      helperRoot,
      recipient.privateKey,
      recipientContext,
    )
    recipient.privateKey.dispose()
    const restoredRecipientKey = await release.api.openContactRecipientPrivateKeyEnvelope(
      helperRoot,
      recipientEnvelope,
      recipientContext,
    )
    let wrongEpochDenied = false
    try {
      await release.api.openContactRecipientPrivateKeyEnvelope(
        helperRoot,
        recipientEnvelope,
        release.api.createContactRecipientKeyContext(helperAccount, {
          ...relationship,
          helperPublicKeyB64u: recipient.publicKeyB64u,
          relationshipEpoch: 3,
        }),
      )
    } catch {
      wrongEpochDenied = true
    }
    const inheritanceRecipientAccount = {
      deploymentId: account.deploymentId,
      ownerId: '823e4567-e89b-42d3-a456-426614174000',
      rootEpoch: 7,
    }
    const inheritanceRelationship = {
      ownerId: account.ownerId,
      recipientId: inheritanceRecipientAccount.ownerId,
      relationshipId: relationship.relationshipId,
      recipientKeyId: '923e4567-e89b-42d3-a456-426614174000',
      relationshipEpoch: 3,
      purpose: 'inheritance',
    }
    const inheritanceRecipientRoot = await release.api.createAccountRoot()
    const inheritanceRecipient = await release.api.generateRecipientKeypair()
    const inheritanceRecipientContext = release.api.createInheritanceRecipientKeyContext(
      inheritanceRecipientAccount,
      {
        ...inheritanceRelationship,
        recipientPublicKeyB64u: inheritanceRecipient.publicKeyB64u,
      },
    )
    const inheritanceRecipientEnvelope = await release.api.wrapInheritanceRecipientPrivateKey(
      inheritanceRecipientRoot,
      inheritanceRecipient.privateKey,
      inheritanceRecipientContext,
    )
    inheritanceRecipient.privateKey.dispose()
    const restoredInheritanceRecipient =
      await release.api.openInheritanceRecipientPrivateKeyEnvelope(
        inheritanceRecipientRoot,
        inheritanceRecipientEnvelope,
        inheritanceRecipientContext,
      )
    const inheritanceGrantContext = release.api.createInheritanceGrantContext(account, {
      recipientId: inheritanceRecipientAccount.ownerId,
      recipientKeyId: inheritanceRelationship.recipientKeyId,
      objectId: 'a23e4567-e89b-42d3-a456-426614174000',
      objectVersion: 4,
      scopeEpoch: 2,
      grantEpoch: 8,
    })
    const inheritanceGrant = await release.api.createInheritanceGrant(
      objectKey,
      inheritanceRecipient.publicKeyB64u,
      inheritanceGrantContext,
    )
    const reopenedInheritanceOek = await release.api.openInheritanceGrant(
      inheritanceGrant,
      inheritanceRecipient.publicKeyB64u,
      restoredInheritanceRecipient,
      inheritanceGrantContext,
    )
    const manifestChallenge = {
      manifestDigestB64u: 'CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk',
      objectId: 'a23e4567-e89b-42d3-a456-426614174000',
      objectVersion: 4,
      recipientId: inheritanceRecipientAccount.ownerId,
      recipientKeyId: inheritanceRelationship.recipientKeyId,
      recipientPublicKeyB64u: inheritanceRecipient.publicKeyB64u,
      relationshipId: inheritanceRelationship.relationshipId,
      relationshipEpoch: inheritanceRelationship.relationshipEpoch,
      scopeEpoch: 2,
      grantEpoch: 8,
      purpose: 'inheritance',
    }
    const manifestProof = await release.api.createInheritanceManifestProof(
      root,
      account,
      manifestChallenge,
    )
    const manifestVerified = await release.api.verifyInheritanceManifestProof(
      manifestProof.publicKeyB64u,
      account,
      manifestChallenge,
      manifestProof.proof,
    )
    const manifestSubstitutionDenied = !(await release.api.verifyInheritanceManifestProof(
      manifestProof.publicKeyB64u,
      account,
      { ...manifestChallenge, scopeEpoch: 3 },
      manifestProof.proof,
    ))
    let inheritanceWrongEpochDenied = false
    try {
      await release.api.openInheritanceRecipientPrivateKeyEnvelope(
        inheritanceRecipientRoot,
        inheritanceRecipientEnvelope,
        release.api.createInheritanceRecipientKeyContext(inheritanceRecipientAccount, {
          ...inheritanceRelationship,
          recipientPublicKeyB64u: inheritanceRecipient.publicKeyB64u,
          relationshipEpoch: 4,
        }),
      )
    } catch {
      inheritanceWrongEpochDenied = true
    }
    restoredRecipientKey.dispose()
    restoredInheritanceRecipient.dispose()
    inheritanceRecipientRoot.dispose()
    helperRoot.dispose()
    restoredMigratedRoot.dispose()
    reconciledMigration.targetRoot.dispose()
    migrated.targetRoot.dispose()
    legacyMigrationKey.dispose()
    root.dispose()
    const checks = {
      schema: release.schemaVersion === 1,
      version: release.packageVersion === '0.3.0-candidate.4',
      profile: release.opaqueProfileId === 'atlaset-opaque-v2-serenity-1.1.0-ristretto255-sha512-argon2id-m65536-t3-p4',
      opaque: typeof start.registrationRequest === 'string',
      stableRoot: typeof publicKey === 'string',
      objectKey: JSON.stringify([...objectKey]) === JSON.stringify([...reopenedObjectKey]),
      migration:
        migrated.catalogueDigestHex === migrationCatalogue.digestHex &&
        Object.keys(migrated.targetRoot).length === 0 &&
        Object.keys(restoredMigratedRoot).length === 0 &&
        Object.keys(reconciledMigration.targetRoot).length === 0 &&
        reconciledMigration.stagingDigestHex === migrated.stagingDigestHex &&
        migrated.targetRootEnvelope?.v === 2 &&
        !('metadataLookupKey' in migrated),
      contactRecipientKey: Object.keys(restoredRecipientKey).length === 0 && wrongEpochDenied,
      inheritanceRecipientKey:
        Object.keys(restoredInheritanceRecipient).length === 0 &&
        inheritanceWrongEpochDenied &&
        JSON.stringify([...reopenedInheritanceOek]) === JSON.stringify([...objectKey]),
      inheritanceManifest: manifestVerified && manifestSubstitutionDenied,
    }
    return { ok: Object.values(checks).every(Boolean), reason: JSON.stringify(checks) }
  })
  if (!validResult.ok) throw new Error(`Valid artifact failed: ${validResult.reason ?? 'crypto control'}`)
  await valid.close()

  for (const scenario of ['tampered', 'missing']) {
    const page = await browser.newPage()
    await page.goto(`${origin}/${scenario}`, { waitUntil: 'networkidle' })
    if (await page.evaluate(() => Boolean(globalThis.__ATLASSET_CRYPTO_RELEASE__))) {
      throw new Error(`${scenario} artifact unexpectedly installed the crypto release`)
    }
    await page.close()
  }

  const allowed = new Set(['/valid', '/tampered', '/missing', '/asset.js', '/missing-asset.js'])
  const unexpected = observations.filter((path) => !allowed.has(path))
  if (unexpected.length > 0) throw new Error(`Artifact made unexpected requests: ${unexpected.join(', ')}`)
  if (observations.filter((path) => path === '/asset.js').length !== 2) {
    throw new Error('Expected one valid and one tampered artifact request')
  }

  console.log(JSON.stringify({
    browser: 'chromium',
    checks: [
      'SRI-valid self-contained artifact performs OPAQUE and stable-root operations',
      'root-bound object-key envelope round-trips in the public artifact',
      'migration API cold-reconciles the encrypted target-root envelope and staged outputs as opaque authority',
      'helper-root-bound recipient private-key envelope restores only an opaque handle',
      'recipient private-key envelope rejects stale relationship epoch',
      'inheritance recipient private-key envelope cold-opens and rejects stale relationship epoch',
      'inheritance manifest proof verifies and rejects scope substitution',
      'tampered artifact installs no release global',
      'missing artifact installs no release global',
      'artifact performs no secondary network request',
    ],
    requests: observations,
  }, null, 2))
} finally {
  await browser?.close()
  await new Promise((resolveClose) => server.close(resolveClose))
}
