import _sodium from 'libsodium-wrappers-sumo'
import {
  createInheritanceManifestContext,
  createInheritanceManifestKeyContext,
  type AccountContext,
  type InheritanceManifestChallenge,
} from './protocolContext'
import {
  assertExactKeys,
  decodeBase64Url,
  encodeBase64Url,
  equalBytes,
  hkdfSha256,
  sha256,
} from './protocolEncoding'
import { INHERITANCE_MANIFEST_PROOF_PURPOSE } from './protocolProfile'
import { AccountRootHandle, copyAccountRoot } from './secretHandles'

export const INHERITANCE_MANIFEST_PROOF_ALGORITHM =
  'ed25519-sha256-inheritance-context-v2' as const

export interface InheritanceManifestProofV2 {
  v: 2
  alg: typeof INHERITANCE_MANIFEST_PROOF_ALGORITHM
  context_digest_b64u: string
  signature_b64u: string
}

export interface CreatedInheritanceManifestProof {
  publicKeyB64u: string
  proof: InheritanceManifestProofV2
}

async function inheritanceManifestKeypair(root: AccountRootHandle, account: AccountContext) {
  await _sodium.ready
  const rootBytes = copyAccountRoot(root)
  let seed: Uint8Array | undefined
  try {
    seed = await hkdfSha256(
      rootBytes,
      createInheritanceManifestKeyContext(account).bytes(),
      INHERITANCE_MANIFEST_PROOF_PURPOSE,
    )
    return _sodium.crypto_sign_seed_keypair(seed)
  } finally {
    rootBytes.fill(0)
    seed?.fill(0)
  }
}

export async function createInheritanceManifestProof(
  root: AccountRootHandle,
  account: AccountContext,
  challenge: InheritanceManifestChallenge,
): Promise<CreatedInheritanceManifestProof> {
  await _sodium.ready
  const digest = await sha256(createInheritanceManifestContext(account, challenge).bytes())
  const keypair = await inheritanceManifestKeypair(root, account)
  try {
    return {
      publicKeyB64u: encodeBase64Url(keypair.publicKey),
      proof: {
        v: 2,
        alg: INHERITANCE_MANIFEST_PROOF_ALGORITHM,
        context_digest_b64u: encodeBase64Url(digest),
        signature_b64u: encodeBase64Url(_sodium.crypto_sign_detached(digest, keypair.privateKey)),
      },
    }
  } finally {
    digest.fill(0)
    keypair.privateKey.fill(0)
  }
}

export async function verifyInheritanceManifestProof(
  publicKeyB64u: string,
  account: AccountContext,
  challenge: InheritanceManifestChallenge,
  proof: InheritanceManifestProofV2,
): Promise<boolean> {
  await _sodium.ready
  if (!proof || typeof proof !== 'object' || Array.isArray(proof)) {
    throw new Error('Inheritance manifest proof must be an object')
  }
  assertExactKeys(
    proof as unknown as Record<string, unknown>,
    ['v', 'alg', 'context_digest_b64u', 'signature_b64u'],
    'Inheritance manifest proof',
  )
  if (proof.v !== 2 || proof.alg !== INHERITANCE_MANIFEST_PROOF_ALGORITHM) {
    throw new Error('Unsupported inheritance manifest proof profile')
  }
  const publicKey = decodeBase64Url(publicKeyB64u, _sodium.crypto_sign_PUBLICKEYBYTES)
  const signature = decodeBase64Url(proof.signature_b64u, _sodium.crypto_sign_BYTES)
  const suppliedDigest = decodeBase64Url(proof.context_digest_b64u, 32)
  const expectedDigest = await sha256(createInheritanceManifestContext(account, challenge).bytes())
  if (!equalBytes(suppliedDigest, expectedDigest)) return false
  return _sodium.crypto_sign_verify_detached(signature, expectedDigest, publicKey)
}
