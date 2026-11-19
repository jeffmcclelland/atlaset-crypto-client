import _sodium from 'libsodium-wrappers-sumo'
import {
  createRecoveryProofContext,
  createRecoveryProofKeyContext,
  type AccountContext,
  type RecoveryProofChallenge,
} from './protocolContext'
import {
  assertExactKeys,
  decodeBase64Url,
  encodeBase64Url,
  equalBytes,
  hkdfSha256,
  sha256,
} from './protocolEncoding'
import { RECOVERY_PROOF_PURPOSE } from './protocolProfile'
import { AccountRootHandle, copyAccountRoot } from './secretHandles'

export const RECOVERY_PROOF_ALGORITHM = 'ed25519-sha256-context-v2' as const

export interface RecoveryProofV2 {
  v: 2
  alg: typeof RECOVERY_PROOF_ALGORITHM
  challenge_digest_b64u: string
  signature_b64u: string
}

async function recoveryProofKeypair(root: AccountRootHandle, account: AccountContext) {
  await _sodium.ready
  const rootBytes = copyAccountRoot(root)
  let seed: Uint8Array | undefined
  try {
    seed = await hkdfSha256(
      rootBytes,
      createRecoveryProofKeyContext(account).bytes(),
      RECOVERY_PROOF_PURPOSE,
    )
    return _sodium.crypto_sign_seed_keypair(seed)
  } finally {
    rootBytes.fill(0)
    seed?.fill(0)
  }
}

export async function deriveRecoveryProofPublicKey(
  root: AccountRootHandle,
  account: AccountContext,
): Promise<string> {
  const keypair = await recoveryProofKeypair(root, account)
  try {
    return encodeBase64Url(keypair.publicKey)
  } finally {
    keypair.privateKey.fill(0)
  }
}

export async function createRecoveryProof(
  root: AccountRootHandle,
  account: AccountContext,
  challenge: RecoveryProofChallenge,
): Promise<RecoveryProofV2> {
  await _sodium.ready
  const context = createRecoveryProofContext(account, challenge)
  const digest = await sha256(context.bytes())
  const keypair = await recoveryProofKeypair(root, account)
  try {
    return {
      v: 2,
      alg: RECOVERY_PROOF_ALGORITHM,
      challenge_digest_b64u: encodeBase64Url(digest),
      signature_b64u: encodeBase64Url(_sodium.crypto_sign_detached(digest, keypair.privateKey)),
    }
  } finally {
    digest.fill(0)
    keypair.privateKey.fill(0)
  }
}

export async function verifyRecoveryProof(
  publicKeyB64u: string,
  account: AccountContext,
  challenge: RecoveryProofChallenge,
  proof: RecoveryProofV2,
  nowSeconds: number,
): Promise<boolean> {
  await _sodium.ready
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
    throw new Error('nowSeconds must be a safe non-negative integer')
  }
  if (!proof || typeof proof !== 'object' || Array.isArray(proof)) {
    throw new Error('Recovery proof must be an object')
  }
  assertExactKeys(
    proof as unknown as Record<string, unknown>,
    ['v', 'alg', 'challenge_digest_b64u', 'signature_b64u'],
    'Recovery proof',
  )
  if (proof.v !== 2 || proof.alg !== RECOVERY_PROOF_ALGORITHM) {
    throw new Error('Unsupported recovery proof profile')
  }
  const publicKey = decodeBase64Url(publicKeyB64u, _sodium.crypto_sign_PUBLICKEYBYTES)
  const signature = decodeBase64Url(proof.signature_b64u, _sodium.crypto_sign_BYTES)
  const suppliedDigest = decodeBase64Url(proof.challenge_digest_b64u, 32)
  const expectedDigest = await sha256(createRecoveryProofContext(account, challenge).bytes())
  if (challenge.expiresAt < nowSeconds || !equalBytes(suppliedDigest, expectedDigest)) {
    return false
  }
  return _sodium.crypto_sign_verify_detached(signature, expectedDigest, publicKey)
}
