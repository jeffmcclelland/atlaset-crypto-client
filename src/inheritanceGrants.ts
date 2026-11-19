import _sodium from 'libsodium-wrappers-sumo'
import type { ProtocolContext } from './protocolContext'
import {
  assertBytes,
  assertExactKeys,
  canonicalJsonBytes,
  decodeBase64Url,
  decodeUtf8,
  encodeBase64Url,
  equalBytes,
} from './protocolEncoding'
import { RecipientPrivateKeyHandle, copyRecipientPrivateKey } from './secretHandles'

export const SEALED_GRANT_ALGORITHM = 'x25519-xsalsa20poly1305-sealedbox' as const
const MAX_SEALED_GRANT_PAYLOAD_BYTES = 65_536

export interface RecipientKeypair {
  publicKeyB64u: string
  privateKey: RecipientPrivateKeyHandle
}

export interface SealedGrantV2 {
  v: 2
  alg: typeof SEALED_GRANT_ALGORITHM
  ciphertext_b64u: string
}

export async function generateRecipientKeypair(): Promise<RecipientKeypair> {
  await _sodium.ready
  const keypair = _sodium.crypto_box_keypair()
  const result = {
    publicKeyB64u: encodeBase64Url(keypair.publicKey),
    privateKey: new RecipientPrivateKeyHandle(keypair.privateKey),
  }
  keypair.privateKey.fill(0)
  return result
}

export function importRecipientPrivateKey(privateKeyB64u: string): RecipientPrivateKeyHandle {
  return new RecipientPrivateKeyHandle(decodeBase64Url(privateKeyB64u, 32))
}

/** Internal deterministic primitive used only by the public-vector generator. */
export async function recipientKeypairFromSeed(seed: Uint8Array): Promise<{
  publicKeyB64u: string
  privateKeyB64u: string
}> {
  await _sodium.ready
  assertBytes(seed, _sodium.crypto_box_SEEDBYTES, 'Recipient key seed')
  const keypair = _sodium.crypto_box_seed_keypair(seed)
  const result = {
    publicKeyB64u: encodeBase64Url(keypair.publicKey),
    privateKeyB64u: encodeBase64Url(keypair.privateKey),
  }
  keypair.privateKey.fill(0)
  return result
}

function encodedSealedPayload(context: ProtocolContext, payload: Uint8Array): Uint8Array {
  if (!(payload instanceof Uint8Array) || payload.length > MAX_SEALED_GRANT_PAYLOAD_BYTES) {
    throw new Error(`Sealed grant payload must not exceed ${MAX_SEALED_GRANT_PAYLOAD_BYTES} bytes`)
  }
  return canonicalJsonBytes([
    'atlaset',
    2,
    'sealed-grant',
    encodeBase64Url(context.bytes()),
    encodeBase64Url(payload),
  ])
}

function decodedSealedPayload(context: ProtocolContext, payload: Uint8Array): Uint8Array {
  let parsed: unknown
  try {
    parsed = JSON.parse(decodeUtf8(payload))
  } catch {
    throw new Error('Sealed grant payload is malformed')
  }
  if (
    !Array.isArray(parsed) ||
    parsed.length !== 5 ||
    parsed[0] !== 'atlaset' ||
    parsed[1] !== 2 ||
    parsed[2] !== 'sealed-grant' ||
    typeof parsed[3] !== 'string' ||
    typeof parsed[4] !== 'string'
  ) {
    throw new Error('Sealed grant payload is malformed')
  }
  const embeddedContext = decodeBase64Url(parsed[3])
  if (!equalBytes(embeddedContext, context.bytes())) {
    throw new Error('Sealed grant context does not match')
  }
  const decoded = decodeBase64Url(parsed[4])
  if (decoded.length > MAX_SEALED_GRANT_PAYLOAD_BYTES) {
    throw new Error('Sealed grant payload is too large')
  }
  return decoded
}

export async function sealContextBoundGrant(
  payload: Uint8Array,
  recipientPublicKeyB64u: string,
  context: ProtocolContext,
): Promise<SealedGrantV2> {
  await _sodium.ready
  const publicKey = decodeBase64Url(recipientPublicKeyB64u, _sodium.crypto_box_PUBLICKEYBYTES)
  const ciphertext = _sodium.crypto_box_seal(encodedSealedPayload(context, payload), publicKey)
  return { v: 2, alg: SEALED_GRANT_ALGORITHM, ciphertext_b64u: encodeBase64Url(ciphertext) }
}

/** Internal deterministic primitive used only by the public-vector generator. */
export async function sealContextBoundGrantWithSeed(
  payload: Uint8Array,
  recipientPublicKeyB64u: string,
  context: ProtocolContext,
  ephemeralSeed: Uint8Array,
): Promise<SealedGrantV2> {
  await _sodium.ready
  const sodium = _sodium
  assertBytes(ephemeralSeed, sodium.crypto_box_SEEDBYTES, 'Sealed grant ephemeral seed')
  const recipientPublicKey = decodeBase64Url(
    recipientPublicKeyB64u,
    sodium.crypto_box_PUBLICKEYBYTES,
  )
  const ephemeral = sodium.crypto_box_seed_keypair(ephemeralSeed)
  const nonceInput = new Uint8Array(ephemeral.publicKey.length + recipientPublicKey.length)
  nonceInput.set(ephemeral.publicKey)
  nonceInput.set(recipientPublicKey, ephemeral.publicKey.length)
  const nonce = sodium.crypto_generichash(sodium.crypto_box_NONCEBYTES, nonceInput)
  const boxed = sodium.crypto_box_easy(
    encodedSealedPayload(context, payload),
    nonce,
    recipientPublicKey,
    ephemeral.privateKey,
  )
  const ciphertext = new Uint8Array(ephemeral.publicKey.length + boxed.length)
  ciphertext.set(ephemeral.publicKey)
  ciphertext.set(boxed, ephemeral.publicKey.length)
  ephemeral.privateKey.fill(0)
  nonce.fill(0)
  nonceInput.fill(0)
  return { v: 2, alg: SEALED_GRANT_ALGORITHM, ciphertext_b64u: encodeBase64Url(ciphertext) }
}

export async function openContextBoundGrant(
  sealed: SealedGrantV2,
  recipientPublicKeyB64u: string,
  recipientPrivateKey: RecipientPrivateKeyHandle,
  context: ProtocolContext,
): Promise<Uint8Array> {
  await _sodium.ready
  if (!sealed || typeof sealed !== 'object' || Array.isArray(sealed)) {
    throw new Error('Sealed grant must be an object')
  }
  assertExactKeys(
    sealed as unknown as Record<string, unknown>,
    ['v', 'alg', 'ciphertext_b64u'],
    'Sealed grant',
  )
  if (sealed.v !== 2 || sealed.alg !== SEALED_GRANT_ALGORITHM) {
    throw new Error('Unsupported sealed grant profile')
  }
  const publicKey = decodeBase64Url(recipientPublicKeyB64u, _sodium.crypto_box_PUBLICKEYBYTES)
  const privateKey = copyRecipientPrivateKey(recipientPrivateKey)
  const ciphertext = decodeBase64Url(sealed.ciphertext_b64u)
  try {
    const plaintext = _sodium.crypto_box_seal_open(ciphertext, publicKey, privateKey)
    if (!plaintext) {
      throw new Error('Sealed grant authentication failed')
    }
    return decodedSealedPayload(context, plaintext)
  } catch (error) {
    if (error instanceof Error && error.message.includes('context')) {
      throw error
    }
    throw new Error('Sealed grant authentication failed')
  } finally {
    privateKey.fill(0)
  }
}

export async function createInheritanceGrant(
  oek: Uint8Array,
  recipientPublicKeyB64u: string,
  context: ProtocolContext<'inheritance-grant'>,
): Promise<SealedGrantV2> {
  if (context.kind !== 'inheritance-grant') {
    throw new Error('Inheritance grant requires an inheritance-grant context')
  }
  assertBytes(oek, 32, 'Object encryption key')
  return sealContextBoundGrant(oek, recipientPublicKeyB64u, context)
}

export async function openInheritanceGrant(
  sealed: SealedGrantV2,
  recipientPublicKeyB64u: string,
  recipientPrivateKey: RecipientPrivateKeyHandle,
  context: ProtocolContext<'inheritance-grant'>,
): Promise<Uint8Array> {
  if (context.kind !== 'inheritance-grant') {
    throw new Error('Inheritance grant requires an inheritance-grant context')
  }
  const oek = await openContextBoundGrant(
    sealed,
    recipientPublicKeyB64u,
    recipientPrivateKey,
    context,
  )
  assertBytes(oek, 32, 'Object encryption key')
  return oek
}
