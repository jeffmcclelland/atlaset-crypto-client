import _sodium from 'libsodium-wrappers-sumo'
import type { ProtocolContext } from './protocolContext'
import {
  assertBytes,
  assertExactKeys,
  decodeBase64Url,
  encodeBase64Url,
  sha256,
  utf8,
} from './protocolEncoding'

export const PROTOCOL_ENVELOPE_ALGORITHM = 'xchacha20poly1305-ietf' as const
export const MAX_PROTOCOL_PLAINTEXT_BYTES = 1_048_576

export interface ProtocolEnvelopeV2 {
  v: 2
  alg: typeof PROTOCOL_ENVELOPE_ALGORITHM
  nonce_b64u: string
  ciphertext_b64u: string
}

function validateEnvelope(envelope: ProtocolEnvelopeV2, sodium: typeof _sodium): {
  nonce: Uint8Array
  ciphertext: Uint8Array
} {
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
    throw new Error('Protocol envelope must be an object')
  }
  assertExactKeys(
    envelope as unknown as Record<string, unknown>,
    ['v', 'alg', 'nonce_b64u', 'ciphertext_b64u'],
    'Protocol envelope',
  )
  if (envelope.v !== 2 || envelope.alg !== PROTOCOL_ENVELOPE_ALGORITHM) {
    throw new Error('Unsupported protocol envelope profile')
  }
  const nonce = decodeBase64Url(
    envelope.nonce_b64u,
    sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES,
  )
  const ciphertext = decodeBase64Url(envelope.ciphertext_b64u)
  if (
    ciphertext.length < sodium.crypto_aead_xchacha20poly1305_ietf_ABYTES ||
    ciphertext.length >
      MAX_PROTOCOL_PLAINTEXT_BYTES + sodium.crypto_aead_xchacha20poly1305_ietf_ABYTES
  ) {
    throw new Error('Protocol envelope ciphertext has invalid length')
  }
  return { nonce, ciphertext }
}

export async function sealProtocolEnvelope(
  key: Uint8Array,
  plaintext: Uint8Array,
  context: ProtocolContext,
): Promise<ProtocolEnvelopeV2> {
  await _sodium.ready
  const nonce = _sodium.randombytes_buf(_sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES)
  return sealProtocolEnvelopeWithNonce(key, plaintext, context, nonce)
}

/** Internal deterministic primitive used only by the public-vector generator. */
export async function sealProtocolEnvelopeWithNonce(
  key: Uint8Array,
  plaintext: Uint8Array,
  context: ProtocolContext,
  nonce: Uint8Array,
): Promise<ProtocolEnvelopeV2> {
  await _sodium.ready
  const sodium = _sodium
  assertBytes(key, sodium.crypto_aead_xchacha20poly1305_ietf_KEYBYTES, 'Protocol envelope key')
  assertBytes(nonce, sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES, 'Protocol envelope nonce')
  if (!(plaintext instanceof Uint8Array) || plaintext.length > MAX_PROTOCOL_PLAINTEXT_BYTES) {
    throw new Error(`Protocol plaintext must not exceed ${MAX_PROTOCOL_PLAINTEXT_BYTES} bytes`)
  }
  const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    plaintext,
    context.bytes(),
    null,
    nonce,
    key,
  )
  return {
    v: 2,
    alg: PROTOCOL_ENVELOPE_ALGORITHM,
    nonce_b64u: encodeBase64Url(nonce),
    ciphertext_b64u: encodeBase64Url(ciphertext),
  }
}

export async function openProtocolEnvelope(
  key: Uint8Array,
  envelope: ProtocolEnvelopeV2,
  context: ProtocolContext,
): Promise<Uint8Array> {
  await _sodium.ready
  const sodium = _sodium
  assertBytes(key, sodium.crypto_aead_xchacha20poly1305_ietf_KEYBYTES, 'Protocol envelope key')
  const { nonce, ciphertext } = validateEnvelope(envelope, sodium)
  try {
    return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      ciphertext,
      context.bytes(),
      nonce,
      key,
    )
  } catch {
    throw new Error('Protocol envelope authentication failed')
  }
}

export async function digestProtocolEnvelope(envelope: ProtocolEnvelopeV2): Promise<string> {
  await _sodium.ready
  validateEnvelope(envelope, _sodium)
  const canonical = JSON.stringify({
    v: envelope.v,
    alg: envelope.alg,
    nonce_b64u: envelope.nonce_b64u,
    ciphertext_b64u: envelope.ciphertext_b64u,
  })
  return encodeBase64Url(await sha256(utf8(canonical)))
}
