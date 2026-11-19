import _sodium from 'libsodium-wrappers-sumo'
import type { ProtocolContext } from './protocolContext'
import {
  openContextBoundGrant,
  sealContextBoundGrant,
  type SealedGrantV2,
} from './inheritanceGrants'
import {
  openProtocolEnvelope,
  sealProtocolEnvelope,
  type ProtocolEnvelopeV2,
} from './protocolEnvelope'
import {
  assertExactKeys,
  decodeBase64Url,
  decodeUtf8,
  encodeBase64Url,
  hkdfSha256,
  utf8,
} from './protocolEncoding'
import { SERVER_ROOT_WRAP_PURPOSE } from './protocolProfile'
import {
  AccountRootHandle,
  copyAccountRoot,
  type RecipientPrivateKeyHandle,
} from './secretHandles'

export interface ContactPacket {
  v: 2
  service_complement_b64u: string
  sealed_packet: SealedGrantV2
}

function assertContactRootContext(context: ProtocolContext): void {
  if (context.kind !== 'contact-root') {
    throw new Error('Recovery contact packet requires a contact-root context')
  }
}

function serializeProtectedPacket(envelope: ProtocolEnvelopeV2): Uint8Array {
  return utf8(
    JSON.stringify({
      v: envelope.v,
      alg: envelope.alg,
      nonce_b64u: envelope.nonce_b64u,
      ciphertext_b64u: envelope.ciphertext_b64u,
    }),
  )
}

function parseProtectedPacket(bytes: Uint8Array): ProtocolEnvelopeV2 {
  let parsed: unknown
  try {
    parsed = JSON.parse(decodeUtf8(bytes))
  } catch {
    throw new Error('Protected contact packet is malformed')
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Protected contact packet is malformed')
  }
  const candidate = parsed as Record<string, unknown>
  assertExactKeys(candidate, ['v', 'alg', 'nonce_b64u', 'ciphertext_b64u'], 'Protected contact packet')
  if (
    candidate.v !== 2 ||
    candidate.alg !== 'xchacha20poly1305-ietf' ||
    typeof candidate.nonce_b64u !== 'string' ||
    typeof candidate.ciphertext_b64u !== 'string'
  ) {
    throw new Error('Protected contact packet is malformed')
  }
  return candidate as unknown as ProtocolEnvelopeV2
}

export async function createContactPacket(
  root: AccountRootHandle,
  helperPublicKeyB64u: string,
  context: ProtocolContext<'contact-root'>,
): Promise<ContactPacket> {
  assertContactRootContext(context)
  await _sodium.ready
  const complement = _sodium.randombytes_buf(32)
  const rootBytes = copyAccountRoot(root)
  let key: Uint8Array | undefined
  try {
    key = await hkdfSha256(complement, context.bytes(), SERVER_ROOT_WRAP_PURPOSE)
    const protectedPacket = await sealProtocolEnvelope(key, rootBytes, context)
    const sealedPacket = await sealContextBoundGrant(
      serializeProtectedPacket(protectedPacket),
      helperPublicKeyB64u,
      context,
    )
    return {
      v: 2,
      service_complement_b64u: encodeBase64Url(complement),
      sealed_packet: sealedPacket,
    }
  } finally {
    complement.fill(0)
    rootBytes.fill(0)
    key?.fill(0)
  }
}

export async function openContactContribution(
  sealedPacket: SealedGrantV2,
  helperPublicKeyB64u: string,
  helperPrivateKey: RecipientPrivateKeyHandle,
  context: ProtocolContext<'contact-root'>,
): Promise<ProtocolEnvelopeV2> {
  assertContactRootContext(context)
  const plaintext = await openContextBoundGrant(
    sealedPacket,
    helperPublicKeyB64u,
    helperPrivateKey,
    context,
  )
  return parseProtectedPacket(plaintext)
}

export async function openContactPacket(
  protectedPacket: ProtocolEnvelopeV2,
  serviceComplementB64u: string,
  context: ProtocolContext<'contact-root'>,
): Promise<AccountRootHandle> {
  assertContactRootContext(context)
  const complement = decodeBase64Url(serviceComplementB64u, 32)
  let key: Uint8Array | undefined
  let rootBytes: Uint8Array | undefined
  try {
    key = await hkdfSha256(complement, context.bytes(), SERVER_ROOT_WRAP_PURPOSE)
    rootBytes = await openProtocolEnvelope(key, protectedPacket, context)
    return new AccountRootHandle(rootBytes)
  } finally {
    complement.fill(0)
    key?.fill(0)
    rootBytes?.fill(0)
  }
}
