import { base32crockford } from '@scure/base'
import type { ProtocolContext } from './protocolContext'
import {
  openProtocolEnvelope,
  sealProtocolEnvelope,
  type ProtocolEnvelopeV2,
} from './protocolEnvelope'
import { assertBytes, hkdfSha256, sha256, utf8 } from './protocolEncoding'
import { CONTACT_TRANSFER_PURPOSE } from './protocolProfile'
import { TransferSecretHandle, copyTransferSecret } from './secretHandles'

const TRANSFER_SECRET_BYTES = 16
const TRANSFER_BODY_SYMBOLS = 26
const TRANSFER_CHECKSUM_SYMBOLS = 4
const TRANSFER_CHECKSUM_DOMAIN = utf8('atlaset-transfer-code-v2')
const CROCKFORD_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'

function concatenate(left: Uint8Array, right: Uint8Array): Uint8Array {
  const output = new Uint8Array(left.length + right.length)
  output.set(left)
  output.set(right, left.length)
  return output
}

function canonicalCrockford(value: string): string {
  return value.toUpperCase().replaceAll('O', '0').replace(/[IL]/g, '1')
}

async function transferChecksum(secret: Uint8Array): Promise<string> {
  const digestInput = concatenate(TRANSFER_CHECKSUM_DOMAIN, secret)
  const digest = await sha256(digestInput)
  digestInput.fill(0)
  const indexes = [
    digest[0] >> 3,
    ((digest[0] & 0x07) << 2) | (digest[1] >> 6),
    (digest[1] >> 1) & 0x1f,
    ((digest[1] & 0x01) << 4) | (digest[2] >> 4),
  ]
  digest.fill(0)
  return indexes.map((index) => CROCKFORD_ALPHABET[index]).join('')
}

function formatTransferCode(raw: string): string {
  return raw.match(/.{1,6}/g)?.join('-') ?? raw
}

export interface TransferCode {
  code: string
  secret: TransferSecretHandle
}

export async function createTransferCode(): Promise<TransferCode> {
  const secret = crypto.getRandomValues(new Uint8Array(TRANSFER_SECRET_BYTES))
  return transferCodeFromSecret(secret)
}

/** Internal deterministic primitive used only by the public-vector generator. */
export async function transferCodeFromSecret(secret: Uint8Array): Promise<TransferCode> {
  assertBytes(secret, TRANSFER_SECRET_BYTES, 'Transfer secret')
  const localSecret = new Uint8Array(secret)
  const encoded = base32crockford.encode(localSecret)
  if (encoded.length !== TRANSFER_BODY_SYMBOLS) {
    localSecret.fill(0)
    throw new Error('Transfer secret encoding has an unexpected length')
  }
  const checksum = await transferChecksum(localSecret)
  const handle = new TransferSecretHandle(localSecret)
  localSecret.fill(0)
  return { code: formatTransferCode(`${encoded}${checksum}`), secret: handle }
}

export async function parseTransferCode(code: string): Promise<TransferSecretHandle> {
  if (typeof code !== 'string' || !/^[0-9A-Za-z -]+$/.test(code)) {
    throw new Error('Transfer code is invalid')
  }
  const compact = canonicalCrockford(code.replace(/[ -]/g, ''))
  if (compact.length !== TRANSFER_BODY_SYMBOLS + TRANSFER_CHECKSUM_SYMBOLS) {
    throw new Error('Transfer code is invalid')
  }
  const body = compact.slice(0, TRANSFER_BODY_SYMBOLS)
  let secret: Uint8Array
  try {
    secret = base32crockford.decode(body)
  } catch {
    throw new Error('Transfer code is invalid')
  }
  if (
    secret.length !== TRANSFER_SECRET_BYTES ||
    base32crockford.encode(secret) !== body ||
    compact.slice(TRANSFER_BODY_SYMBOLS) !== (await transferChecksum(secret))
  ) {
    secret.fill(0)
    throw new Error('Transfer code is invalid')
  }
  return new TransferSecretHandle(secret)
}

function assertTransferContext(context: ProtocolContext): void {
  if (context.kind !== 'contact-transfer') {
    throw new Error('Contact transfer requires a contact-transfer context')
  }
}

async function transferKey(
  secret: TransferSecretHandle,
  context: ProtocolContext<'contact-transfer'>,
): Promise<Uint8Array> {
  const secretBytes = copyTransferSecret(secret)
  try {
    return await hkdfSha256(secretBytes, context.bytes(), CONTACT_TRANSFER_PURPOSE)
  } finally {
    secretBytes.fill(0)
  }
}

export async function encryptContactTransfer(
  protectedPacket: Uint8Array,
  secret: TransferSecretHandle,
  context: ProtocolContext<'contact-transfer'>,
): Promise<ProtocolEnvelopeV2> {
  assertTransferContext(context)
  const key = await transferKey(secret, context)
  try {
    return await sealProtocolEnvelope(key, protectedPacket, context)
  } finally {
    key.fill(0)
  }
}

export async function openContactTransfer(
  envelope: ProtocolEnvelopeV2,
  secret: TransferSecretHandle,
  context: ProtocolContext<'contact-transfer'>,
): Promise<Uint8Array> {
  assertTransferContext(context)
  const key = await transferKey(secret, context)
  try {
    return await openProtocolEnvelope(key, envelope, context)
  } finally {
    key.fill(0)
  }
}

