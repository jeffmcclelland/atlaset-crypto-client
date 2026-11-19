import { base64urlnopad } from '@scure/base'

const utf8Encoder = new TextEncoder()
const utf8Decoder = new TextDecoder('utf-8', { fatal: true })

export function utf8(value: string): Uint8Array {
  return utf8Encoder.encode(value)
}

export function decodeUtf8(value: Uint8Array): string {
  return utf8Decoder.decode(value)
}

export function encodeBase64Url(value: Uint8Array): string {
  return base64urlnopad.encode(value)
}

export function decodeBase64Url(value: string, expectedLength?: number): Uint8Array {
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error('Expected non-empty base64url data')
  }

  let decoded: Uint8Array
  try {
    decoded = base64urlnopad.decode(value)
  } catch {
    throw new Error('Invalid canonical base64url data')
  }

  if (base64urlnopad.encode(decoded) !== value) {
    throw new Error('Invalid canonical base64url data')
  }
  if (expectedLength !== undefined && decoded.length !== expectedLength) {
    throw new Error(`Expected ${expectedLength} decoded bytes`)
  }
  return decoded
}

export function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  let difference = left.length ^ right.length
  const length = Math.max(left.length, right.length)
  for (let index = 0; index < length; index += 1) {
    difference |= (left[index] ?? 0) ^ (right[index] ?? 0)
  }
  return difference === 0
}

export function copyBytes(value: Uint8Array): Uint8Array {
  return new Uint8Array(value)
}

export function assertBytes(value: Uint8Array, length: number, label: string): void {
  if (!(value instanceof Uint8Array) || value.length !== length) {
    throw new Error(`${label} must be ${length} bytes`)
  }
}

export function assertExactKeys(
  candidate: Record<string, unknown>,
  expected: readonly string[],
  label: string,
): void {
  const actual = Object.keys(candidate).sort()
  const wanted = [...expected].sort()
  if (actual.length !== wanted.length || actual.some((key, index) => key !== wanted[index])) {
    throw new Error(`${label} contains unsupported or missing fields`)
  }
}

export function canonicalJsonBytes(value: readonly unknown[]): Uint8Array {
  return utf8(JSON.stringify(value))
}

function webCryptoBuffer(value: Uint8Array): ArrayBuffer {
  return Uint8Array.from(value).buffer
}

export async function sha256(value: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', webCryptoBuffer(value)))
}

export async function hkdfSha256(
  inputKeyMaterial: Uint8Array,
  context: Uint8Array,
  purpose: string,
): Promise<Uint8Array> {
  const salt = await sha256(context)
  const key = await crypto.subtle.importKey(
    'raw',
    webCryptoBuffer(inputKeyMaterial),
    'HKDF',
    false,
    ['deriveBits'],
  )
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: webCryptoBuffer(salt),
      info: webCryptoBuffer(utf8(purpose)),
    },
    key,
    256,
  )
  return new Uint8Array(bits)
}
