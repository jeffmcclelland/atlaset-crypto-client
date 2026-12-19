import _sodium from 'libsodium-wrappers-sumo'
import {
  createMetadataLookupKeyContext,
  validateAccountContext,
  type AccountContext,
} from './protocolContext'
import { assertExactKeys, hkdfSha256 } from './protocolEncoding'
import { openProtocolEnvelope, sealProtocolEnvelope, type ProtocolEnvelopeV2 } from './protocolEnvelope'
import { METADATA_LOOKUP_KEY_WRAP_PURPOSE } from './protocolProfile'
import { AccountRootHandle, copyAccountRoot } from './secretHandles'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const ROLE = /^[A-Z][A-Z0-9_]*$/
const SEPARATOR = '\u001f'

export type PrivateLookupInput =
  | { kind: 'item_label'; category: 'map_node' | 'attachment'; value: string }
  | { kind: 'document_folder_name'; mapId: string; parentId: string; value: string }
  | { kind: 'map_tag_name'; mapId: string; value: string }
  | { kind: 'map_view_name'; mapId: string; value: string }
  | { kind: 'map_view_group_name'; viewId: string; value: string }
  | { kind: 'relationship_role'; mapId: string; lowId: string; highId: string;
      direction: 'forward' | 'reverse' | 'symmetric'; value: string }

export interface MetadataLookupKeyHandle {
  readonly isDisposed: boolean
  dispose(): void
}

class MetadataLookupKey implements MetadataLookupKeyHandle {
  readonly #ownerId: string
  #key: Uint8Array | null

  constructor(ownerId: string, key: Uint8Array) {
    if (!UUID.test(ownerId) || key.length !== 32) throw new Error('Metadata lookup key is invalid')
    this.#ownerId = ownerId
    this.#key = new Uint8Array(key)
    Object.freeze(this)
  }

  get isDisposed(): boolean { return this.#key === null }
  dispose(): void { this.#key?.fill(0); this.#key = null }
  ownerId(): string { return this.#ownerId }
  copyKey(): Uint8Array {
    if (!this.#key) throw new Error('Metadata lookup key has been disposed')
    return new Uint8Array(this.#key)
  }
}

function exactBinding(binding: AccountContext): void {
  if (!binding || typeof binding !== 'object' || Array.isArray(binding)) {
    throw new Error('Metadata lookup account binding is invalid')
  }
  assertExactKeys(binding as unknown as Record<string, unknown>,
    ['deploymentId', 'ownerId', 'rootEpoch'], 'Metadata lookup account binding')
  validateAccountContext(binding)
}

async function wrappingKey(root: AccountRootHandle, binding: AccountContext): Promise<Uint8Array> {
  const rootBytes = copyAccountRoot(root)
  try {
    return await hkdfSha256(rootBytes, createMetadataLookupKeyContext(binding).bytes(),
      METADATA_LOOKUP_KEY_WRAP_PURPOSE)
  } finally { rootBytes.fill(0) }
}

export async function createMetadataLookupKeyEnvelope(
  root: AccountRootHandle,
  binding: AccountContext,
): Promise<ProtocolEnvelopeV2> {
  exactBinding(binding)
  await _sodium.ready
  const context = createMetadataLookupKeyContext(binding)
  const key = await wrappingKey(root, binding)
  const secret = _sodium.randombytes_buf(32)
  try { return await sealProtocolEnvelope(key, secret, context) }
  finally { key.fill(0); secret.fill(0) }
}

export async function openMetadataLookupKey(
  root: AccountRootHandle,
  binding: AccountContext,
  envelope: ProtocolEnvelopeV2,
): Promise<MetadataLookupKeyHandle> {
  exactBinding(binding)
  const context = createMetadataLookupKeyContext(binding)
  const key = await wrappingKey(root, binding)
  let secret: Uint8Array | undefined
  try {
    secret = await openProtocolEnvelope(key, envelope, context)
    if (secret.length !== 32) throw new Error('Metadata lookup key has invalid length')
    return new MetadataLookupKey(binding.ownerId, secret)
  } finally { key.fill(0); secret?.fill(0) }
}

function canonicalUuid(value: string, label: string): void {
  if (typeof value !== 'string' || !UUID.test(value)) {
    throw new Error(`${label} must be a canonical lowercase UUID`)
  }
}

function encodedInput(ownerId: string, input: PrivateLookupInput): string | null {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('Private lookup input is invalid')
  }
  const candidate = input as unknown as Record<string, unknown>
  if (typeof candidate.value !== 'string') throw new Error('Private lookup value must be a string')
  const value = candidate.value.trim().replace(/\s+/g, ' ').toLowerCase()
  let fields: string[]
  switch (candidate.kind) {
    case 'item_label':
      assertExactKeys(candidate, ['kind', 'category', 'value'], 'Private lookup input')
      if (candidate.category !== 'map_node' && candidate.category !== 'attachment') {
        throw new Error('Private lookup item category is invalid')
      }
      fields = [candidate.category]
      break
    case 'document_folder_name':
      assertExactKeys(candidate, ['kind', 'mapId', 'parentId', 'value'], 'Private lookup input')
      canonicalUuid(candidate.mapId as string, 'mapId')
      if (candidate.parentId !== 'root') canonicalUuid(candidate.parentId as string, 'parentId')
      fields = [candidate.mapId as string, candidate.parentId as string]
      break
    case 'map_tag_name':
      assertExactKeys(candidate, ['kind', 'mapId', 'value'], 'Private lookup input')
      canonicalUuid(candidate.mapId as string, 'mapId')
      fields = [candidate.mapId as string]
      break
    case 'map_view_name':
      assertExactKeys(candidate, ['kind', 'mapId', 'value'], 'Private lookup input')
      canonicalUuid(candidate.mapId as string, 'mapId')
      fields = [candidate.mapId as string]
      break
    case 'map_view_group_name':
      assertExactKeys(candidate, ['kind', 'viewId', 'value'], 'Private lookup input')
      canonicalUuid(candidate.viewId as string, 'viewId')
      fields = [candidate.viewId as string]
      break
    case 'relationship_role':
      assertExactKeys(candidate, ['kind', 'mapId', 'lowId', 'highId', 'direction', 'value'],
        'Private lookup input')
      canonicalUuid(candidate.mapId as string, 'mapId')
      canonicalUuid(candidate.lowId as string, 'lowId')
      canonicalUuid(candidate.highId as string, 'highId')
      if ((candidate.lowId as string) >= (candidate.highId as string)) {
        throw new Error('Private lookup endpoints must be distinct and ascending')
      }
      if (!['forward', 'reverse', 'symmetric'].includes(candidate.direction as string)) {
        throw new Error('Private lookup direction is invalid')
      }
      if (!ROLE.test(candidate.value) || candidate.value === 'CONTAINS') {
        throw new Error('Private lookup relationship role is invalid')
      }
      fields = [candidate.mapId as string, candidate.lowId as string,
        candidate.highId as string, candidate.direction as string]
      break
    default:
      throw new Error('Private lookup kind is unsupported')
  }
  if (!value) return null
  return ['atlaset-private-lookup-v1', candidate.kind, ownerId, ...fields, value].join(SEPARATOR)
}

/** Internal known-answer seam; never export this from the public package entry. */
export async function derivePrivateLookupHashForKey(
  key: Uint8Array,
  ownerId: string,
  input: PrivateLookupInput,
): Promise<string | null> {
  if (!(key instanceof Uint8Array) || key.length !== 32) throw new Error('Metadata lookup key is invalid')
  canonicalUuid(ownerId, 'ownerId')
  const message = encodedInput(ownerId, input)
  if (message === null) return null
  const imported = await crypto.subtle.importKey('raw', Uint8Array.from(key).buffer,
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  const result = new Uint8Array(await crypto.subtle.sign('HMAC', imported,
    new TextEncoder().encode(message)))
  return Array.from(result, byte => byte.toString(16).padStart(2, '0')).join('')
}

export async function derivePrivateLookupHash(
  handle: MetadataLookupKeyHandle,
  input: PrivateLookupInput,
): Promise<string | null> {
  if (!(handle instanceof MetadataLookupKey)) throw new Error('Metadata lookup key is not package-owned')
  const key = handle.copyKey()
  try { return await derivePrivateLookupHashForKey(key, handle.ownerId(), input) }
  finally { key.fill(0) }
}
