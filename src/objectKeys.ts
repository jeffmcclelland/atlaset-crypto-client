import type { ProtocolContext } from './protocolContext'
import {
  openProtocolEnvelope,
  sealProtocolEnvelope,
  type ProtocolEnvelopeV2,
} from './protocolEnvelope'
import { assertBytes, hkdfSha256 } from './protocolEncoding'
import { OBJECT_KEY_WRAP_PURPOSE } from './protocolProfile'
import { AccountRootHandle, copyAccountRoot } from './secretHandles'

function assertObjectKeyContext(
  context: ProtocolContext,
): asserts context is ProtocolContext<'object-key'> {
  if (context.kind !== 'object-key') {
    throw new Error('Object-key wrapping requires an object-key context')
  }
}

async function objectKeyWrappingKey(
  root: AccountRootHandle,
  context: ProtocolContext<'object-key'>,
): Promise<Uint8Array> {
  const material = copyAccountRoot(root)
  try {
    return await hkdfSha256(material, context.bytes(), OBJECT_KEY_WRAP_PURPOSE)
  } finally {
    material.fill(0)
  }
}

export async function wrapObjectKey(
  root: AccountRootHandle,
  oek: Uint8Array,
  context: ProtocolContext<'object-key'>,
): Promise<ProtocolEnvelopeV2> {
  assertObjectKeyContext(context)
  assertBytes(oek, 32, 'Object encryption key')
  const key = await objectKeyWrappingKey(root, context)
  try {
    return await sealProtocolEnvelope(key, oek, context)
  } finally {
    key.fill(0)
  }
}

export async function openObjectKeyEnvelope(
  root: AccountRootHandle,
  envelope: ProtocolEnvelopeV2,
  context: ProtocolContext<'object-key'>,
): Promise<Uint8Array> {
  assertObjectKeyContext(context)
  const key = await objectKeyWrappingKey(root, context)
  let oek: Uint8Array | undefined
  try {
    oek = await openProtocolEnvelope(key, envelope, context)
    assertBytes(oek, 32, 'Object encryption key')
    return oek
  } catch (error) {
    oek?.fill(0)
    throw error
  } finally {
    key.fill(0)
  }
}
