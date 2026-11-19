import _sodium from 'libsodium-wrappers-sumo'
import type { ProtocolContext } from './protocolContext'
import {
  openProtocolEnvelope,
  sealProtocolEnvelope,
  type ProtocolEnvelopeV2,
} from './protocolEnvelope'
import { hkdfSha256 } from './protocolEncoding'
import { PASSWORD_ROOT_WRAP_PURPOSE } from './protocolProfile'
import {
  AccountRootHandle,
  OpaqueExportKeyHandle,
  copyAccountRoot,
  copyOpaqueExportKey,
} from './secretHandles'

function assertPasswordContext(context: ProtocolContext): void {
  if (context.kind !== 'password-root') {
    throw new Error('Password root wrapping requires a password-root context')
  }
}

async function passwordWrappingKey(
  exportKey: OpaqueExportKeyHandle,
  context: ProtocolContext<'password-root'>,
): Promise<Uint8Array> {
  const material = copyOpaqueExportKey(exportKey)
  try {
    return await hkdfSha256(material, context.bytes(), PASSWORD_ROOT_WRAP_PURPOSE)
  } finally {
    material.fill(0)
  }
}

export async function createAccountRoot(): Promise<AccountRootHandle> {
  await _sodium.ready
  return new AccountRootHandle(_sodium.randombytes_buf(32))
}

/** Internal constructor for deterministic vectors and explicit migration only. */
export function accountRootFromBytes(root: Uint8Array): AccountRootHandle {
  return new AccountRootHandle(root)
}

export async function createPasswordEnvelope(
  root: AccountRootHandle,
  exportKey: OpaqueExportKeyHandle,
  context: ProtocolContext<'password-root'>,
): Promise<ProtocolEnvelopeV2> {
  assertPasswordContext(context)
  const key = await passwordWrappingKey(exportKey, context)
  const rootBytes = copyAccountRoot(root)
  try {
    return await sealProtocolEnvelope(key, rootBytes, context)
  } finally {
    key.fill(0)
    rootBytes.fill(0)
  }
}

export async function openPasswordEnvelope(
  envelope: ProtocolEnvelopeV2,
  exportKey: OpaqueExportKeyHandle,
  context: ProtocolContext<'password-root'>,
): Promise<AccountRootHandle> {
  assertPasswordContext(context)
  const key = await passwordWrappingKey(exportKey, context)
  let rootBytes: Uint8Array | undefined
  try {
    rootBytes = await openProtocolEnvelope(key, envelope, context)
    return new AccountRootHandle(rootBytes)
  } finally {
    key.fill(0)
    rootBytes?.fill(0)
  }
}

export async function rewrapAccountRoot(
  currentEnvelope: ProtocolEnvelopeV2,
  currentExportKey: OpaqueExportKeyHandle,
  currentContext: ProtocolContext<'password-root'>,
  replacementExportKey: OpaqueExportKeyHandle,
  replacementContext: ProtocolContext<'password-root'>,
): Promise<ProtocolEnvelopeV2> {
  const root = await openPasswordEnvelope(currentEnvelope, currentExportKey, currentContext)
  try {
    return await createPasswordEnvelope(root, replacementExportKey, replacementContext)
  } finally {
    root.dispose()
  }
}
