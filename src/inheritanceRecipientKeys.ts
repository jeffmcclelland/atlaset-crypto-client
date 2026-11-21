import _sodium from 'libsodium-wrappers-sumo'
import type { ProtocolContext } from './protocolContext'
import { inheritanceRecipientPublicKey } from './protocolContext'
import {
  openProtocolEnvelope,
  sealProtocolEnvelope,
  type ProtocolEnvelopeV2,
} from './protocolEnvelope'
import {
  assertBytes,
  decodeBase64Url,
  equalBytes,
  hkdfSha256,
} from './protocolEncoding'
import { INHERITANCE_RECIPIENT_KEY_WRAP_PURPOSE } from './protocolProfile'
import {
  AccountRootHandle,
  RecipientPrivateKeyHandle,
  copyAccountRoot,
  copyRecipientPrivateKey,
} from './secretHandles'

function assertInheritanceRecipientKeyContext(
  context: ProtocolContext,
): asserts context is ProtocolContext<'inheritance-recipient-key'> {
  if (context.kind !== 'inheritance-recipient-key') {
    throw new Error('Inheritance recipient private-key wrapping requires an inheritance-recipient-key context')
  }
  inheritanceRecipientPublicKey(context as ProtocolContext<'inheritance-recipient-key'>)
}

async function wrappingKey(
  recipientRoot: AccountRootHandle,
  context: ProtocolContext<'inheritance-recipient-key'>,
): Promise<Uint8Array> {
  const root = copyAccountRoot(recipientRoot)
  try {
    return await hkdfSha256(
      root,
      context.bytes(),
      INHERITANCE_RECIPIENT_KEY_WRAP_PURPOSE,
    )
  } finally {
    root.fill(0)
  }
}

async function assertPrivateKeyMatchesContext(
  privateKey: Uint8Array,
  context: ProtocolContext<'inheritance-recipient-key'>,
): Promise<void> {
  await _sodium.ready
  assertBytes(privateKey, _sodium.crypto_box_SECRETKEYBYTES, 'Recipient private key')
  const actualPublicKey = _sodium.crypto_scalarmult_base(privateKey)
  const expectedPublicKey = decodeBase64Url(
    inheritanceRecipientPublicKey(context),
    _sodium.crypto_box_PUBLICKEYBYTES,
  )
  try {
    if (!equalBytes(actualPublicKey, expectedPublicKey)) {
      throw new Error('Recipient private key does not match the pinned inheritance public key')
    }
  } finally {
    actualPublicKey.fill(0)
    expectedPublicKey.fill(0)
  }
}

export async function wrapInheritanceRecipientPrivateKey(
  recipientRoot: AccountRootHandle,
  recipientPrivateKey: RecipientPrivateKeyHandle,
  context: ProtocolContext<'inheritance-recipient-key'>,
): Promise<ProtocolEnvelopeV2> {
  assertInheritanceRecipientKeyContext(context)
  const privateKey = copyRecipientPrivateKey(recipientPrivateKey)
  let key: Uint8Array | undefined
  try {
    await assertPrivateKeyMatchesContext(privateKey, context)
    key = await wrappingKey(recipientRoot, context)
    return await sealProtocolEnvelope(key, privateKey, context)
  } finally {
    privateKey.fill(0)
    key?.fill(0)
  }
}

export async function openInheritanceRecipientPrivateKeyEnvelope(
  recipientRoot: AccountRootHandle,
  envelope: ProtocolEnvelopeV2,
  context: ProtocolContext<'inheritance-recipient-key'>,
): Promise<RecipientPrivateKeyHandle> {
  assertInheritanceRecipientKeyContext(context)
  const key = await wrappingKey(recipientRoot, context)
  let privateKey: Uint8Array | undefined
  try {
    privateKey = await openProtocolEnvelope(key, envelope, context)
    await assertPrivateKeyMatchesContext(privateKey, context)
    return new RecipientPrivateKeyHandle(privateKey)
  } finally {
    key.fill(0)
    privateKey?.fill(0)
  }
}
