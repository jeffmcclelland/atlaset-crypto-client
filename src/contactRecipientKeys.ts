import _sodium from 'libsodium-wrappers-sumo'
import type { ProtocolContext } from './protocolContext'
import { contactRecipientPublicKey } from './protocolContext'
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
import { CONTACT_RECIPIENT_KEY_WRAP_PURPOSE } from './protocolProfile'
import {
  AccountRootHandle,
  RecipientPrivateKeyHandle,
  copyAccountRoot,
  copyRecipientPrivateKey,
} from './secretHandles'

function assertContactRecipientKeyContext(
  context: ProtocolContext,
): asserts context is ProtocolContext<'contact-recipient-key'> {
  if (context.kind !== 'contact-recipient-key') {
    throw new Error('Contact recipient private-key wrapping requires a contact-recipient-key context')
  }
  contactRecipientPublicKey(context as ProtocolContext<'contact-recipient-key'>)
}

async function wrappingKey(
  helperRoot: AccountRootHandle,
  context: ProtocolContext<'contact-recipient-key'>,
): Promise<Uint8Array> {
  const root = copyAccountRoot(helperRoot)
  try {
    return await hkdfSha256(root, context.bytes(), CONTACT_RECIPIENT_KEY_WRAP_PURPOSE)
  } finally {
    root.fill(0)
  }
}

async function assertPrivateKeyMatchesContext(
  privateKey: Uint8Array,
  context: ProtocolContext<'contact-recipient-key'>,
): Promise<void> {
  await _sodium.ready
  assertBytes(privateKey, _sodium.crypto_box_SECRETKEYBYTES, 'Recipient private key')
  const actualPublicKey = _sodium.crypto_scalarmult_base(privateKey)
  const expectedPublicKey = decodeBase64Url(
    contactRecipientPublicKey(context),
    _sodium.crypto_box_PUBLICKEYBYTES,
  )
  try {
    if (!equalBytes(actualPublicKey, expectedPublicKey)) {
      throw new Error('Recipient private key does not match the pinned public key')
    }
  } finally {
    actualPublicKey.fill(0)
    expectedPublicKey.fill(0)
  }
}

export async function wrapContactRecipientPrivateKey(
  helperRoot: AccountRootHandle,
  recipientPrivateKey: RecipientPrivateKeyHandle,
  context: ProtocolContext<'contact-recipient-key'>,
): Promise<ProtocolEnvelopeV2> {
  assertContactRecipientKeyContext(context)
  const privateKey = copyRecipientPrivateKey(recipientPrivateKey)
  let key: Uint8Array | undefined
  try {
    await assertPrivateKeyMatchesContext(privateKey, context)
    key = await wrappingKey(helperRoot, context)
    return await sealProtocolEnvelope(key, privateKey, context)
  } finally {
    privateKey.fill(0)
    key?.fill(0)
  }
}

export async function openContactRecipientPrivateKeyEnvelope(
  helperRoot: AccountRootHandle,
  envelope: ProtocolEnvelopeV2,
  context: ProtocolContext<'contact-recipient-key'>,
): Promise<RecipientPrivateKeyHandle> {
  assertContactRecipientKeyContext(context)
  const key = await wrappingKey(helperRoot, context)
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
