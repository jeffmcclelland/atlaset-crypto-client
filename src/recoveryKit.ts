import { entropyToMnemonic, mnemonicToEntropy, validateMnemonic } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import type { ProtocolContext } from './protocolContext'
import {
  openProtocolEnvelope,
  sealProtocolEnvelope,
  type ProtocolEnvelopeV2,
} from './protocolEnvelope'
import { assertBytes, hkdfSha256 } from './protocolEncoding'
import { WORD_ROOT_WRAP_PURPOSE } from './protocolProfile'
import { AccountRootHandle, copyAccountRoot } from './secretHandles'

const RECOVERY_ENTROPY_BYTES = 16

export interface RecoveryKit {
  phrase: string
  envelope: ProtocolEnvelopeV2
}

function assertWordContext(context: ProtocolContext): void {
  if (context.kind !== 'word-root') {
    throw new Error('Recovery kit requires a word-root context')
  }
}

function parseCanonicalPhrase(phrase: string): Uint8Array {
  if (typeof phrase !== 'string' || !validateMnemonic(phrase, wordlist)) {
    throw new Error('Recovery phrase is invalid')
  }
  let entropy: Uint8Array
  try {
    entropy = new Uint8Array(mnemonicToEntropy(phrase, wordlist))
  } catch {
    throw new Error('Recovery phrase is invalid')
  }
  if (entropy.length !== RECOVERY_ENTROPY_BYTES || entropyToMnemonic(entropy, wordlist) !== phrase) {
    entropy.fill(0)
    throw new Error('Recovery phrase is invalid')
  }
  return entropy
}

async function wordWrappingKey(
  entropy: Uint8Array,
  context: ProtocolContext<'word-root'>,
): Promise<Uint8Array> {
  return hkdfSha256(entropy, context.bytes(), WORD_ROOT_WRAP_PURPOSE)
}

export async function createRecoveryKit(
  root: AccountRootHandle,
  context: ProtocolContext<'word-root'>,
): Promise<RecoveryKit> {
  const entropy = crypto.getRandomValues(new Uint8Array(RECOVERY_ENTROPY_BYTES))
  return createRecoveryKitFromEntropy(root, context, entropy)
}

/** Internal deterministic primitive used only by the public-vector generator. */
export async function createRecoveryKitFromEntropy(
  root: AccountRootHandle,
  context: ProtocolContext<'word-root'>,
  entropy: Uint8Array,
): Promise<RecoveryKit> {
  assertWordContext(context)
  assertBytes(entropy, RECOVERY_ENTROPY_BYTES, 'Recovery entropy')
  const localEntropy = new Uint8Array(entropy)
  const rootBytes = copyAccountRoot(root)
  let key: Uint8Array | undefined
  try {
    const phrase = entropyToMnemonic(localEntropy, wordlist)
    key = await wordWrappingKey(localEntropy, context)
    return {
      phrase,
      envelope: await sealProtocolEnvelope(key, rootBytes, context),
    }
  } finally {
    localEntropy.fill(0)
    rootBytes.fill(0)
    key?.fill(0)
  }
}

export async function openRecoveryKit(
  phrase: string,
  envelope: ProtocolEnvelopeV2,
  context: ProtocolContext<'word-root'>,
): Promise<AccountRootHandle> {
  assertWordContext(context)
  const entropy = parseCanonicalPhrase(phrase)
  let key: Uint8Array | undefined
  let rootBytes: Uint8Array | undefined
  try {
    key = await wordWrappingKey(entropy, context)
    rootBytes = await openProtocolEnvelope(key, envelope, context)
    return new AccountRootHandle(rootBytes)
  } catch {
    throw new Error('Recovery kit could not be opened')
  } finally {
    entropy.fill(0)
    key?.fill(0)
    rootBytes?.fill(0)
  }
}
