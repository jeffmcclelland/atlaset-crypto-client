import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { derivePrivateLookupHashForKey } from '../../src/metadataLookup'
import { verifyKnownAnswers } from './acceptance.mjs'

const vectors = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'))
const syntheticKey = Uint8Array.from({ length: 32 }, (_, index) => index)

describe('private lookup fixed answers', () => {
  it('matches all eleven comparison encodings with the package implementation', async () => {
    const count = await verifyKnownAnswers(
      (binding, input) => derivePrivateLookupHashForKey(syntheticKey, binding.ownerId, input),
      vectors,
    )
    expect(count).toBe(11)
  })
})
