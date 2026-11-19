import { writeFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { generateRecoveryV2CandidateVectors } from '../dist/index.js'

const output = resolve('vectors/recovery-v2-candidate-v1.json')
const vectors = await generateRecoveryV2CandidateVectors()
await writeFile(output, `${JSON.stringify(vectors, null, 2)}\n`, 'utf8')
console.log(output)
