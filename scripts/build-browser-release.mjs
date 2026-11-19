import { execFileSync } from 'node:child_process'
import { resolve } from 'node:path'
import { buildBrowserRelease } from './browser-release-lib.mjs'
import { releaseSummary } from './browser-release-verify-lib.mjs'

const root = process.cwd()
const outArg = process.argv.indexOf('--out-dir')
const outDir = outArg === -1 ? 'browser-release' : process.argv[outArg + 1]
if (!outDir) throw new Error('--out-dir requires a value')
const sourceCommit = process.env.ATLASSET_CRYPTO_SOURCE_COMMIT || execFileSync(
  'git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' },
).trim()

const manifest = await buildBrowserRelease({ root, outDir: resolve(root, outDir), sourceCommit })
console.log(JSON.stringify(releaseSummary(manifest), null, 2))
