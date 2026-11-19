import { execFileSync } from 'node:child_process'
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { resolve } from 'node:path'
import { buildBrowserRelease } from './browser-release-lib.mjs'
import { digest, verifyBrowserRelease } from './browser-release-verify-lib.mjs'

const root = process.cwd()
const sourceCommit = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim()
const scratch = await mkdtemp(resolve(tmpdir(), 'atlaset-crypto-repro-'))
const first = resolve(scratch, 'first')
const second = resolve(scratch, 'second')

try {
  const firstManifest = await buildBrowserRelease({ root, outDir: first, sourceCommit })
  const secondManifest = await buildBrowserRelease({ root, outDir: second, sourceCommit })
  await verifyBrowserRelease({ root, releaseDir: first })
  await verifyBrowserRelease({ root, releaseDir: second })

  const firstFiles = (await readdir(first)).sort()
  const secondFiles = (await readdir(second)).sort()
  if (JSON.stringify(firstFiles) !== JSON.stringify(secondFiles)) {
    throw new Error('Clean browser builds emitted different file sets')
  }
  for (const file of firstFiles) {
    const firstBytes = await readFile(resolve(first, file))
    const secondBytes = await readFile(resolve(second, file))
    if (!firstBytes.equals(secondBytes)) throw new Error(`Clean browser builds differ: ${file}`)
  }

  console.log(JSON.stringify({
    identicalBuilds: true,
    files: firstFiles,
    artifactSha256: firstManifest.artifact.sha256,
    manifestSha256: digest('sha256', await readFile(resolve(first, 'crypto-release.json'))),
  }, null, 2))
} finally {
  await rm(scratch, { recursive: true, force: true })
}
