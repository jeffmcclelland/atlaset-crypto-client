import { createHash } from 'node:crypto'
import { readFile, readdir } from 'node:fs/promises'
import { basename, resolve } from 'node:path'

export const BROWSER_RELEASE_SCHEMA_VERSION = 1
export const BROWSER_RELEASE_GLOBAL = '__ATLASSET_CRYPTO_RELEASE__'
export const PROTOCOL_SOURCE_COMMIT = '27b7a14dbb2b682560d6090eb8b1e3b7087fb6c8'
export const OPAQUE_PROFILE_ID = 'atlaset-opaque-v2-serenity-1.1.0-ristretto255-sha512-argon2id-m65536-t3-p4'

export function digest(algorithm, value, encoding = 'hex') {
  return createHash(algorithm).update(value).digest(encoding)
}

export function canonicalJson(value) {
  return `${JSON.stringify(value, null, 2)}\n`
}

export async function verifyBrowserRelease({ root = process.cwd(), releaseDir }) {
  const absoluteReleaseDir = resolve(root, releaseDir)
  const manifestBytes = await readFile(resolve(absoluteReleaseDir, 'crypto-release.json'))
  const manifest = JSON.parse(manifestBytes)
  const fail = (message) => { throw new Error(`Invalid browser release: ${message}`) }

  if (manifest.schemaVersion !== BROWSER_RELEASE_SCHEMA_VERSION) fail('unsupported manifest schema')
  if (manifest.releaseId !== 'atlaset-crypto-client@0.3.0-candidate.2') fail('unexpected release')
  if (manifest.protocol?.sourceCommit !== PROTOCOL_SOURCE_COMMIT) fail('unexpected protocol source')
  if (manifest.protocol?.opaqueProfileId !== OPAQUE_PROFILE_ID) fail('unexpected OPAQUE profile')
  if (manifest.artifact?.global !== BROWSER_RELEASE_GLOBAL) fail('unexpected browser global')
  if (!/^atlaset-crypto\.[0-9a-f]{64}\.js$/.test(manifest.artifact?.file ?? '')) fail('artifact is not content addressed')
  if (!/^sha384-[A-Za-z0-9+/]+={0,2}$/.test(manifest.artifact?.integrity ?? '')) fail('invalid SRI')

  const artifactBytes = await readFile(resolve(absoluteReleaseDir, manifest.artifact.file))
  const artifactSha256 = digest('sha256', artifactBytes)
  const artifactSha384 = digest('sha384', artifactBytes)
  const artifactSri = `sha384-${digest('sha384', artifactBytes, 'base64')}`
  if (artifactSha256 !== manifest.artifact.sha256) fail('artifact SHA-256 mismatch')
  if (artifactSha384 !== manifest.artifact.sha384) fail('artifact SHA-384 mismatch')
  if (artifactSri !== manifest.artifact.integrity) fail('artifact SRI mismatch')
  if (manifest.artifact.bytes !== artifactBytes.byteLength) fail('artifact byte count mismatch')
  if (manifest.artifact.file !== `atlaset-crypto.${artifactSha256}.js`) fail('artifact filename mismatch')

  const artifactText = artifactBytes.toString('utf8')
  const hasModuleBoundary = /\bimport\s*\(/.test(artifactText)
    || /(?:^|[;}])\s*import\s+(?:["'{*]|\w+\s+from\b)/m.test(artifactText)
    || /(?:^|[;}])\s*export\s+(?:\{|default\b|const\b|let\b|var\b|function\b|class\b|\*)/m.test(artifactText)
  if (hasModuleBoundary) fail('artifact contains an import/export fallback')
  if (/sourceMappingURL/.test(artifactText)) fail('artifact contains an unverified source-map reference')

  const sbomBytes = await readFile(resolve(absoluteReleaseDir, manifest.sbom.file))
  if (digest('sha256', sbomBytes) !== manifest.sbom.sha256) fail('SBOM digest mismatch')
  const sbom = JSON.parse(sbomBytes)
  if (sbom.bomFormat !== 'CycloneDX' || sbom.specVersion !== '1.6') fail('unexpected SBOM format')

  const files = (await readdir(absoluteReleaseDir)).sort()
  const expectedFiles = ['crypto-release.json', manifest.sbom.file, manifest.artifact.file].sort()
  if (JSON.stringify(files) !== JSON.stringify(expectedFiles)) fail(`unexpected release files: ${files.join(', ')}`)

  return { manifest, files }
}

export function releaseSummary(manifest) {
  return {
    releaseId: manifest.releaseId,
    sourceCommit: manifest.protocol.buildSourceCommit,
    artifact: basename(manifest.artifact.file),
    bytes: manifest.artifact.bytes,
    sha256: manifest.artifact.sha256,
    integrity: manifest.artifact.integrity,
    sbomSha256: manifest.sbom.sha256,
  }
}
