import { createHash } from 'node:crypto'
import { mkdir, readFile, readdir, rename, rm, writeFile } from 'node:fs/promises'
import { basename, resolve } from 'node:path'
import { build } from 'vite'

export const BROWSER_RELEASE_SCHEMA_VERSION = 1
export const BROWSER_RELEASE_GLOBAL = '__ATLASSET_CRYPTO_RELEASE__'
export const PROTOCOL_SOURCE_COMMIT = 'fe3c1760c6d7d64b6a4598bf6fe2278f1fbd932d'
export const OPAQUE_PROFILE_ID = 'atlaset-opaque-v2-serenity-1.1.0-ristretto255-sha512-argon2id-m65536-t3-p4'

export function digest(algorithm, value, encoding = 'hex') {
  return createHash(algorithm).update(value).digest(encoding)
}

export function canonicalJson(value) {
  return `${JSON.stringify(value, null, 2)}\n`
}

async function productionComponents(lock) {
  return Object.entries(lock.packages)
    .filter(([path, value]) => path && path.startsWith('node_modules/') && !value.dev)
    .map(([path, value]) => {
      const name = path.slice('node_modules/'.length)
      const component = {
        type: 'library',
        name,
        version: value.version,
        purl: `pkg:npm/${name.replace(/^@/, '%40')}@${value.version}`,
      }
      if (value.integrity) {
        component.hashes = [{ alg: 'SHA-512', content: value.integrity.replace(/^sha512-/, '') }]
      }
      return component
    })
    .sort((left, right) => left.name.localeCompare(right.name) || left.version.localeCompare(right.version))
}

export async function buildBrowserRelease({ root = process.cwd(), outDir, sourceCommit }) {
  if (!outDir) throw new Error('Browser release output directory is required')
  if (!/^[0-9a-f]{40}$/.test(sourceCommit ?? '')) {
    throw new Error('A full source commit is required for the browser release')
  }

  const absoluteOutDir = resolve(root, outDir)
  const stagingDir = resolve(absoluteOutDir, '.build')
  await rm(absoluteOutDir, { recursive: true, force: true })
  await mkdir(stagingDir, { recursive: true })

  await build({
    root,
    configFile: false,
    logLevel: 'warn',
    resolve: {
      conditions: ['browser', 'import', 'module', 'default'],
      alias: [
        {
          find: /^libsodium-sumo$/,
          replacement: resolve(root, 'node_modules/libsodium-sumo/dist/modules-sumo/libsodium-sumo.js'),
        },
        { find: 'fs', replacement: resolve(root, 'src/browserNodeBuiltinUnavailable.ts') },
        { find: 'url', replacement: resolve(root, 'src/browserNodeBuiltinUnavailable.ts') },
        { find: 'path', replacement: resolve(root, 'src/browserNodeBuiltinUnavailable.ts') },
      ],
    },
    build: {
      outDir: stagingDir,
      emptyOutDir: true,
      sourcemap: false,
      minify: 'esbuild',
      target: 'es2022',
      lib: {
        entry: resolve(root, 'src/browserRelease.ts'),
        name: 'AtlasetCryptoReleaseArtifact',
        formats: ['iife'],
        fileName: () => 'atlaset-crypto.js',
      },
      rollupOptions: {
        output: { inlineDynamicImports: true },
        onwarn(warning, warn) {
          if (warning.code === 'EVAL') return
          warn(warning)
        },
      },
    },
  })

  const stagedFiles = await readdir(stagingDir)
  if (stagedFiles.length !== 1 || stagedFiles[0] !== 'atlaset-crypto.js') {
    throw new Error(`Self-contained browser build emitted unexpected files: ${stagedFiles.join(', ')}`)
  }

  const artifactBytes = await readFile(resolve(stagingDir, stagedFiles[0]))
  const artifactSha256 = digest('sha256', artifactBytes)
  const artifactSha384Base64 = digest('sha384', artifactBytes, 'base64')
  const artifactFile = `atlaset-crypto.${artifactSha256}.js`
  await rename(resolve(stagingDir, stagedFiles[0]), resolve(absoluteOutDir, artifactFile))
  await rm(stagingDir, { recursive: true, force: true })

  const packageJsonBytes = await readFile(resolve(root, 'package.json'))
  const packageJson = JSON.parse(packageJsonBytes)
  const packageLockBytes = await readFile(resolve(root, 'package-lock.json'))
  const packageLock = JSON.parse(packageLockBytes)
  const vectorBytes = await readFile(resolve(root, 'vectors/recovery-v2-candidate-v1.json'))

  const sbom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: {
      component: {
        type: 'library',
        name: packageJson.name,
        version: packageJson.version,
        purl: `pkg:npm/${packageJson.name}@${packageJson.version}`,
      },
    },
    components: await productionComponents(packageLock),
  }
  const sbomFile = 'crypto-sbom.cdx.json'
  const sbomBytes = Buffer.from(canonicalJson(sbom))
  await writeFile(resolve(absoluteOutDir, sbomFile), sbomBytes)

  const manifest = {
    schemaVersion: BROWSER_RELEASE_SCHEMA_VERSION,
    releaseId: `${packageJson.name}@${packageJson.version}`,
    package: { name: packageJson.name, version: packageJson.version },
    protocol: {
      version: 2,
      opaqueProfileId: OPAQUE_PROFILE_ID,
      sourceCommit: PROTOCOL_SOURCE_COMMIT,
      buildSourceCommit: sourceCommit,
    },
    artifact: {
      file: artifactFile,
      format: 'iife',
      global: BROWSER_RELEASE_GLOBAL,
      bytes: artifactBytes.byteLength,
      sha256: artifactSha256,
      sha384: digest('sha384', artifactBytes),
      integrity: `sha384-${artifactSha384Base64}`,
    },
    sbom: {
      file: sbomFile,
      format: 'CycloneDX-1.6',
      sha256: digest('sha256', sbomBytes),
    },
    inputs: {
      packageJsonSha256: digest('sha256', packageJsonBytes),
      packageLockSha256: digest('sha256', packageLockBytes),
      recoveryVector: {
        file: 'vectors/recovery-v2-candidate-v1.json',
        sha256: digest('sha256', vectorBytes),
      },
    },
    build: {
      command: 'npm run build:browser-release',
      node: '24.22.1',
      npm: '11.13.0',
      vite: packageJson.devDependencies.vite,
      target: 'es2022',
    },
  }
  await writeFile(resolve(absoluteOutDir, 'crypto-release.json'), canonicalJson(manifest))
  return manifest
}

export async function verifyBrowserRelease({ root = process.cwd(), releaseDir }) {
  const absoluteReleaseDir = resolve(root, releaseDir)
  const manifestBytes = await readFile(resolve(absoluteReleaseDir, 'crypto-release.json'))
  const manifest = JSON.parse(manifestBytes)
  const fail = (message) => { throw new Error(`Invalid browser release: ${message}`) }

  if (manifest.schemaVersion !== BROWSER_RELEASE_SCHEMA_VERSION) fail('unsupported manifest schema')
  if (manifest.releaseId !== 'atlaset-crypto-client@0.3.0-candidate.1') fail('unexpected release')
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
