import { mkdir, readFile, readdir, rename, rm, writeFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { build } from 'vite'
import {
  BROWSER_RELEASE_GLOBAL,
  BROWSER_RELEASE_SCHEMA_VERSION,
  OPAQUE_PROFILE_ID,
  PROTOCOL_SOURCE_COMMIT,
  canonicalJson,
  digest,
} from './browser-release-verify-lib.mjs'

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
