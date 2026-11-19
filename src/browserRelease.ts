import * as api from './index'

export const BROWSER_RELEASE_GLOBAL = '__ATLASSET_CRYPTO_RELEASE__' as const
export const BROWSER_RELEASE_PACKAGE_VERSION = '0.3.0-candidate.1' as const

export interface AtlasetCryptoBrowserRelease {
  readonly schemaVersion: 1
  readonly packageName: 'atlaset-crypto-client'
  readonly packageVersion: typeof BROWSER_RELEASE_PACKAGE_VERSION
  readonly protocolVersion: typeof api.RECOVERY_PROTOCOL_VERSION
  readonly opaqueProfileId: typeof api.OPAQUE_CANDIDATE_PROFILE_ID
  readonly api: Readonly<typeof api>
}

declare global {
  // The public artifact deliberately exposes one reviewed module namespace.
  // Applications must validate its release manifest before accepting this value.
  // eslint-disable-next-line no-var
  var __ATLASSET_CRYPTO_RELEASE__: AtlasetCryptoBrowserRelease | undefined
}

if (Object.prototype.hasOwnProperty.call(globalThis, BROWSER_RELEASE_GLOBAL)) {
  throw new Error('Atlaset crypto release global already exists')
}

const browserRelease = Object.freeze({
  schemaVersion: 1,
  packageName: 'atlaset-crypto-client',
  packageVersion: BROWSER_RELEASE_PACKAGE_VERSION,
  protocolVersion: api.RECOVERY_PROTOCOL_VERSION,
  opaqueProfileId: api.OPAQUE_CANDIDATE_PROFILE_ID,
  api: Object.freeze(api),
}) satisfies AtlasetCryptoBrowserRelease

Object.defineProperty(globalThis, BROWSER_RELEASE_GLOBAL, {
  configurable: true,
  enumerable: false,
  writable: false,
  value: browserRelease,
})
