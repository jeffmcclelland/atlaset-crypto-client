import * as api from './index';
export declare const BROWSER_RELEASE_GLOBAL: "__ATLASSET_CRYPTO_RELEASE__";
export declare const BROWSER_RELEASE_PACKAGE_VERSION: "0.3.0-candidate.2";
export interface AtlasetCryptoBrowserRelease {
    readonly schemaVersion: 1;
    readonly packageName: 'atlaset-crypto-client';
    readonly packageVersion: typeof BROWSER_RELEASE_PACKAGE_VERSION;
    readonly protocolVersion: typeof api.RECOVERY_PROTOCOL_VERSION;
    readonly opaqueProfileId: typeof api.OPAQUE_CANDIDATE_PROFILE_ID;
    readonly api: Readonly<typeof api>;
}
declare global {
    var __ATLASSET_CRYPTO_RELEASE__: AtlasetCryptoBrowserRelease | undefined;
}
//# sourceMappingURL=browserRelease.d.ts.map