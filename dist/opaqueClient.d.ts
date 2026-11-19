import type { ProtocolContext } from './protocolContext';
import { OpaqueExportKeyHandle } from './secretHandles';
export interface OpaqueProtocolIdentifiers {
    client: string;
    server: string;
}
export declare function opaqueProtocolIdentifiers(context: ProtocolContext<'opaque-credential'>): OpaqueProtocolIdentifiers;
export declare function importOpaqueExportKey(exportKeyB64u: string): OpaqueExportKeyHandle;
export declare class OpaqueRegistrationHandle {
    #private;
    constructor(password: string, state: string, context: ProtocolContext<'opaque-credential'>);
    dispose(): void;
    finish(registrationResponse: string, expectedServerStaticPublicKeyB64u?: string): Promise<OpaqueRegistrationFinish>;
}
export interface OpaqueRegistrationStart {
    registrationRequest: string;
    handle: OpaqueRegistrationHandle;
}
export interface OpaqueRegistrationFinish {
    registrationRecord: string;
    serverStaticPublicKeyB64u: string;
    exportKey: OpaqueExportKeyHandle;
}
export declare function startOpaqueRegistration(password: string, context: ProtocolContext<'opaque-credential'>): Promise<OpaqueRegistrationStart>;
export declare class OpaqueLoginHandle {
    #private;
    constructor(password: string, state: string, context: ProtocolContext<'opaque-credential'>);
    dispose(): void;
    finish(loginResponse: string, expectedServerStaticPublicKeyB64u?: string): Promise<OpaqueLoginFinish>;
}
export interface OpaqueLoginStart {
    startLoginRequest: string;
    handle: OpaqueLoginHandle;
}
export interface OpaqueLoginFinish {
    finishLoginRequest: string;
    serverStaticPublicKeyB64u: string;
    exportKey: OpaqueExportKeyHandle;
}
export declare function startOpaqueLogin(password: string, context: ProtocolContext<'opaque-credential'>): Promise<OpaqueLoginStart>;
//# sourceMappingURL=opaqueClient.d.ts.map