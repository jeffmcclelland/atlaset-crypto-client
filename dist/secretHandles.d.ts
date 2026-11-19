declare const SECRET_ACCESS: unique symbol;
declare abstract class DisposableSecretHandle {
    #private;
    protected constructor(secret: Uint8Array, length: number, label: string);
    get isDisposed(): boolean;
    dispose(): void;
    [SECRET_ACCESS](label: string): Uint8Array;
}
export declare class AccountRootHandle extends DisposableSecretHandle {
    constructor(secret: Uint8Array);
}
export declare class OpaqueExportKeyHandle extends DisposableSecretHandle {
    constructor(secret: Uint8Array);
}
export declare class TransferSecretHandle extends DisposableSecretHandle {
    constructor(secret: Uint8Array);
}
export declare class RecipientPrivateKeyHandle extends DisposableSecretHandle {
    constructor(secret: Uint8Array);
}
export declare function copyAccountRoot(handle: AccountRootHandle): Uint8Array;
export declare function copyOpaqueExportKey(handle: OpaqueExportKeyHandle): Uint8Array;
export declare function copyTransferSecret(handle: TransferSecretHandle): Uint8Array;
export declare function copyRecipientPrivateKey(handle: RecipientPrivateKeyHandle): Uint8Array;
export {};
//# sourceMappingURL=secretHandles.d.ts.map