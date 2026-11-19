export declare function utf8(value: string): Uint8Array;
export declare function decodeUtf8(value: Uint8Array): string;
export declare function encodeBase64Url(value: Uint8Array): string;
export declare function decodeBase64Url(value: string, expectedLength?: number): Uint8Array;
export declare function equalBytes(left: Uint8Array, right: Uint8Array): boolean;
export declare function copyBytes(value: Uint8Array): Uint8Array;
export declare function assertBytes(value: Uint8Array, length: number, label: string): void;
export declare function assertExactKeys(candidate: Record<string, unknown>, expected: readonly string[], label: string): void;
export declare function canonicalJsonBytes(value: readonly unknown[]): Uint8Array;
export declare function sha256(value: Uint8Array): Promise<Uint8Array>;
export declare function hkdfSha256(inputKeyMaterial: Uint8Array, context: Uint8Array, purpose: string): Promise<Uint8Array>;
//# sourceMappingURL=protocolEncoding.d.ts.map