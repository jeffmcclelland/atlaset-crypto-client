import type { ProtocolContext } from './protocolContext';
import { RecipientPrivateKeyHandle } from './secretHandles';
export declare const SEALED_GRANT_ALGORITHM: "x25519-xsalsa20poly1305-sealedbox";
export interface RecipientKeypair {
    publicKeyB64u: string;
    privateKey: RecipientPrivateKeyHandle;
}
export interface SealedGrantV2 {
    v: 2;
    alg: typeof SEALED_GRANT_ALGORITHM;
    ciphertext_b64u: string;
}
export declare function generateRecipientKeypair(): Promise<RecipientKeypair>;
export declare function importRecipientPrivateKey(privateKeyB64u: string): RecipientPrivateKeyHandle;
/** Internal deterministic primitive used only by the public-vector generator. */
export declare function recipientKeypairFromSeed(seed: Uint8Array): Promise<{
    publicKeyB64u: string;
    privateKeyB64u: string;
}>;
export declare function sealContextBoundGrant(payload: Uint8Array, recipientPublicKeyB64u: string, context: ProtocolContext): Promise<SealedGrantV2>;
/** Internal deterministic primitive used only by the public-vector generator. */
export declare function sealContextBoundGrantWithSeed(payload: Uint8Array, recipientPublicKeyB64u: string, context: ProtocolContext, ephemeralSeed: Uint8Array): Promise<SealedGrantV2>;
export declare function openContextBoundGrant(sealed: SealedGrantV2, recipientPublicKeyB64u: string, recipientPrivateKey: RecipientPrivateKeyHandle, context: ProtocolContext): Promise<Uint8Array>;
export declare function createInheritanceGrant(oek: Uint8Array, recipientPublicKeyB64u: string, context: ProtocolContext<'inheritance-grant'>): Promise<SealedGrantV2>;
export declare function openInheritanceGrant(sealed: SealedGrantV2, recipientPublicKeyB64u: string, recipientPrivateKey: RecipientPrivateKeyHandle, context: ProtocolContext<'inheritance-grant'>): Promise<Uint8Array>;
//# sourceMappingURL=inheritanceGrants.d.ts.map