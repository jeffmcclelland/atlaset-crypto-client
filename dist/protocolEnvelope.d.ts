import type { ProtocolContext } from './protocolContext';
export declare const PROTOCOL_ENVELOPE_ALGORITHM: "xchacha20poly1305-ietf";
export declare const MAX_PROTOCOL_PLAINTEXT_BYTES = 1048576;
export interface ProtocolEnvelopeV2 {
    v: 2;
    alg: typeof PROTOCOL_ENVELOPE_ALGORITHM;
    nonce_b64u: string;
    ciphertext_b64u: string;
}
export declare function sealProtocolEnvelope(key: Uint8Array, plaintext: Uint8Array, context: ProtocolContext): Promise<ProtocolEnvelopeV2>;
/** Internal deterministic primitive used only by the public-vector generator. */
export declare function sealProtocolEnvelopeWithNonce(key: Uint8Array, plaintext: Uint8Array, context: ProtocolContext, nonce: Uint8Array): Promise<ProtocolEnvelopeV2>;
export declare function openProtocolEnvelope(key: Uint8Array, envelope: ProtocolEnvelopeV2, context: ProtocolContext): Promise<Uint8Array>;
export declare function digestProtocolEnvelope(envelope: ProtocolEnvelopeV2): Promise<string>;
//# sourceMappingURL=protocolEnvelope.d.ts.map