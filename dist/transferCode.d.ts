import type { ProtocolContext } from './protocolContext';
import { type ProtocolEnvelopeV2 } from './protocolEnvelope';
import { TransferSecretHandle } from './secretHandles';
export interface TransferCode {
    code: string;
    secret: TransferSecretHandle;
}
export declare function createTransferCode(): Promise<TransferCode>;
/** Internal deterministic primitive used only by the public-vector generator. */
export declare function transferCodeFromSecret(secret: Uint8Array): Promise<TransferCode>;
export declare function parseTransferCode(code: string): Promise<TransferSecretHandle>;
export declare function encryptContactTransfer(protectedPacket: Uint8Array, secret: TransferSecretHandle, context: ProtocolContext<'contact-transfer'>): Promise<ProtocolEnvelopeV2>;
export declare function openContactTransfer(envelope: ProtocolEnvelopeV2, secret: TransferSecretHandle, context: ProtocolContext<'contact-transfer'>): Promise<Uint8Array>;
//# sourceMappingURL=transferCode.d.ts.map