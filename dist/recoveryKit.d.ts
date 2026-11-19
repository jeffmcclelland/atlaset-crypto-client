import type { ProtocolContext } from './protocolContext';
import { type ProtocolEnvelopeV2 } from './protocolEnvelope';
import { AccountRootHandle } from './secretHandles';
export interface RecoveryKit {
    phrase: string;
    envelope: ProtocolEnvelopeV2;
}
export declare function createRecoveryKit(root: AccountRootHandle, context: ProtocolContext<'word-root'>): Promise<RecoveryKit>;
/** Internal deterministic primitive used only by the public-vector generator. */
export declare function createRecoveryKitFromEntropy(root: AccountRootHandle, context: ProtocolContext<'word-root'>, entropy: Uint8Array): Promise<RecoveryKit>;
export declare function openRecoveryKit(phrase: string, envelope: ProtocolEnvelopeV2, context: ProtocolContext<'word-root'>): Promise<AccountRootHandle>;
//# sourceMappingURL=recoveryKit.d.ts.map