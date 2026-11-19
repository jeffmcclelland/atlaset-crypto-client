import type { ProtocolContext } from './protocolContext';
import { type ProtocolEnvelopeV2 } from './protocolEnvelope';
import { AccountRootHandle, OpaqueExportKeyHandle } from './secretHandles';
export declare function createAccountRoot(): Promise<AccountRootHandle>;
/** Internal constructor for deterministic vectors and explicit migration only. */
export declare function accountRootFromBytes(root: Uint8Array): AccountRootHandle;
export declare function createPasswordEnvelope(root: AccountRootHandle, exportKey: OpaqueExportKeyHandle, context: ProtocolContext<'password-root'>): Promise<ProtocolEnvelopeV2>;
export declare function openPasswordEnvelope(envelope: ProtocolEnvelopeV2, exportKey: OpaqueExportKeyHandle, context: ProtocolContext<'password-root'>): Promise<AccountRootHandle>;
export declare function rewrapAccountRoot(currentEnvelope: ProtocolEnvelopeV2, currentExportKey: OpaqueExportKeyHandle, currentContext: ProtocolContext<'password-root'>, replacementExportKey: OpaqueExportKeyHandle, replacementContext: ProtocolContext<'password-root'>): Promise<ProtocolEnvelopeV2>;
//# sourceMappingURL=accountRoot.d.ts.map