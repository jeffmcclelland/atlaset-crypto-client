import type { ProtocolContext } from './protocolContext';
import { type ProtocolEnvelopeV2 } from './protocolEnvelope';
import { AccountRootHandle } from './secretHandles';
export declare function wrapObjectKey(root: AccountRootHandle, oek: Uint8Array, context: ProtocolContext<'object-key'>): Promise<ProtocolEnvelopeV2>;
export declare function openObjectKeyEnvelope(root: AccountRootHandle, envelope: ProtocolEnvelopeV2, context: ProtocolContext<'object-key'>): Promise<Uint8Array>;
//# sourceMappingURL=objectKeys.d.ts.map