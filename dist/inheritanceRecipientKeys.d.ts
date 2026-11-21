import type { ProtocolContext } from './protocolContext';
import { type ProtocolEnvelopeV2 } from './protocolEnvelope';
import { AccountRootHandle, RecipientPrivateKeyHandle } from './secretHandles';
export declare function wrapInheritanceRecipientPrivateKey(recipientRoot: AccountRootHandle, recipientPrivateKey: RecipientPrivateKeyHandle, context: ProtocolContext<'inheritance-recipient-key'>): Promise<ProtocolEnvelopeV2>;
export declare function openInheritanceRecipientPrivateKeyEnvelope(recipientRoot: AccountRootHandle, envelope: ProtocolEnvelopeV2, context: ProtocolContext<'inheritance-recipient-key'>): Promise<RecipientPrivateKeyHandle>;
//# sourceMappingURL=inheritanceRecipientKeys.d.ts.map