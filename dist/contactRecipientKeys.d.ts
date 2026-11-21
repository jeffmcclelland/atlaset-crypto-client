import type { ProtocolContext } from './protocolContext';
import { type ProtocolEnvelopeV2 } from './protocolEnvelope';
import { AccountRootHandle, RecipientPrivateKeyHandle } from './secretHandles';
export declare function wrapContactRecipientPrivateKey(helperRoot: AccountRootHandle, recipientPrivateKey: RecipientPrivateKeyHandle, context: ProtocolContext<'contact-recipient-key'>): Promise<ProtocolEnvelopeV2>;
export declare function openContactRecipientPrivateKeyEnvelope(helperRoot: AccountRootHandle, envelope: ProtocolEnvelopeV2, context: ProtocolContext<'contact-recipient-key'>): Promise<RecipientPrivateKeyHandle>;
//# sourceMappingURL=contactRecipientKeys.d.ts.map