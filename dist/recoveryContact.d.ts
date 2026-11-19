import type { ProtocolContext } from './protocolContext';
import { type SealedGrantV2 } from './inheritanceGrants';
import { type ProtocolEnvelopeV2 } from './protocolEnvelope';
import { AccountRootHandle, type RecipientPrivateKeyHandle } from './secretHandles';
export interface ContactPacket {
    v: 2;
    service_complement_b64u: string;
    sealed_packet: SealedGrantV2;
}
export declare function createContactPacket(root: AccountRootHandle, helperPublicKeyB64u: string, context: ProtocolContext<'contact-root'>): Promise<ContactPacket>;
export declare function openContactContribution(sealedPacket: SealedGrantV2, helperPublicKeyB64u: string, helperPrivateKey: RecipientPrivateKeyHandle, context: ProtocolContext<'contact-root'>): Promise<ProtocolEnvelopeV2>;
export declare function openContactPacket(protectedPacket: ProtocolEnvelopeV2, serviceComplementB64u: string, context: ProtocolContext<'contact-root'>): Promise<AccountRootHandle>;
//# sourceMappingURL=recoveryContact.d.ts.map