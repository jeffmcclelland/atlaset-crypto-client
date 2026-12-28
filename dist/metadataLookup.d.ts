import { type AccountContext } from './protocolContext';
import { type ProtocolEnvelopeV2 } from './protocolEnvelope';
import { AccountRootHandle } from './secretHandles';
export type PrivateLookupInput = {
    kind: 'item_label';
    category: 'map_node' | 'attachment';
    value: string;
} | {
    kind: 'document_folder_name';
    mapId: string;
    parentId: string;
    value: string;
} | {
    kind: 'map_tag_name';
    mapId: string;
    value: string;
} | {
    kind: 'map_view_name';
    mapId: string;
    value: string;
} | {
    kind: 'map_view_group_name';
    viewId: string;
    value: string;
} | {
    kind: 'relationship_role';
    mapId: string;
    lowId: string;
    highId: string;
    direction: 'forward' | 'reverse' | 'symmetric';
    value: string;
};
export interface MetadataLookupKeyHandle {
    readonly isDisposed: boolean;
    dispose(): void;
}
export declare function createMetadataLookupKeyEnvelope(root: AccountRootHandle, binding: AccountContext): Promise<ProtocolEnvelopeV2>;
export declare function openMetadataLookupKey(root: AccountRootHandle, binding: AccountContext, envelope: ProtocolEnvelopeV2): Promise<MetadataLookupKeyHandle>;
/** Internal known-answer seam; never export this from the public package entry. */
export declare function derivePrivateLookupHashForKey(key: Uint8Array, ownerId: string, input: PrivateLookupInput): Promise<string | null>;
export declare function derivePrivateLookupHash(handle: MetadataLookupKeyHandle, input: PrivateLookupInput): Promise<string | null>;
//# sourceMappingURL=metadataLookup.d.ts.map