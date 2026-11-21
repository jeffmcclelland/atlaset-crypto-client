import { type AccountContext, type InheritanceManifestChallenge } from './protocolContext';
import { AccountRootHandle } from './secretHandles';
export declare const INHERITANCE_MANIFEST_PROOF_ALGORITHM: "ed25519-sha256-inheritance-context-v2";
export interface InheritanceManifestProofV2 {
    v: 2;
    alg: typeof INHERITANCE_MANIFEST_PROOF_ALGORITHM;
    context_digest_b64u: string;
    signature_b64u: string;
}
export interface CreatedInheritanceManifestProof {
    publicKeyB64u: string;
    proof: InheritanceManifestProofV2;
}
export declare function createInheritanceManifestProof(root: AccountRootHandle, account: AccountContext, challenge: InheritanceManifestChallenge): Promise<CreatedInheritanceManifestProof>;
export declare function verifyInheritanceManifestProof(publicKeyB64u: string, account: AccountContext, challenge: InheritanceManifestChallenge, proof: InheritanceManifestProofV2): Promise<boolean>;
//# sourceMappingURL=inheritanceManifestProof.d.ts.map