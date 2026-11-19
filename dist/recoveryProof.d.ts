import { type AccountContext, type RecoveryProofChallenge } from './protocolContext';
import { AccountRootHandle } from './secretHandles';
export declare const RECOVERY_PROOF_ALGORITHM: "ed25519-sha256-context-v2";
export interface RecoveryProofV2 {
    v: 2;
    alg: typeof RECOVERY_PROOF_ALGORITHM;
    challenge_digest_b64u: string;
    signature_b64u: string;
}
export declare function deriveRecoveryProofPublicKey(root: AccountRootHandle, account: AccountContext): Promise<string>;
export declare function createRecoveryProof(root: AccountRootHandle, account: AccountContext, challenge: RecoveryProofChallenge): Promise<RecoveryProofV2>;
export declare function verifyRecoveryProof(publicKeyB64u: string, account: AccountContext, challenge: RecoveryProofChallenge, proof: RecoveryProofV2, nowSeconds: number): Promise<boolean>;
//# sourceMappingURL=recoveryProof.d.ts.map