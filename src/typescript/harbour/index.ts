export {
  // P-256 keys
  generateP256Keypair,
  p256KeypairToJwk,
  p256PublicKeyToJwk,
  p256PublicKeyToDidKey,
  p256PublicKeyToMultibase,
  importP256PrivateKey,
  importP256PublicKey,
  // Ed25519 keys
  generateEd25519Keypair,
  ed25519KeypairToJwk,
  ed25519PublicKeyToJwk,
  ed25519PublicKeyToDidKey,
  ed25519PublicKeyToMultibase,
  importEd25519PrivateKey,
  importEd25519PublicKey,
  // Types
  type JWK,
} from "./keys.js";

export { signVcJose, signVpJose, type SignOptions, type VpSignOptions } from "./signer.js";

export {
  verifyVcJose,
  verifyVpJose,
  VerificationError,
  type VpVerifyOptions,
} from "./verifier.js";

export {
  issueSdJwtVc,
  verifySdJwtVc,
  buildSdJwtPayload,
  signSdJwt,
  SD_JWT_VC_TYP,
  ACCEPTED_SD_JWT_VC_TYPS,
  NON_DISCLOSABLE_CLAIMS,
} from "./sd-jwt.js";

export {
  payloadDigestBytes,
  hashNode,
  merkleRoot,
  inclusionPath,
  foldPath,
  verifyInclusion,
  buildBatch,
  MerklePathError,
  DEFAULT_MAX_PATH_LENGTH,
  EXCLUDED_DIGEST_KEYS,
  MAX_JSON_DEPTH,
  checkJsonProfile,
  type MerklePathElement,
} from "./merkle.js";

export {
  CREDENTIAL_JWT_TYP,
  EVIDENCE_TYPE,
  RELYING_PARTY_SERVICE_TYPE,
  KEY_LOG_SERVICE_TYPE,
  INSTRUCTION_CONTEXT,
  MEMBER_VCTS,
  ORGANISATION_VCTS,
  ROOT_VCTS,
  DEFAULT_MAX_EVIDENCE_DEPTH,
  DEFAULT_INSTRUCTION_MAX_AGE,
  payloadDigest,
  evidenceChallenge,
  passkeyVmId,
  buildWebAuthnEvidence,
  staticResolver,
  staticKeyLogs,
  keyLogEntryHash,
  replayTrustAnchorKeyLog,
  TrustAnchorKeys,
  KeyLogError,
  derToRaw,
  verifyDidSignedJwt,
  verifyEvidenceChain,
  verifyEvidenceForPayload,
  verifyInstructionEvidence,
  JwsVerificationError,
  type DidDocument,
  type ResolveDid,
  type ResolveKeyLog,
  type TrustAnchorKeyLogEntry,
  type EvidenceApprover,
  type EvidenceChainResult,
  type EvidenceOptions,
  type InstructionEvidenceOptions,
  type NonceSeen,
  type HavenWebAuthnEvidence,
} from "./evidence.js";

export { derToX5c, x5cToDer, importPublicKeyFromX5c } from "./x509.js";

export {
  createKbJwt,
  verifyKbJwt,
  KbJwtVerificationError,
  type KbJwtOptions,
  type KbJwtPayload,
  type KbJwtVerifyOptions,
} from "./kb-jwt.js";

export {
  ACTION_TYPE,
  TYPE_PREFIX,
  ACTION_LABELS,
  ChallengeError,
  getAction,
  toCanonicalJson,
  computeTransactionHash,
  createDelegationChallenge,
  parseDelegationChallenge,
  verifyChallenge,
  createTransactionData,
  renderTransactionDisplay,
  validateTransactionData,
  type TransactionData,
} from "./delegation.js";

export {
  issueSdJwtVp,
  verifySdJwtVp,
  type IssueSdJwtVpOptions,
  type VerifySdJwtVpOptions,
  type SdJwtVpResult,
} from "./sd-jwt-vp.js";

export {
  canonicalJson,
  computeDigestSri,
  parseDigestSri,
  verifyDigestSri,
  DigestSriError,
  type SriAlgorithm,
} from "./digest-sri.js";
