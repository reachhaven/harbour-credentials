"""Harbour - JOSE signing and verification for Verifiable Credentials.

This package provides cryptographic operations for W3C Verifiable Credentials:
- Key generation and management (Ed25519, P-256)
- VC/VP signing (VC-JOSE-COSE compact JWS)
- VC/VP verification
- SD-JWT-VC selective disclosure credentials
- Key Binding JWT for holder binding
- Delegated signing evidence (OID4VP-aligned)
- SD-JWT VP issue/verify with evidence
- X.509 certificate support
- Passkey evidence chains and Merkle batches (docs/specs/passkey-evidence.md)

Usage:
    from harbour import keys, signer, verifier
    from harbour.sd_jwt import issue_sd_jwt_vc, verify_sd_jwt_vc
    from harbour.delegation import TransactionData, create_delegation_challenge
    from harbour.sd_jwt_vp import issue_sd_jwt_vp, verify_sd_jwt_vp
    from harbour import verify_evidence_chain, build_batch
"""

_MERKLE = (
    "payload_digest_bytes",
    "hash_node",
    "merkle_root",
    "inclusion_path",
    "fold_path",
    "verify_inclusion",
    "build_batch",
    "MerklePathError",
    "DEFAULT_MAX_PATH_LENGTH",
    "EXCLUDED_DIGEST_KEYS",
    "MAX_JSON_DEPTH",
    "check_json_profile",
)
_EVIDENCE = (
    "CREDENTIAL_JWT_TYP",
    "EVIDENCE_TYPE",
    "RELYING_PARTY_SERVICE_TYPE",
    "KEY_LOG_SERVICE_TYPE",
    "INSTRUCTION_CONTEXT",
    "MEMBER_VCTS",
    "ORGANISATION_VCTS",
    "ROOT_VCTS",
    "DEFAULT_MAX_EVIDENCE_DEPTH",
    "DEFAULT_INSTRUCTION_MAX_AGE",
    "Approver",
    "EvidenceChainResult",
    "TrustAnchorKeys",
    "KeyLogError",
    "payload_digest",
    "evidence_challenge",
    "passkey_vm_id",
    "build_webauthn_evidence",
    "static_resolver",
    "static_key_logs",
    "key_log_entry_hash",
    "replay_trust_anchor_key_log",
    "verify_did_signed_jwt",
    "verify_evidence_chain",
    "verify_evidence_for_payload",
    "verify_instruction_evidence",
)


# Use lazy imports to avoid RuntimeWarning when running modules directly
def __getattr__(name):
    """Lazy import to avoid import cycle when running modules directly."""
    if name in (
        "PrivateKey",
        "PublicKeyType",
        "generate_ed25519_keypair",
        "generate_p256_keypair",
        "keypair_to_jwk",
        "p256_keypair_to_jwk",
        "public_key_to_did_key",
        "public_key_to_multibase",
    ):
        from harbour import keys

        return getattr(keys, name)
    elif name in ("sign_vc_jose", "sign_vp_jose"):
        from harbour import signer

        return getattr(signer, name)
    elif name in ("verify_vc_jose", "verify_vp_jose", "VerificationError"):
        from harbour import verifier

        return getattr(verifier, name)
    elif name in (
        "TransactionData",
        "create_delegation_challenge",
        "parse_delegation_challenge",
        "verify_challenge",
        "ChallengeError",
    ):
        from harbour import delegation

        return getattr(delegation, name)
    elif name in ("issue_sd_jwt_vp", "verify_sd_jwt_vp"):
        from harbour import sd_jwt_vp

        return getattr(sd_jwt_vp, name)
    elif name in _MERKLE:
        from harbour import merkle

        return getattr(merkle, name)
    elif name in _EVIDENCE:
        from harbour import evidence

        return getattr(evidence, name)
    raise AttributeError(f"module 'harbour' has no attribute {name!r}")


__all__ = [
    # Keys
    "PrivateKey",
    "PublicKeyType",
    "generate_ed25519_keypair",
    "generate_p256_keypair",
    "keypair_to_jwk",
    "p256_keypair_to_jwk",
    "public_key_to_did_key",
    "public_key_to_multibase",
    # Signer
    "sign_vc_jose",
    "sign_vp_jose",
    # Verifier
    "verify_vc_jose",
    "verify_vp_jose",
    "VerificationError",
    # Delegation
    "TransactionData",
    "create_delegation_challenge",
    "parse_delegation_challenge",
    "verify_challenge",
    "ChallengeError",
    # SD-JWT VP
    "issue_sd_jwt_vp",
    "verify_sd_jwt_vp",
    # Merkle batches
    *_MERKLE,
    # Passkey evidence
    *_EVIDENCE,
]
