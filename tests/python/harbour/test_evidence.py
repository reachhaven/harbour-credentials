"""Tests for passkey evidence chains (HavenWebAuthnEvidence), single and batched."""

import copy
import importlib.util
import json
import pickle
from pathlib import Path

import pytest

from harbour.evidence import (
    EvidenceChainResult,
    KeyLogError,
    _der_to_raw,
    evidence_challenge,
    payload_digest,
    replay_trust_anchor_key_log,
    static_key_logs,
    static_resolver,
    verify_did_signed_jwt,
    verify_evidence_chain,
    verify_evidence_for_payload,
    verify_instruction_evidence,
)
from harbour.keys import generate_p256_keypair, p256_public_key_to_jwk
from harbour.merkle import build_batch

EVIDENCE_DIR = Path(__file__).resolve().parents[2] / "fixtures" / "evidence"


def _load(name: str) -> dict:
    return json.loads((EVIDENCE_DIR / name).read_text(encoding="utf-8"))


VECTORS = _load("evidence-vectors.json")


def _generator():
    spec = importlib.util.spec_from_file_location(
        "gen_evidence_vectors", EVIDENCE_DIR / "gen_evidence_vectors.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(vectors: dict, case: dict) -> EvidenceChainResult:
    kwargs = {
        "resolve_did": static_resolver(
            case.get("didDocuments") or vectors["didDocuments"]
        ),
        "resolve_key_log": static_key_logs(case.get("keyLogs", vectors["keyLogs"])),
        "trust_anchor_did": vectors["trustAnchorDid"],
        "now": vectors["now"],
        "programme_dids": case.get("programmeDids", vectors["programmeDids"]),
    }
    if "maxDepth" in case:
        kwargs["max_depth"] = case["maxDepth"]
    if "maxPathLength" in case:
        kwargs["max_path_length"] = case["maxPathLength"]
    if "credential" in case:
        return verify_evidence_chain(case["credential"], **kwargs)
    if "maxAge" in case:
        kwargs["max_age"] = case["maxAge"]
    if "seenNonces" in case:
        kwargs["nonce_seen"] = set(case["seenNonces"]).__contains__
    return verify_instruction_evidence(
        case["instruction"],
        case["evidence"],
        target_credential=case["targetCredential"],
        **kwargs,
    )


class TestVectors:
    """Chains, instructions and batches from gen_evidence_vectors.py."""

    @pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
    def test_expected_result(self, case):
        assert _run(VECTORS, case).to_dict() == case["expected"]

    @pytest.mark.parametrize(
        "vector", VECTORS["digests"], ids=lambda v: str(v["digest"])
    )
    def test_payload_digest(self, vector):
        assert payload_digest(vector["input"]) == vector["digest"]
        assert evidence_challenge(vector["input"]) == vector["digest"]

    def test_has_positive_and_negative_cases(self):
        outcomes = {c["expected"]["ok"] for c in VECTORS["cases"]}
        assert outcomes == {True, False}

    def test_every_key_log_case_kind_is_present(self):
        kinds = {e["kind"] for log in VECTORS["keyLogs"].values() for e in log}
        assert kinds == {"credential", "revocation", "passkey_revoked"}

    def test_nonce_hook_runs_only_after_every_other_check(self):
        calls: list[str] = []

        def nonce_seen(nonce: str) -> bool:
            calls.append(nonce)
            return False

        cases = {c["name"]: c for c in VECTORS["cases"]}
        for name, ok in [
            ("revoke-instruction-wrong-target", False),
            ("revoke-instruction-by-member", False),
            ("revoke-instruction", True),
        ]:
            case = cases[name]
            result = verify_instruction_evidence(
                case["instruction"],
                case["evidence"],
                target_credential=case["targetCredential"],
                resolve_did=static_resolver(VECTORS["didDocuments"]),
                resolve_key_log=static_key_logs(VECTORS["keyLogs"]),
                trust_anchor_did=VECTORS["trustAnchorDid"],
                now=VECTORS["now"],
                nonce_seen=nonce_seen,
            )
            assert result.ok is ok
        assert calls == [cases["revoke-instruction"]["instruction"]["nonce"]]

    def test_batch_members_share_one_assertion(self):
        members = [
            c for c in VECTORS["cases"] if c["name"].startswith("batch-3-member-")
        ]
        signatures = set()
        for c in members:
            payload_b64 = c["credential"].split("~")[0].split(".")[1]
            payload = json.loads(_b64(payload_b64))
            signatures.add(payload["evidence"][0]["signature"])
        assert len(members) == 3 and len(signatures) == 1


def _b64(segment: str) -> bytes:
    import base64

    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


@pytest.fixture(scope="module")
def eco():
    """A fresh tenant with a trust anchor admin and an organisation admin."""
    gen = _generator()
    tenant = gen.Tenant()
    acme = f"did:web:{gen.HOST}:participants:acme"
    tenant.add_did(acme)
    ta_admin = gen.SoftAuthenticator()
    iat = gen.NOW - 20 * gen.DAY
    by_ta = tenant.seat_trust_anchor_admin(ta_admin, iat=iat, at=iat + 60).approver()
    admin_key = gen.SoftAuthenticator(alg="EdDSA")
    [(p, d, e)] = tenant.approve_batch(
        [tenant.prepare_member(acme, "admin", admin_key)], ta_admin, by_ta
    )
    admin_jwt = tenant.sign(p, d, [e]).split("~")[0] + "~"
    return {
        "gen": gen,
        "tenant": tenant,
        "acme": acme,
        "admin_key": admin_key,
        "admin_jwt": admin_jwt,
        "ta_admin": ta_admin,
        "by_ta": by_ta,
        "by_admin": {"sub": p["sub"], "memberOf": acme, "role": "admin"},
        "opts": {
            "resolve_did": tenant.resolve_did,
            "resolve_key_log": tenant.resolve_key_log,
            "trust_anchor_did": tenant.trust_anchor,
            "now": gen.NOW,
        },
    }


class TestBatchApproval:
    @pytest.mark.parametrize("n", [1, 2, 7])
    def test_every_member_verifies_on_its_own(self, eco, n):
        t, gen = eco["tenant"], eco["gen"]
        prepared = [
            t.prepare_member(eco["acme"], "member", gen.SoftAuthenticator())
            for _ in range(n)
        ]
        approved = t.approve_batch(
            prepared, eco["admin_key"], eco["by_admin"], eco["admin_jwt"]
        )
        for payload, disclosures, evidence in approved:
            assert ("merklePath" in evidence) == (n > 1)
            assert verify_evidence_for_payload(payload, evidence, **eco["opts"]).ok
            sd_jwt = t.sign(payload, disclosures, [evidence])
            result = verify_evidence_chain(sd_jwt, **eco["opts"])
            assert result.ok, result
            assert [a.via for a in result.approvers] == ["credential", "trust-anchor"]

    def test_batch_does_not_grant_authority(self, eco):
        """An organisation admin cannot sneak an organisation credential into a batch."""
        t, gen = eco["tenant"], eco["gen"]
        member = t.prepare_member(eco["acme"], "member", gen.SoftAuthenticator())
        org = t.prepare_organisation(eco["acme"], "Acme")
        approved = t.approve_batch(
            [member, org], eco["admin_key"], eco["by_admin"], eco["admin_jwt"]
        )
        assert verify_evidence_for_payload(
            approved[0][0], approved[0][2], **eco["opts"]
        ).ok
        result = verify_evidence_for_payload(
            approved[1][0], approved[1][2], **eco["opts"]
        )
        assert (result.reason, result.depth) == ("approver-not-trust-anchor", 0)

    def test_leaf_from_outside_the_batch_fails(self, eco):
        t, gen = eco["tenant"], eco["gen"]
        prepared = [
            t.prepare_member(eco["acme"], "member", gen.SoftAuthenticator())
            for _ in range(2)
        ]
        approved = t.approve_batch(
            prepared, eco["admin_key"], eco["by_admin"], eco["admin_jwt"]
        )
        outsider, _ = t.prepare_member(eco["acme"], "member", gen.SoftAuthenticator())
        result = verify_evidence_for_payload(outsider, approved[0][2], **eco["opts"])
        assert result.reason == "digest-mismatch"

    def test_challenge_is_the_root(self, eco):
        t, gen = eco["tenant"], eco["gen"]
        prepared = [
            t.prepare_member(eco["acme"], "member", gen.SoftAuthenticator())
            for _ in range(3)
        ]
        batch = build_batch([p for p, _ in prepared])
        for (payload, _), path in zip(prepared, batch["paths"]):
            assert evidence_challenge(payload, path) == batch["challenge"]


PROGRAMME_VCT = "simpulseid:AscsBaseMembershipCredential"


class TestRoot:
    """§4.1: only a root vct about the trust anchor itself passes with ``evidence: []``."""

    @staticmethod
    def _about_trust_anchor(t, vct):
        payload, disclosures = t.prepare_organisation(t.trust_anchor, "Trust Anchor")
        return {**payload, "vct": vct}, disclosures

    def test_own_organisation_credential_is_the_root(self, eco):
        t = eco["tenant"]
        p, d = self._about_trust_anchor(t, "haven:OrganisationCredential")
        result = verify_evidence_chain(t.sign(p, d, []), **eco["opts"])
        assert result.to_dict() == {"ok": True, "approvers": []}

    def test_programme_membership_without_evidence_is_not_the_root(self, eco):
        t = eco["tenant"]
        p, d = self._about_trust_anchor(t, PROGRAMME_VCT)
        result = verify_evidence_chain(t.sign(p, d, []), **eco["opts"])
        assert (result.ok, result.reason, result.depth) == (False, "evidence-count", 0)

    def test_programme_membership_approved_by_trust_anchor_admin(self, eco):
        t = eco["tenant"]
        _, sd_jwt = t.issue(
            self._about_trust_anchor(t, PROGRAMME_VCT), eco["ta_admin"], eco["by_ta"]
        )
        result = verify_evidence_chain(sd_jwt, **eco["opts"])
        assert result.ok, result
        assert [a.via for a in result.approvers] == ["trust-anchor"]

    def test_root_vcts_option(self, eco):
        t = eco["tenant"]
        own = t.sign(*self._about_trust_anchor(t, "haven:OrganisationCredential"), [])
        programme = t.sign(*self._about_trust_anchor(t, PROGRAMME_VCT), [])
        opts = {**eco["opts"], "root_vcts": [PROGRAMME_VCT]}
        assert verify_evidence_chain(programme, **opts).ok
        result = verify_evidence_chain(own, **opts)
        assert (result.reason, result.depth) == ("evidence-count", 0)

    def test_member_vct_is_never_the_root(self, eco):
        t = eco["tenant"]
        member = t.sign(*self._about_trust_anchor(t, "haven:MemberCredential"), [])
        opts = {**eco["opts"], "root_vcts": ["haven:MemberCredential"]}
        result = verify_evidence_chain(member, **opts)
        assert (result.ok, result.reason, result.depth) == (False, "evidence-count", 0)


class TestEdges:
    def test_payload_with_evidence_rejected_before_signing(self, eco):
        result = verify_evidence_for_payload({"evidence": []}, {}, **eco["opts"])
        assert result.reason == "malformed-credential"

    def test_unresolvable_trust_anchor(self, eco):
        result = verify_evidence_chain(
            eco["admin_jwt"],
            resolve_did=static_resolver({}),
            resolve_key_log=eco["tenant"].resolve_key_log,
            trust_anchor_did=eco["tenant"].trust_anchor,
        )
        assert (result.reason, result.depth) == ("did-resolution-failed", 0)

    def test_payload_without_jcs_form(self, eco):
        """Before signing, a payload that cannot be canonicalised is a result, not
        an exception (the JWT path refuses such numbers when decoding, §4.3 step 1)."""
        t, gen = eco["tenant"], eco["gen"]
        member = t.prepare_member(eco["acme"], "member", gen.SoftAuthenticator())
        [(p, _, e)] = t.approve_batch(
            [member], eco["admin_key"], eco["by_admin"], eco["admin_jwt"]
        )
        cyclic = {}
        cyclic["self"] = cyclic
        for value, detail in (
            (float("inf"), "a number is not within ±(2^53 − 1)"),
            (cyclic, "JSON nests deeper than 64"),
        ):
            result = verify_evidence_for_payload({**p, "x": value}, e, **eco["opts"])
            assert (result.reason, result.depth, result.detail) == (
                "malformed-credential",
                0,
                detail,
            )

    def test_issued_in_future(self, eco):
        t, gen = eco["tenant"], eco["gen"]
        member = t.prepare_member(
            eco["acme"], "member", gen.SoftAuthenticator(), iat=gen.NOW + 120
        )
        [(p, d, e)] = t.approve_batch(
            [member], eco["admin_key"], eco["by_admin"], eco["admin_jwt"]
        )
        result = verify_evidence_chain(t.sign(p, d, [e]), **eco["opts"])
        assert (result.reason, result.depth) == ("issued-in-future", 0)

    def test_key_log_entry_after_now(self, eco):
        """A log entry dated more than 60 s after now fails the log (§4.5)."""
        last = eco["tenant"].key_logs[eco["tenant"].trust_anchor][-1]["at"]
        result = verify_evidence_chain(
            eco["admin_jwt"], **{**eco["opts"], "now": last - 61}
        )
        assert (result.reason, result.depth) == ("key-log-invalid", 0)
        result = verify_evidence_chain(
            eco["admin_jwt"], **{**eco["opts"], "now": last - 60}
        )
        assert result.reason != "key-log-invalid"

    def test_max_depth(self, eco):
        t, gen = eco["tenant"], eco["gen"]
        [(p, d, e)] = t.approve_batch(
            [t.prepare_member(eco["acme"], "member", gen.SoftAuthenticator())],
            eco["admin_key"],
            eco["by_admin"],
            eco["admin_jwt"],
        )
        result = verify_evidence_chain(t.sign(p, d, [e]), **eco["opts"], max_depth=0)
        assert (result.reason, result.depth) == ("depth-exceeded", 1)

    def test_did_signed_jwt_rejects_foreign_kid(self, eco):
        header, payload = verify_did_signed_jwt(
            eco["admin_jwt"], resolve_did=eco["tenant"].resolve_did
        )
        assert header["kid"].startswith(payload["iss"] + "#key-")

    def test_boolean_version_is_malformed(self, eco):
        t, gen = eco["tenant"], eco["gen"]
        [(p, _, e)] = t.approve_batch(
            [t.prepare_member(eco["acme"], "member", gen.SoftAuthenticator())],
            eco["admin_key"],
            eco["by_admin"],
            eco["admin_jwt"],
        )
        assert verify_evidence_for_payload(p, e, **eco["opts"]).ok
        result = verify_evidence_for_payload(p, {**e, "version": True}, **eco["opts"])
        assert result.reason == "malformed-evidence"

    @pytest.mark.parametrize("value", [float("nan"), -1, 1.5, True, "8"])
    @pytest.mark.parametrize("option", ["max_depth", "now", "max_path_length"])
    def test_bounds_must_be_non_negative_integers(self, eco, option, value):
        with pytest.raises(ValueError, match=option):
            verify_evidence_chain(eco["admin_jwt"], **{**eco["opts"], option: value})

    @pytest.mark.parametrize("value", [float("nan"), None, -1, 1.5, True])
    def test_max_age_must_be_a_non_negative_integer(self, value):
        case = next(c for c in VECTORS["cases"] if c["name"] == "revoke-instruction")
        with pytest.raises(ValueError, match="max_age"):
            verify_instruction_evidence(
                case["instruction"],
                case["evidence"],
                target_credential=case["targetCredential"],
                resolve_did=static_resolver(VECTORS["didDocuments"]),
                resolve_key_log=static_key_logs(VECTORS["keyLogs"]),
                trust_anchor_did=VECTORS["trustAnchorDid"],
                now=VECTORS["now"],
                max_age=value,
            )

    @pytest.mark.parametrize("option", ["max_depth", "max_path_length"])
    def test_none_bound_is_rejected(self, eco, option):
        with pytest.raises(ValueError, match=option):
            verify_evidence_chain(eco["admin_jwt"], **{**eco["opts"], option: None})

    @pytest.mark.parametrize("option", ["max_depth", "max_path_length", "now"])
    def test_bad_option_fails_before_any_check(self, option):
        """Spec §4.3: a usage error, even for inputs that fail a check first."""
        opts = {
            "resolve_did": static_resolver(VECTORS["didDocuments"]),
            "resolve_key_log": static_key_logs(VECTORS["keyLogs"]),
            "trust_anchor_did": VECTORS["trustAnchorDid"],
            "now": VECTORS["now"],
            option: -1,
        }
        with pytest.raises(ValueError, match=option):
            verify_evidence_for_payload({"evidence": []}, {}, **opts)
        with pytest.raises(ValueError, match=option):
            verify_instruction_evidence({}, {}, target_credential="", **opts)

    @pytest.mark.parametrize("value", [float("nan"), None, -1])
    def test_challenge_path_bound_is_checked(self, value):
        with pytest.raises(ValueError, match="max_path_length"):
            evidence_challenge({"a": 1}, max_path_length=value)

    @pytest.mark.parametrize("value", [float("nan"), None, -1])
    def test_replay_path_bound_is_checked(self, value):
        with pytest.raises(ValueError, match="max_path_length"):
            replay_trust_anchor_key_log(
                [],
                trust_anchor_did=VECTORS["trustAnchorDid"],
                resolve_did=static_resolver(VECTORS["didDocuments"]),
                max_path_length=value,
            )

    def test_result_is_falsy_on_failure(self):
        assert not EvidenceChainResult(ok=False, reason="x", depth=0)
        assert EvidenceChainResult(ok=True)


class TestKeyLog:
    """Replay and the bootstrap rule (§4.5, step 5.1)."""

    def _self_approved(self, gen, tenant, iat, **claims):
        passkey = gen.SoftAuthenticator()
        payload, disclosures = tenant.prepare_member(
            tenant.trust_anchor, "admin", passkey, iat=iat
        )
        payload.update(claims)
        approver = {
            "sub": payload["sub"],
            "memberOf": tenant.trust_anchor,
            "role": "admin",
        }
        [(p, d, e)] = tenant.approve_batch([(payload, disclosures)], passkey, approver)
        return p, d, e

    def test_bootstrap_on_an_empty_log(self):
        """Before signing, a self-approved first admin needs no log entry."""
        gen = _generator()
        tenant = gen.Tenant()
        p, d, e = self._self_approved(gen, tenant, gen.NOW - gen.DAY)
        opts = {
            "resolve_did": tenant.resolve_did,
            "resolve_key_log": tenant.resolve_key_log,
            "trust_anchor_did": tenant.trust_anchor,
            "now": gen.NOW,
        }
        assert verify_evidence_for_payload(p, e, **opts).ok
        result = verify_evidence_chain(tenant.sign(p, d, [e]), **opts)
        assert (result.reason, result.depth) == ("approver-key-not-found", 0)

    def test_bootstrap_jti_alone_is_no_bootstrap(self, eco):
        """The trust anchor signing key and a fresh passkey cannot seat an admin
        by reusing the genesis entry's jti and sub, dated before the genesis."""
        gen, tenant = eco["gen"], eco["tenant"]
        genesis_jwt = tenant.key_logs[tenant.trust_anchor][0]["material"]["jwt"]
        genesis = json.loads(_b64(genesis_jwt.split(".")[1]))
        p, d, e = self._self_approved(
            gen,
            tenant,
            genesis["iat"] - 10 * gen.DAY,
            jti=genesis["jti"],
            sub=genesis["sub"],
        )
        result = verify_evidence_chain(tenant.sign(p, d, [e]), **eco["opts"])
        assert (result.reason, result.depth) == ("approver-key-not-found", 0)

    def test_bootstrap_before_signing_needs_no_admin_active_now(self, eco):
        """The issuer's check before it signs: a self-approval dated before the
        genesis finds no admin key at its iat, but admins are active now."""
        gen, tenant = eco["gen"], eco["tenant"]
        genesis_jwt = tenant.key_logs[tenant.trust_anchor][0]["material"]["jwt"]
        genesis = json.loads(_b64(genesis_jwt.split(".")[1]))
        p, _, e = self._self_approved(gen, tenant, genesis["iat"] - 10 * gen.DAY)
        result = verify_evidence_for_payload(p, e, **eco["opts"])
        assert (result.reason, result.depth) == ("approver-key-not-found", 0)

    def test_replay_keys_at(self, eco):
        tenant = eco["tenant"]
        keys = replay_trust_anchor_key_log(
            tenant.key_logs[tenant.trust_anchor],
            trust_anchor_did=tenant.trust_anchor,
            resolve_did=tenant.resolve_did,
        )
        iat = eco["gen"].NOW - 20 * eco["gen"].DAY
        assert keys.keys_at(iat) == {}
        [(credential_id, key)] = keys.keys_at(iat + 60).items()
        assert key["sub"] and key["jwk"]["kty"]

    def test_replay_rejects_a_non_array(self, eco):
        with pytest.raises(KeyLogError) as error:
            replay_trust_anchor_key_log(
                {"entries": []},
                trust_anchor_did=eco["tenant"].trust_anchor,
                resolve_did=eco["tenant"].resolve_did,
            )
        assert isinstance(error.value, ValueError)
        assert error.value.args == ("key-log-invalid", "the key log is not an array")
        assert error.value.detail == "the key log is not an array"
        error.value.add_note("while replaying")
        copied = pickle.loads(pickle.dumps(error.value))
        assert (type(copied), copied.args) == (KeyLogError, error.value.args)
        assert copied.__notes__ == ["while replaying"]

    def test_replay_resolves_no_did_the_log_names(self):
        """An untrusted log cannot make the verifier resolve another DID."""
        ta = VECTORS["trustAnchorDid"]
        [case] = [
            c for c in VECTORS["cases"] if c["name"] == "key-log-foreign-credential"
        ]
        documents = static_resolver(VECTORS["didDocuments"])
        resolved = []

        def resolve(did):
            resolved.append(did)
            return documents(did)

        with pytest.raises(KeyLogError):
            replay_trust_anchor_key_log(
                case["keyLogs"][ta], trust_anchor_did=ta, resolve_did=resolve
            )
        assert set(resolved) == {ta}

    def test_replay_refuses_an_entry_outside_the_json_profile(self):
        """A deeply nested entry is invalid, not a RecursionError."""
        ta = VECTORS["trustAnchorDid"]
        log = copy.deepcopy(VECTORS["keyLogs"][ta])
        deep = 1
        for _ in range(3000):
            deep = [deep]
        log[0]["material"]["x"] = deep
        with pytest.raises(KeyLogError, match="nests deeper than 64"):
            replay_trust_anchor_key_log(
                log,
                trust_anchor_did=ta,
                resolve_did=static_resolver(VECTORS["didDocuments"]),
            )


class TestSigningKeyRotation:
    """What a verifier makes of a chain once an issuer changed its signing key.

    The verifier resolves the issuer document as it is now (§4.3 step 1), so a
    signing key must stay listed for as long as anything it signed has to verify.
    """

    CASE = next(c for c in VECTORS["cases"] if c["name"] == "member-by-org-admin")
    ISSUER = json.loads(_b64(CASE["credential"].split("~")[0].split(".")[1]))["iss"]
    TRUST_ANCHOR = VECTORS["trustAnchorDid"]

    def _verify_after_rotation(self, did: str, *, keep_old: bool) -> dict:
        """Verify CASE after *did* listed a new signing key, beside the old one or in its place."""
        docs = copy.deepcopy(VECTORS["didDocuments"])
        doc = docs[did]
        new = {
            "id": f"{did}#key-rotated",
            "type": "JsonWebKey",
            "controller": did,
            "publicKeyJwk": p256_public_key_to_jwk(generate_p256_keypair()[1]),
        }
        if not keep_old:
            old = next(m for m in doc["verificationMethod"] if "#key-" in m["id"])
            doc["verificationMethod"].remove(old)
            doc["assertionMethod"].remove(old["id"])
        doc["verificationMethod"].insert(0, new)
        doc["assertionMethod"].insert(0, new["id"])
        return _run(VECTORS, {**self.CASE, "didDocuments": docs}).to_dict()

    @pytest.mark.parametrize(
        "did", [ISSUER, TRUST_ANCHOR], ids=["issuer", "trust-anchor"]
    )
    def test_a_key_still_listed_keeps_what_it_signed_valid(self, did):
        assert self._verify_after_rotation(did, keep_old=True) == self.CASE["expected"]

    def test_an_issuer_key_no_longer_listed_fails_its_credentials(self):
        result = self._verify_after_rotation(self.ISSUER, keep_old=False)
        assert (result["reason"], result["depth"]) == ("issuer-key-not-found", 0)

    def test_a_trust_anchor_key_no_longer_listed_fails_the_key_log(self):
        """Every chain ends in the key log, so every chain fails with it."""
        result = self._verify_after_rotation(self.TRUST_ANCHOR, keep_old=False)
        assert (result["reason"], result["depth"]) == ("key-log-invalid", 0)
        assert result["detail"] == "entry 1: credential issuer-key-not-found"


class TestPackageExports:
    def test_evidence_and_merkle_are_exported(self):
        import harbour
        from harbour import evidence, merkle

        for module, names in ((evidence, harbour._EVIDENCE), (merkle, harbour._MERKLE)):
            assert set(names) <= set(module.__all__)
            for name in names:
                assert name in harbour.__all__, name
                assert getattr(harbour, name) is getattr(module, name)


class TestDer:
    def test_minimal_and_padded(self):
        r, s = 0x7F, 0x80
        minimal = bytes([0x30, 0x07, 0x02, 0x01, r, 0x02, 0x02, 0x00, s])
        assert _der_to_raw(minimal) == (r, s)
        padded = bytes([0x30, 0x08, 0x02, 0x02, 0x00, r, 0x02, 0x02, 0x00, s])
        assert _der_to_raw(padded) == (r, s)

    @pytest.mark.parametrize(
        "der",
        [
            b"",
            bytes([0x31, 0x00]),
            bytes([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00]),
            bytes([0x30, 0x03, 0x02, 0x01, 0x01]),
            bytes([0x30, 0x24, 0x02, 0x21]) + b"\x01" * 33 + bytes([0x02, 0x01, 0x01]),
        ],
    )
    def test_rejected(self, der):
        with pytest.raises(ValueError):
            _der_to_raw(der)
