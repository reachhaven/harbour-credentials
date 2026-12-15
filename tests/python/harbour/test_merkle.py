"""Tests for the Merkle batches behind batched passkey evidence."""

import hashlib
import json
from pathlib import Path

import pytest

from harbour.merkle import (
    DEFAULT_MAX_PATH_LENGTH,
    MAX_JSON_DEPTH,
    MerklePathError,
    b64url_decode,
    b64url_encode,
    build_batch,
    check_json_profile,
    fold_path,
    hash_node,
    inclusion_path,
    merkle_root,
    payload_digest_bytes,
    verify_inclusion,
)

VECTORS = (
    Path(__file__).resolve().parents[2]
    / "fixtures"
    / "evidence"
    / "merkle-vectors.json"
)


def _leaves(n: int) -> list[bytes]:
    return [payload_digest_bytes({"i": i}) for i in range(n)]


class TestDigest:
    def test_digest_is_sha256_of_jcs(self):
        payload = {"b": 1, "a": "x"}
        assert (
            payload_digest_bytes(payload) == hashlib.sha256(b'{"a":"x","b":1}').digest()
        )

    def test_evidence_and_proof_are_excluded(self):
        payload = {"a": 1}
        assert payload_digest_bytes({**payload, "evidence": [1], "proof": {}}) == (
            payload_digest_bytes(payload)
        )


class TestJsonProfile:
    """Spec §3: nesting at most 64 deep, every number within ±(2^53 − 1)."""

    @staticmethod
    def nested(levels):
        value = 1
        for _ in range(levels - 1):
            value = [value]
        return {"x": value}

    def test_nesting_bound(self):
        check_json_profile(self.nested(MAX_JSON_DEPTH))
        with pytest.raises(ValueError, match="nests deeper than 64"):
            check_json_profile(self.nested(MAX_JSON_DEPTH + 1))
        cyclic = {}
        cyclic["self"] = cyclic
        with pytest.raises(ValueError, match="nests deeper than 64"):
            payload_digest_bytes(cyclic)

    @pytest.mark.parametrize(
        "number", [2**53 - 1, -(2**53 - 1), 0.5, -0.0, True, 1e-300]
    )
    def test_numbers_within(self, number):
        check_json_profile({"x": [number]})

    @pytest.mark.parametrize(
        "number", [2**53, -(2**53), 2.0**53, 1e16, float("inf"), float("nan")]
    )
    def test_numbers_outside(self, number):
        with pytest.raises(ValueError, match="not within"):
            payload_digest_bytes({"x": [number]})


class TestTree:
    def test_single_leaf_is_its_own_root(self):
        [leaf] = _leaves(1)
        assert merkle_root([leaf]) == leaf
        assert inclusion_path([leaf], 0) == []

    def test_two_leaves(self):
        a, b = _leaves(2)
        assert merkle_root([a, b]) == hash_node(a, b)

    def test_odd_node_is_promoted_not_duplicated(self):
        a, b, c = _leaves(3)
        assert merkle_root([a, b, c]) == hash_node(hash_node(a, b), c)
        assert merkle_root([a, b, c]) != merkle_root([a, b, c, c])

    def test_node_prefix(self):
        a, b = _leaves(2)
        assert hash_node(a, b) == hashlib.sha256(b"\x01" + a + b).digest()

    @pytest.mark.parametrize("n", range(1, 18))
    def test_every_path_folds_to_the_root(self, n):
        leaves = _leaves(n)
        root = merkle_root(leaves)
        for i in range(n):
            assert fold_path(leaves[i], inclusion_path(leaves, i)) == root

    def test_promoted_level_adds_no_element(self):
        leaves = _leaves(3)
        assert len(inclusion_path(leaves, 2)) == 1
        assert len(inclusion_path(leaves, 0)) == 2

    def test_empty_batch_rejected(self):
        with pytest.raises(ValueError):
            merkle_root([])

    def test_index_out_of_range(self):
        with pytest.raises(IndexError):
            inclusion_path(_leaves(2), 2)


class TestFold:
    def test_absent_and_empty_path(self):
        [leaf] = _leaves(1)
        assert fold_path(leaf, None) == leaf
        assert fold_path(leaf, []) == leaf

    def test_wrong_leaf_does_not_verify(self):
        leaves = _leaves(4)
        root = merkle_root(leaves)
        assert not verify_inclusion(leaves[1], inclusion_path(leaves, 0), root)

    def test_flipped_position_does_not_verify(self):
        leaves = _leaves(4)
        path = inclusion_path(leaves, 0)
        path[0]["position"] = "left"
        assert not verify_inclusion(leaves[0], path, merkle_root(leaves))

    @pytest.mark.parametrize(
        "path",
        [
            "not a list",
            [None],
            [{"hash": "!!", "position": "left"}],
            [{"hash": b64url_encode(b"x" * 31), "position": "left"}],
            [{"hash": b64url_encode(b"x" * 32), "position": "up"}],
            [{"hash": b64url_encode(b"x" * 32) + "=", "position": "left"}],
            [{"hash": b64url_encode(b"x" * 32), "position": "left"}]
            * (DEFAULT_MAX_PATH_LENGTH + 1),
        ],
    )
    def test_malformed_path(self, path):
        [leaf] = _leaves(1)
        with pytest.raises(MerklePathError):
            fold_path(leaf, path)
        assert not verify_inclusion(leaf, path, leaf)

    def test_path_bound_is_the_callers(self):
        """1025 leaves need 11 levels: past the default, within a raised bound."""
        leaves = _leaves(2**DEFAULT_MAX_PATH_LENGTH + 1)
        root, path = merkle_root(leaves), inclusion_path(leaves, 0)
        assert len(path) == DEFAULT_MAX_PATH_LENGTH + 1
        assert not verify_inclusion(leaves[0], path, root)
        assert verify_inclusion(leaves[0], path, root, DEFAULT_MAX_PATH_LENGTH + 1)

    @pytest.mark.parametrize("bound", [float("nan"), None, -1, 1.5, True, "8"])
    def test_path_bound_must_be_a_non_negative_integer(self, bound):
        [leaf] = _leaves(1)
        for path in (None, []):
            with pytest.raises(ValueError, match="max_path_length") as err:
                fold_path(leaf, path, bound)
            assert not isinstance(err.value, MerklePathError)
            with pytest.raises(ValueError, match="max_path_length"):
                verify_inclusion(leaf, path, leaf, bound)


class TestBatch:
    def test_batch_of_one_challenge_is_the_digest(self):
        payload = {"iss": "did:web:x", "n": 1}
        batch = build_batch([payload])
        assert batch["challenge"] == b64url_encode(payload_digest_bytes(payload))
        assert batch["paths"] == [[]]

    def test_batch_within_the_path_bound(self):
        """A batch verifies only where its paths fit the verifier's bound (§5.2)."""

        def payloads(n):
            return [{"i": i} for i in range(n)]

        def longest(batch):
            return max(map(len, batch["paths"]))

        assert longest(build_batch(payloads(4), 2)) == 2
        with pytest.raises(MerklePathError, match="5 payloads"):
            build_batch(payloads(5), 2)
        assert longest(build_batch(payloads(5), 3)) == 3
        with pytest.raises(MerklePathError):
            build_batch(payloads(2**DEFAULT_MAX_PATH_LENGTH + 1))
        with pytest.raises(ValueError, match="max_path_length"):
            build_batch(payloads(4), -1)

    def test_batch_aligns_leaves_and_paths(self):
        payloads = [{"n": i} for i in range(5)]
        batch = build_batch(payloads)
        root = b64url_decode(batch["challenge"])
        for payload, leaf, path in zip(payloads, batch["leaves"], batch["paths"]):
            assert b64url_decode(leaf) == payload_digest_bytes(payload)
            assert fold_path(payload_digest_bytes(payload), path) == root


class TestVectors:
    """Known answers shared with the TypeScript suite."""

    @pytest.fixture(scope="class")
    def vectors(self):
        return json.loads(VECTORS.read_text(encoding="utf-8"))["vectors"]

    def test_vectors(self, vectors):
        for v in vectors:
            batch = build_batch(v["payloads"])
            assert batch["challenge"] == v["challenge"], v["name"]
            assert batch["paths"] == v["paths"], v["name"]
