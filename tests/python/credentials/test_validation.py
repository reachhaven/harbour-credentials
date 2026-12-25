"""Validate credential fixtures against generated JSON-LD context and SHACL shapes.

Tests:
1. JSON-LD syntax: all fixtures parse as valid JSON with required VC structure
2. Context consistency: fixture property names match the generated contexts
3. SHACL conformance: credential structure conforms to generated SHACL shapes

Harbour base artifacts live in artifacts/harbour-core-credential/.
Gaia-X domain artifacts live in artifacts/harbour-gx-credential/.
"""

import json
import re
from pathlib import Path

import pytest
from rdflib import RDF, SH, Graph

# tests/python/credentials/test_validation.py -> repository root
_REPO_ROOT = Path(__file__).resolve().parents[3]

EXAMPLES_DIR = _REPO_ROOT / "examples"

# Harbour base artifacts
HARBOUR_ARTIFACTS_DIR = _REPO_ROOT / "artifacts" / "harbour-core-credential"
HARBOUR_CONTEXT_PATH = HARBOUR_ARTIFACTS_DIR / "harbour-core-credential.context.jsonld"
HARBOUR_SHACL_PATH = HARBOUR_ARTIFACTS_DIR / "harbour-core-credential.shacl.ttl"

# Gaia-X domain artifacts
DOMAIN_ARTIFACTS_DIR = _REPO_ROOT / "artifacts" / "harbour-gx-credential"
DOMAIN_CONTEXT_PATH = DOMAIN_ARTIFACTS_DIR / "harbour-gx-credential.context.jsonld"
DOMAIN_SHACL_PATH = DOMAIN_ARTIFACTS_DIR / "harbour-gx-credential.shacl.ttl"


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text())


def _all_credential_files() -> list[Path]:
    """Collect all credential JSON files from examples/ and examples/gaiax/."""
    files: list[Path] = []
    if EXAMPLES_DIR.is_dir():
        files.extend(
            p
            for p in EXAMPLES_DIR.glob("*.json")
            if any(t in p.stem for t in ("credential", "receipt", "offering"))
        )
        gaiax_dir = EXAMPLES_DIR / "gaiax"
        if gaiax_dir.is_dir():
            files.extend(
                p
                for p in gaiax_dir.glob("*.json")
                if any(t in p.stem for t in ("credential", "receipt", "offering"))
            )
    return sorted(files)


# ---------------------------------------------------------------------------
# 1. JSON-LD syntax validation
# ---------------------------------------------------------------------------


@pytest.fixture(
    params=_all_credential_files(),
    ids=lambda p: f"gaiax/{p.name}" if p.parent.name == "gaiax" else p.name,
)
def credential_file(request):
    return request.param


def test_valid_json(credential_file):
    """Each credential file must be valid JSON."""
    data = _load_json(credential_file)
    assert isinstance(data, dict)


def test_has_context(credential_file):
    """Each credential must have an @context array."""
    data = _load_json(credential_file)
    ctx = data.get("@context")
    assert isinstance(ctx, list), (
        f"Missing or invalid @context in {credential_file.name}"
    )
    assert "https://www.w3.org/ns/credentials/v2" in ctx


def test_has_type(credential_file):
    """Each credential must have a type array with VerifiableCredential."""
    data = _load_json(credential_file)
    types = data.get("type", [])
    assert "VerifiableCredential" in types, (
        f"Missing VerifiableCredential type in {credential_file.name}"
    )


def test_has_issuer(credential_file):
    """Each credential must have an issuer."""
    data = _load_json(credential_file)
    issuer = data.get("issuer")
    assert issuer is not None, f"Missing issuer in {credential_file.name}"
    if isinstance(issuer, dict):
        assert "id" in issuer
    else:
        assert isinstance(issuer, str) and issuer.startswith("did:")


def test_has_valid_from(credential_file):
    """Each credential must have a validFrom date."""
    data = _load_json(credential_file)
    assert "validFrom" in data, f"Missing validFrom in {credential_file.name}"


def test_has_credential_status(credential_file):
    """Each harbour credential must have a credentialStatus with CRSetEntry."""
    data = _load_json(credential_file)
    status = data.get("credentialStatus")
    assert isinstance(status, list) and len(status) > 0, (
        f"Missing credentialStatus in {credential_file.name}"
    )
    for entry in status:
        assert entry.get("type") == "harbour:CRSetEntry"
        assert "statusPurpose" in entry
        # statusServiceOperator — bare DID of the CRSet operator.
        svc = entry.get("statusServiceOperator", "")
        assert svc.startswith("did:"), (
            f"statusServiceOperator must be a DID, got: {svc}"
        )
        assert "#" not in svc, (
            f"statusServiceOperator must not contain a fragment, got: {svc}"
        )
        # statusIndex — non-empty string.
        idx = entry.get("statusIndex", "")
        assert len(idx) > 0, "harbour:statusIndex must be a non-empty string"


def test_credential_subject_has_type(credential_file):
    """Domain credentials must have a typed credentialSubject."""
    data = _load_json(credential_file)
    subject = data.get("credentialSubject", {})
    # Core skeleton credentials (credential-with-evidence, etc.) may have
    # untyped subjects — only domain credentials require a type.
    if "type" not in subject:
        return
    subject_type = subject["type"]
    # Gaia-X compliance credentials (TermsAndConditions, RegistrationNumber,
    # Compliance) use gx: types directly on credentialSubject because the gx
    # SHACL shapes are sh:closed true — harbour wrappers would add properties
    # that violate the closed shape constraint. Other domain credentials use
    # bare terms from the harbour context (e.g. TransactionReceipt,
    # LinkedCredentialService) or harbour:/gx: prefixed types.
    allowed_prefixes = ("harbour:", "harbour.gx:", "gx:")

    def _is_valid_type(t: str) -> bool:
        return t.startswith(allowed_prefixes) or ":" not in t

    if isinstance(subject_type, str):
        assert _is_valid_type(subject_type), (
            f"Subject type should be a harbour/gx type, got: {subject_type}"
        )
    elif isinstance(subject_type, list):
        assert any(_is_valid_type(t) for t in subject_type), (
            f"Subject type list should include a harbour or gx type: {subject_type}"
        )


# ---------------------------------------------------------------------------
# 2. Context consistency — harbour base
# ---------------------------------------------------------------------------

_skip_no_harbour_artifacts = pytest.mark.skipif(
    not HARBOUR_CONTEXT_PATH.exists(),
    reason="Generated harbour artifacts not found — run 'just generate'",
)


@_skip_no_harbour_artifacts
class TestHarbourContextConsistency:
    """Verify that generated harbour base context covers base types."""

    def test_context_has_base_classes(self):
        ctx = _load_json(HARBOUR_CONTEXT_PATH).get("@context", {})
        base_classes = [
            "HarbourCredential",
            "CRSetEntry",
            "CredentialEvidence",
            "DelegatedSignatureEvidence",
        ]
        for cls in base_classes:
            assert cls in ctx, f"Missing {cls} in harbour base context"

    def test_base_class_iris_are_prefixed(self):
        ctx = _load_json(HARBOUR_CONTEXT_PATH).get("@context", {})
        base_classes = [
            "CRSetEntry",
            "CredentialEvidence",
            "DelegatedSignatureEvidence",
        ]
        has_vocab = "@vocab" in ctx
        for cls in base_classes:
            entry = ctx.get(cls)
            assert entry is not None, f"Missing {cls} in context"
            aid = entry.get("@id") if isinstance(entry, dict) else entry
            assert has_vocab or ":" in aid, (
                f"{cls} has unprefixed @id without @vocab: {aid}"
            )


# ---------------------------------------------------------------------------
# 2b. Context consistency — harbour-gx-credential
# ---------------------------------------------------------------------------

_skip_no_domain_artifacts = pytest.mark.skipif(
    not DOMAIN_CONTEXT_PATH.exists(),
    reason="Generated harbour-gx-credential artifacts not found — run 'just generate'",
)


@_skip_no_domain_artifacts
class TestDomainContextConsistency:
    """Verify that generated harbour-gx-credential context covers domain types."""

    def test_context_has_domain_classes(self):
        ctx = _load_json(DOMAIN_CONTEXT_PATH).get("@context", {})
        has_vocab = "@vocab" in ctx
        domain_classes = [
            "LegalPersonCredential",
            "NaturalPersonCredential",
            "LegalPerson",
            "NaturalPerson",
        ]
        for cls in domain_classes:
            # Term resolves either via explicit context entry or @vocab fallback
            assert cls in ctx or has_vocab, (
                f"Missing {cls} in harbour-gx-credential context (no @vocab fallback)"
            )

    def test_context_has_composition_slots(self):
        ctx = _load_json(DOMAIN_CONTEXT_PATH).get("@context", {})
        assert "participant" in ctx, "Missing participant in domain context"

    def test_domain_class_iris_are_prefixed(self):
        ctx = _load_json(DOMAIN_CONTEXT_PATH).get("@context", {})
        has_vocab = "@vocab" in ctx
        domain_classes = [
            "LegalPerson",
            "NaturalPerson",
            "LegalPersonCredential",
            "NaturalPersonCredential",
        ]
        for cls in domain_classes:
            entry = ctx.get(cls)
            if entry is None:
                # Term resolves via @vocab — that's fine
                assert has_vocab, f"Missing {cls} in context with no @vocab"
                continue
            aid = entry.get("@id") if isinstance(entry, dict) else entry
            assert has_vocab or ":" in aid, (
                f"{cls} has unprefixed @id without @vocab: {aid}"
            )


def _colliding_vocab_terms(context_path: Path) -> list[tuple[str, str]]:
    """Terms whose ``@vocab``-relative ``@id`` is itself a term in the same context.

    JSON-LD IRI expansion resolves a term reference before falling back to
    ``@vocab``, so ``{"HarbourLegalPerson": {"@id": "LegalPerson"}}`` expands to
    whatever ``LegalPerson`` maps to (``gx:LegalPerson``, from the imported Gaia-X
    vocabulary) rather than to ``@vocab + "LegalPerson"``.
    """
    ctx = _load_json(context_path).get("@context", {})
    collisions = []
    for term, entry in ctx.items():
        if not isinstance(entry, dict):
            continue
        target = entry.get("@id")
        if not isinstance(target, str):
            continue
        if ":" in target or target.startswith("@") or target == term:
            continue
        if target in ctx:
            collisions.append((term, target))
    return collisions


@pytest.mark.parametrize(
    "context_path",
    [
        pytest.param(DOMAIN_CONTEXT_PATH, marks=_skip_no_domain_artifacts, id="gx"),
        pytest.param(HARBOUR_CONTEXT_PATH, marks=_skip_no_harbour_artifacts, id="core"),
    ],
)
def test_context_terms_are_unambiguous(context_path):
    """No harbour term may expand to an imported (e.g. gx:) IRI of the same name."""
    collisions = _colliding_vocab_terms(context_path)
    assert not collisions, (
        "Context terms resolve to an imported vocabulary instead of @vocab: "
        + ", ".join(f"{term} -> '{target}'" for term, target in collisions)
    )


@pytest.mark.parametrize(
    "context_path, shacl_path",
    [
        pytest.param(
            DOMAIN_CONTEXT_PATH,
            DOMAIN_SHACL_PATH,
            marks=_skip_no_domain_artifacts,
            id="gx",
        ),
        pytest.param(
            HARBOUR_CONTEXT_PATH,
            HARBOUR_SHACL_PATH,
            marks=_skip_no_harbour_artifacts,
            id="core",
        ),
    ],
)
def test_terms_expand_to_the_constrained_properties(context_path, shacl_path):
    """In an object of a harbour type, a bare term means the property its shape constrains.

    This checks harbour's own context. A credential lists the W3C context first, which
    protects ``digestSRI``, so there that bare term keeps the W3C meaning.
    """
    context = _load_json(context_path)["@context"]
    shapes = Graph().parse(shacl_path)

    def expand(document: dict) -> Graph:
        data = json.dumps({"@context": context, **document})
        return Graph().parse(data=data, format="json-ld")

    # A class can have another name in the context than in its IRI
    names = [name for name, entry in context.items() if isinstance(entry, dict)]
    types = expand({"@graph": [{"@id": f"urn:{n}", "@type": n} for n in names]})
    names = {cls: s.removeprefix("urn:") for s, cls in types.subject_objects(RDF.type)}

    checked = 0
    for shape in shapes.subjects(RDF.type, SH.NodeShape):
        name = names[shape]
        paths = {shapes.value(p, SH.path) for p in shapes.objects(shape, SH.property)}
        scoped = context[name].get("@context", {})
        terms = {re.split("[/#]", path)[-1]: path for path in paths}
        terms = {t: path for t, path in terms.items() if t in scoped or t in context}
        data = expand({"@type": name, **dict.fromkeys(terms, "x")})
        assert set(data.predicates()) - {RDF.type} == set(terms.values()), name
        checked += len(terms)
    assert checked, "No term of the context names a constrained property"


# ---------------------------------------------------------------------------
# 3. SHACL conformance — harbour base shapes
# ---------------------------------------------------------------------------


def _required_properties(shacl_path: Path, shape: str) -> set[str]:
    """The properties that a NodeShape requires with ``sh:minCount``, as prefixed names."""
    shapes = Graph().parse(shacl_path)
    node = shapes.namespace_manager.expand_curie(shape)
    assert (node, RDF.type, SH.NodeShape) in shapes, f"Missing NodeShape for {shape}"
    return {
        shapes.qname(shapes.value(prop, SH.path))
        for prop in shapes.objects(node, SH.property)
        if int(shapes.value(prop, SH.minCount, default=0)) >= 1
    }


@pytest.mark.skipif(
    not HARBOUR_SHACL_PATH.exists(),
    reason="Generated harbour artifacts not found — run 'just generate'",
)
class TestHarbourShaclShapes:
    """Verify that SHACL shapes exist for harbour base types."""

    def test_shacl_is_non_empty(self):
        content = HARBOUR_SHACL_PATH.read_text()
        assert len(content) > 100, "SHACL file is too small — check generation"

    def test_shacl_has_base_shapes(self):
        content = HARBOUR_SHACL_PATH.read_text()
        expected_shapes = [
            "harbour:Credential",
            "harbour:CRSetEntry",
            "harbour:CredentialEvidence",
            "harbour:SignatureEvidence",
        ]
        for shape in expected_shapes:
            assert f"{shape} a sh:NodeShape" in content, (
                f"Missing SHACL NodeShape for {shape}"
            )

    def test_harbour_credential_shape_has_issuer(self):
        """Credential shape must include cred:issuer as required."""
        required = _required_properties(HARBOUR_SHACL_PATH, "harbour:Credential")
        assert "cred:issuer" in required, (
            "HarbourCredential shape does not require cred:issuer"
        )

    def test_evidence_shapes_require_verifiable_presentation(self):
        """Evidence shapes must require verifiablePresentation."""
        for shape in ("harbour:CredentialEvidence", "harbour:SignatureEvidence"):
            required = _required_properties(HARBOUR_SHACL_PATH, shape)
            assert "harbour:verifiablePresentation" in required, (
                f"{shape} shape does not require harbour:verifiablePresentation"
            )


# ---------------------------------------------------------------------------
# 3b. SHACL conformance — harbour-gx-credential shapes
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not DOMAIN_SHACL_PATH.exists(),
    reason="Generated harbour-gx-credential artifacts not found — run 'just generate'",
)
class TestDomainShaclShapes:
    """Verify that SHACL shapes exist for harbour-gx-credential types."""

    def test_shacl_is_non_empty(self):
        content = DOMAIN_SHACL_PATH.read_text()
        assert len(content) > 100, "SHACL file is too small — check generation"

    def test_shacl_has_domain_shapes(self):
        content = DOMAIN_SHACL_PATH.read_text()
        expected_shapes = [
            "harbour.gx:LegalPersonCredential",
            "harbour.gx:NaturalPersonCredential",
            "harbour.gx:HarbourLegalPerson",
            "harbour.gx:HarbourNaturalPerson",
        ]
        for shape in expected_shapes:
            assert f"{shape} a sh:NodeShape" in content, (
                f"Missing SHACL NodeShape for {shape}"
            )

    def test_credential_shapes_have_required_properties(self):
        """Concrete credential shapes must require validFrom and credentialStatus."""
        for cred_type in ("LegalPersonCredential", "NaturalPersonCredential"):
            required = _required_properties(
                DOMAIN_SHACL_PATH, f"harbour.gx:{cred_type}"
            )
            missing = {"cred:validFrom", "cred:credentialStatus"} - required
            assert not missing, f"{cred_type} shape does not require {missing}"

    def test_person_credential_shapes_require_evidence(self):
        """LegalPersonCredential and NaturalPersonCredential must require evidence."""
        for cred_type in ("LegalPersonCredential", "NaturalPersonCredential"):
            required = _required_properties(
                DOMAIN_SHACL_PATH, f"harbour.gx:{cred_type}"
            )
            assert "cred:evidence" in required, (
                f"{cred_type} shape does not require cred:evidence"
            )

    def test_shacl_targets_only_classes_of_its_own_schema(self):
        """The harbour core and Gaia-X shapes are in files of their own, not repeated here."""
        shapes = Graph().parse(DOMAIN_SHACL_PATH)
        own = _load_json(DOMAIN_CONTEXT_PATH)["@context"]["@vocab"]
        foreign = {t for t in shapes.objects(None, SH.targetClass) if own not in t}
        assert not foreign, f"Shapes for classes of an imported schema: {foreign}"
