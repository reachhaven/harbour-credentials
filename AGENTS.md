# Repository Guidelines

## Instruction Files

Read these before making changes; they are authoritative for repo workflows.

| Topic              | File                                                               |
| ------------------ | ------------------------------------------------------------------ |
| Agent instructions | [.github/copilot-instructions.md](.github/copilot-instructions.md) |
| Documentation      | [README.md](README.md)                                             |
| Architecture       | [docs/architecture.md](docs/architecture.md)                       |

## Project Structure

```text
src/
├── python/
│   ├── harbour/        # Crypto library (sign, verify, keys, sd-jwt, kb-jwt, x509)
│   └── credentials/    # Credential processing pipeline
└── typescript/
    └── harbour/        # TypeScript port of crypto library

tests/
├── fixtures/           # Shared test fixtures (credentials, keys, tokens)
├── interop/            # Cross-runtime interoperability tests
├── python/
│   ├── harbour/        # Python harbour module tests
│   └── credentials/    # Python credentials module tests
└── typescript/harbour/ # TypeScript harbour module tests
```

## Build, Test, and Development Commands

```bash
# Set up the dev environment (submodules + uv sync + hooks + TS deps)
just setup
# Re-sync only the Python dev environment
just install-dev

# Run all tests (Python + TypeScript)
just test-full

# Run Python tests only
just test

# Run TypeScript tests only
just test-ts

# Lint and format
just lint
just format

# Build TypeScript
just build
```

## Git Commit & Pull Request Policy

### Commit Requirements

- **Always sign commits** with `-s -S` flags (Signed-off-by + GPG signature)
- **Never include AI attribution** in commits — no `Co-Authored-By`, `Generated-By`, or similar headers mentioning AI assistants (Claude, Copilot, ChatGPT, etc.)
- **Never mention AI tools in commit messages** — do not reference that code was AI-generated or AI-assisted
- **Author must be a human developer** with their official email address
- **Use conventional commit format**: `feat:`, `fix:`, `docs:`, `chore:`, `refactor:`, `test:`

```bash
# Correct commit command
git commit -s -S -m "feat(harbour): add KB-JWT verification"
```

### Preparing Commits and Pull Requests

When instructed to prepare a commit or PR, default to preparing the `.playground`
files first. After **explicit human confirmation in the current session**, the
agent may directly create the signed commit, push the branch, and open the PR
using the prepared `.playground` content. Otherwise:

1. Create the `.playground/` directory (already in `.gitignore`)
2. Generate two markdown files:
   - `.playground/commit-message.md` — Conventional commit message(s)
   - `.playground/pr-description.md` — PR description following the repository's PR template

The human operator will review these files and either:

- Use them to manually commit/push and create a PR,
- Ask the agent to perform the signed commit/push/PR flow directly after explicit confirmation, or
- Use automated tooling with signed commits (`git commit -s -S`)

### Commit Message Format

```markdown
# .playground/commit-message.md

feat(harbour): add KB-JWT support

- Implement createKbJwt() for holder binding
- Add verifyKbJwt() with nonce and audience validation
- Port from Python implementation

Refs: #42
```

### PR Description Format

Follow `.github/pull_request_template.md` if it exists, otherwise use:

```markdown
# .playground/pr-description.md

## Summary

Brief description of the changes.

## Changes

- List of specific changes made
- Another change

## Testing

- [ ] Python tests pass (`just test`)
- [ ] TypeScript tests pass (`just test-ts`)
- [ ] All tests pass (`just test-full`)

## Related Issues

Closes #42
```

## Standards Compliance

**STRICT REQUIREMENT — all schemas, examples, and models must align with the
relevant W3C, IETF, and industry specifications.**

When defining or modifying LinkML schemas, JSON-LD examples, or DID documents:

1. **Cross-reference the spec copy in `docs/`.**  The LinkML schema files use
   bracketed tags (e.g. `[VCDM2]`, `[DID Core]`, `[OID4VP]`, `[SD-JWT]`) that
   cite specific spec sections.  Before changing a slot range, class hierarchy,
   or property definition, locate the corresponding spec document in `docs/`
   and verify the modeling choice against the normative text.
2. **Document the rationale in the schema.**  Every non-trivial modeling
   decision must have a YAML comment citing the spec section and briefly
   explaining *why* the chosen type/range/constraint is correct.
3. **Use standard vocabulary** (DID Core, VC Data Model 2.0, OID4VP, schema.org,
   Gaia-X Trust Framework) rather than inventing new terms.
4. **Never use `range: Any`** in LinkML slot definitions.  `linkml:Any` produces
   `rdfs:range linkml:Any` in OWL, which triggers closed-shape SHACL violations
   during RDFS inference.  Always choose a spec-aligned range:
   - `uri` for properties whose values are network addresses or identifiers
     (e.g. DID Core `serviceEndpoint`)
   - A named class for structured objects with a defined schema
     (e.g. OID4VP `TransactionData`)
5. **Validate examples against SHACL** (`just validate-shacl`) to catch inference
   issues before they reach CI.  It validates **per resource** (`--per-resource`):
   every credential and every `examples/did-ethr/` DID document in its own graph.
   The examples reuse IRIs across files on purpose (a `did:ethr:…` IRI is a closed
   `credentialSubject` in one file and a DID document root in another), so a
   merged graph turns every DID property into a `ClosedConstraintComponent`
   violation — and lets an incomplete document borrow a required property from a
   sibling file and pass.  Each example must therefore be complete on its own,
   including credentials embedded in evidence VPs.
6. **Never repin `submodules/service-characteristics` by hand.**  Harbour's gx
   layer is compiled from that source and validated against the Gaia-X shapes
   vendored in the installed `omb` wheel; the two agree only when the submodule
   sits on `omb/data/artifacts/gx/UPSTREAM_COMMIT`.  That commit must be the
   Gaia-X release tag in `UPSTREAM_REF` (a bare `vX.Y.Z`), and `.gitmodules`
   points at the upstream Gaia-X repository, which publishes the release tags.
   `just check-gx-pin` and `tests/python/credentials/test_gx_pin.py` enforce it.

## Coding Style

### Python

- Python 3.12+ with type hints on public APIs
- Use `pathlib.Path` (not `os.path`)
- 4-space indentation
- CLI modules must have `main()` with `argparse` and `--help`
- Run `just lint` before committing

### TypeScript

- TypeScript 5.x with strict mode
- Use async/await for crypto operations
- Export types alongside functions
- Run `just lint-ts` before committing

## Module CLI Requirements

All Python modules under `harbour/` and `credentials/` must have:

```python
def main() -> None:
    parser = argparse.ArgumentParser(
        description="Module description"
    )
    # Add arguments...
    args = parser.parse_args()
    # Implementation...

if __name__ == "__main__":
    main()
```

This enables `python -m harbour.keys --help` for all modules.
