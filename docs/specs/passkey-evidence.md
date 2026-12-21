# Passkey Evidence Specification

**Version**: 2.0.0
**Status**: Draft
**Evidence type**: `HavenWebAuthnEvidence` (version 1)
**Implementations**: `harbour.evidence` / `harbour.merkle` (Python),
`evidence.ts` / `merkle.ts` (TypeScript)

---

## 1. Overview

A Harbour credential carries two signatures that mean different things:

| Signature | Made by | Proves |
|-----------|---------|--------|
| **Proof**: the issuer JWT signature | The issuer's signing key, held by the signing service | The issuer published this payload |
| **Evidence**: a WebAuthn assertion inside the payload | The passkey of the person who approved it | A named person decided this payload should exist |

The signing service only performs cryptography; it never decides. Evidence
makes that checkable: a stolen or misused signing key can produce a validly
signed credential, but not a passkey assertion from an approver.

One residual risk remains. A verifier does not check whether an approver
credential has been revoked (§4.3 step 5.2), and the issuer chooses `iat`. A
stolen signing key together with a former admin who still holds their passkey
can therefore date a new credential back into the validity window of the
admin's revoked approver credential, and it verifies. A revoked holder can
do the same with their own credential. An endorsement may carry a new
`credentialStatus` entry (§4.3 step 7), so the holder's passkey can endorse a
successor that does not inherit the revoked entry. The defence sits with
the issuer, which MUST check the current status of every approver credential
before it signs (§4.3, "Before signing"). Likewise a verifier cannot tell
whether a revocation entry belongs to the credential that names it: the
issuer allocates entries and the registry operator checks them (§4.3 step 7
and "For an instruction"). A verifier
follows the evidence from approver to approver up to a passkey that the trust
anchor's key log (§4.5) lists as a trust anchor admin passkey at the time of
the approval.

The threat model, the attacks this evidence stops and the checked results
are on [the model page](passkey-evidence-model.md).

This document specifies the evidence object, how to verify a chain of it, and
how one passkey assertion can approve a whole batch of credentials (§5). It is
written for independent verifiers: everything here can be implemented without
the Harbour libraries.

Conventions: all binary values are base64url without padding. All hashes are
SHA-256. JCS is the RFC 8785 JSON Canonicalization Scheme. WebAuthn refers to
[W3C Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/).

## 2. Identifiers and documents

A brand tenant publishes `did:web` documents under one host:

| Party | DID | Issues |
|-------|-----|--------|
| Service | `did:web:<host>` | Email credentials; operates the revocation registry |
| Trust anchor | `did:web:<host>:participants:<slug>` | Organisation credentials |
| Organisation | `did:web:<host>:participants:<slug>` | Its members' credentials |

These `did:web` identifiers belong to the tenant wallet, which serves every
party from its own host; the `did:ethr` identifiers of
[ADR-005](../decisions/005-did-ethr-migration.md) belong to the Gaia-X
credential story (`examples/gaiax/`), and a `did:web` layer for that story is
tracked in [#10](https://github.com/reachhaven/harbour-credentials/issues/10).

Every one of these documents lists the tenant's signing keys under
`assertionMethod` with ids `<did>#key-<RFC 7638 thumbprint>`. A person is
identified by `sub = urn:uuid:<uuid>`, which is never resolved.

A verifier checks issuer signatures against these documents as it resolves
them when it verifies (§4.3 step 1, §4.5 chain check 2). A signing key
therefore stays listed for as long as anything it signed has to verify. A new
key is added beside the old one. Once an issuer's key is no longer listed,
that issuer's credentials, and every chain through them, fail with
`issuer-key-not-found`. If it is a trust anchor signing key that signed a key
log entry, the key log fails first with `key-log-invalid`, and every chain
fails with it. Retiring a signing key is open (§7).

The trust anchor document additionally carries:

- one service of type `HavenWebAuthnRelyingParty` whose `serviceEndpoint` is
  `{ "rpId": "<WebAuthn RP ID>", "origins": ["https://..."] }`;
- one service `{ "id": "<ta>#key-log", "type": "HavenTrustAnchorKeyLog",
  "serviceEndpoint": "<url>" }`; `GET <url>` answers `{ "entries": [...] }`,
  the trust anchor key log of §4.5;
- for people and tooling, the current passkeys of the trust anchor admins as
  verification methods with id
  `<trust anchor DID>#passkey-<base64url(SHA-256(rawId))>` and a
  `publicKeyJwk`, referenced from `authentication`. This list is
  informational only: no verifier reads keys from it. The key of a trust
  anchor admin comes from the key log, as of the time of the approval.

Credentials are SD-JWT VCs ([SD-JWT-VC]) with the issuer JWT header
`{ "alg": "ES256", "typ": "dc+sd-jwt", "kid": "<iss>#key-..." }`. Member
credentials carry `memberOf`, `role` (`admin` or `member`) and
`authenticators` (the person's passkeys, `[{ "credentialId", "jwk" }]`) in the
clear. `memberOf` is the organisation DID, or an array whose first element is
the organisation DID. The first entry is the organisation the evidence vouches
for. Further entries of a member credential name programmes (for example
`did:web:<host>:programs:<slug>`) and are accepted only when the verifier lists
them (§4.3 step 7); an organisation credential is vouched for as a whole by the
trust anchor admin who approved it.

| Family | `vct` values (default profile) |
|--------|------------------------------|
| Member | `haven:MemberCredential`, `simpulseid:UserCredential`, `simpulseid:AdministratorCredential` |
| Organisation | `haven:OrganisationCredential`, `simpulseid:ParticipantCredential`, `simpulseid:AscsBaseMembershipCredential`, `simpulseid:AscsEnvitedMembershipCredential` |

Only `haven:OrganisationCredential` and `simpulseid:ParticipantCredential` may
be the root (§4.1); a programme membership never is.

The implementations take these lists, and the list of root vcts, as parameters
and use the ones above by default.

**Privacy.** `authenticators` holds the person's passkey public keys and
credential ids. Both are persistent device identifiers: every verifier that
sees a member credential learns them, and any two credentials or presentations
that list the same entry are linkable to the same device, across organisations
and over time. They cannot be selectively disclosable: a credential embeds its
approver's credential as a bare issuer JWT without disclosures (§4.1), and a
verifier must find the approving key in `AC.authenticators` from that JWT
alone (§4.3 step 5.2). In a disclosure the key would travel nowhere the chain
reaches, and no approval by that person could be checked.

## 3. The payload digest

The digest of an object `p` is

```text
digest(p) = base64url(SHA-256(UTF-8(JCS(p without its top-level "evidence" and "proof"))))
```

Every JSON value a verifier parses or digests (the header and payload of an
issuer JWT, `clientDataJSON`, an instruction, a key log entry) MUST fit one
profile, so that every JSON parser reads the same values: objects and arrays
nest at most 64 deep, the outermost one included (RFC 8259 §9 lets a parser
set this limit), and every number has a magnitude of at most 2^53 − 1
(RFC 7493 §2.2). `NaN`, `Infinity` and any larger number, with or without a
fraction, are outside the profile; a claim that needs a larger number carries
it as a string. `check_json_profile` / `checkJsonProfile` check the profile,
and the digest functions refuse a value outside it.

For a credential, `p` is the payload of the issuer JWT **exactly as signed**,
including `_sd`, `_sd_alg`, `cnf`, `credentialStatus`, `iat` and `exp`.
Disclosures do not enter the digest, so it can be recomputed from the issuer
JWT alone, whatever the holder chose to disclose. The issuer therefore fixes
the disclosure salts before asking for approval (`build_sd_jwt_payload` /
`buildSdJwtPayload`), and signs that same payload afterwards.

For an action that is not an issuance, `p` is an **instruction** object:

```json
{
  "@context": "https://schema.reachhaven.com/instructions/v1",
  "type": "haven:RevokeCredential",
  "tenant": "<tenant id>",
  "credential": "urn:uuid:<jti of the credential>",
  "entry": "0x<the credential's CRSetEntry id>",
  "actor": "urn:uuid:<person acting>",
  "issuedAt": 1800000000,
  "nonce": "<random>"
}
```

## 4. Evidence

### 4.1 The evidence object

`evidence` is an array holding exactly one object:

```json
{
  "type": "HavenWebAuthnEvidence",
  "version": 1,
  "kind": "approval",
  "credentialId": "<WebAuthn rawId>",
  "authenticatorData": "<raw authenticatorData>",
  "clientDataJSON": "<raw clientDataJSON>",
  "signature": "<raw assertion signature>",
  "approver": { "sub": "urn:uuid:...", "memberOf": "<org or trust anchor DID>", "role": "admin" },
  "approverCredential": "<issuer JWT of the approver's member credential>~",
  "merklePath": [{ "hash": "<32 bytes>", "position": "left" }]
}
```

- `kind` is `approval`, or `endorsement` when a person's own existing passkey
  approves a reissue of their own credential that only changes
  `authenticators`. For an endorsement `approver.role` is the person's own role.
- `approverCredential` is omitted when the approver acts as a trust anchor
  admin through a passkey of the trust anchor key log (§4.5). When present it
  is the approver's complete issuer JWT, so every verifier of a credential
  learns its approver's `sub`, organisation, role, passkeys and other
  always-disclosed claims, and those of every approver above them. Claims the
  approver credential keeps selectively disclosable stay hidden, since the
  disclosures are not embedded; issuers SHOULD therefore keep personal claims
  of member credentials (names, email) disclosable. This exposure is the price
  of a chain that verifies offline and without the approvers' cooperation. A trust anchor
  admin who also administers another organisation includes the member
  credential of that organisation to act for it.
- `merklePath` is present only when one assertion approved several payloads
  (§5). Absent, `null` and `[]` all mean a batch of one.
- The evidence is not covered by the digest; it is covered by the issuer
  signature.
- Verifiers ignore members they do not know.

The one exception is the trust anchor's own organisation credential: `iss` and
`sub` both the trust anchor DID, and a root `vct` (§2). It has `evidence: []` and
is the root of every chain. Any other credential about the trust anchor, a
programme membership included, needs evidence: the signing key alone says
nothing about who granted it.

### 4.2 The challenge

The WebAuthn challenge the approver signed is

```text
challenge(p, E) = fold(SHA-256 bytes of digest(p), E.merklePath)
```

where `fold` is defined in §5.2 and returns its first argument unchanged when
there is no path. `clientDataJSON.challenge` is the base64url form of these 32
bytes, so for single-payload evidence it equals `digest(p)`.

### 4.3 Verifying an evidence chain

Inputs: the issuer JWT of the credential, the trust anchor DID the verifier
trusts, a DID resolver, the key log of the trust anchor (§4.5), the current
time, the programme DIDs the verifier accepts as further `memberOf` entries
of a member credential (`programme_dids` / `programmeDids`, empty by default),
the vct families and root vcts of §2, and the bound on batch paths
(`max_path_length` / `maxPathLength`, §5.2).
Numeric options (the depth limit, the current time, an instruction's maximum
age, the path bound) MUST be non-negative integers; an implementation rejects
any other value, `NaN` and `null` included, as a usage error (`ValueError` /
`RangeError`) before it verifies anything. Resolve the trust anchor document
and read its `HavenWebAuthnRelyingParty`
service (`relying-party-missing` when absent), then fetch the key log and
replay it: a log that cannot be fetched fails with `key-log-unavailable`, a log
that fails the chain check with `key-log-invalid`, all at depth 0. Start at
depth 0 with the credential as `P`.

1. Verify the issuer JWT of `P`: `typ` MUST be `dc+sd-jwt`; `kid` (made absolute
   against `iss` if it starts with `#`) MUST be a DID URL of `iss`; verify the
   signature with the key the `iss` document lists under `assertionMethod` for
   that `kid`. Require `iss`, `sub`, integer `iat` and `exp`, an `evidence`
   array, `iat` at most 60 s in the future, and a member or organisation `vct`.
   An integer here is a JSON number without a fractional part. A header or
   payload that is not UTF-8 JSON (RFC 7515 §5.2, RFC 8259) or is outside the
   profile of §3 is `malformed-credential`.
   If `iss` and `sub` of `P` are both the trust anchor DID, its `vct` is an
   organisation `vct` and a root `vct` (§2, `root_vcts` / `rootVcts`) and it
   has `evidence: []`, the
   chain ends successfully. Otherwise require exactly one evidence object `E`
   (`evidence-count`).
2. Decode `E.clientDataJSON` as UTF-8 JSON within the profile of §3
   (`client-data-invalid` otherwise). Require `type` to be
   `webauthn.get`, `challenge` to equal `challenge(P, E)` (§4.2), and
   `crossOrigin` not to be `true`.
3. Require the client data `origin` to be one of the `origins` of the
   `HavenWebAuthnRelyingParty` service read before step 1.
4. Decode `E.authenticatorData`. Require at least 37 bytes, bytes 0 to 31 equal
   to SHA-256 of the UTF-8 `rpId`, and the flags byte 32 to have both user
   presence (`0x01`) and user verification (`0x04`) set. The signature counter
   is not checked; verification is stateless.
5. Find the approver's key.
   1. If `E.kind` is `approval` and `E.approverCredential` is absent, let `T`
      be `P.iat` (for an instruction, `issuedAt`) and look up
      `E.credentialId` in `keysAt(T)` of the key log (§4.5). The trust anchor
      document is not consulted.
      - If found, its `jwk` is the key and its `sub` is the person the key log
        seated with it (§4.5). `E.approver.memberOf` MUST be the trust anchor
        DID and `E.approver.role` MUST be `admin`, otherwise
        `approver-mismatch`; then `E.approver.sub` MUST equal that `sub`,
        otherwise `approver-sub-mismatch`. The approver is a trust anchor
        admin, reported as `{ sub, memberOf: <ta>, via: "trust-anchor" }`.
      - **Bootstrap rule**, the only self-approval. If not found, the key is
        the `jwk` of the entry of `P.authenticators` whose `credentialId`
        equals `E.credentialId` when all of these hold: `P` is a trust anchor
        admin member credential (`iss` the trust anchor, a member `vct`,
        `memberOf` resolving to the trust anchor, `role = admin`),
        `E.approver.sub = P.sub`, `keysAt(T)` is empty, and `P` is a
        **bootstrap entry** of the log: a `credential` entry that the replay
        (§4.5) accepted under its own bootstrap rule, because no admin key was
        active when it was appended, and whose payload has the digest (§3) of
        `P`. The digest, not `P.jti`, identifies the entry: the issuer chooses
        the `jti`, so the signing key alone could give it to a credential that
        lists any passkey and was never logged. The issuer's pre-signing
        check (below) has no entry yet; it requires instead that no admin key
        is active at `T` nor at the current time, which is what the entry it
        is about to append will have to satisfy. A self-approval whose
        `E.approver.sub` is not `P.sub` therefore finds no key
        (`approver-key-not-found`); `E.approver.memberOf` MUST then be the
        trust anchor DID and `E.approver.role` MUST be `admin`, otherwise
        `approver-mismatch`. The rule admits the first trust anchor admin and
        a re-bootstrap after every admin key was lost, nothing else: while any
        admin key is active, self-approval fails, and so does a self-approval
        dated into the past.
      - Otherwise the step fails with `approver-key-not-found`. This covers a
        key that is in the log now but was added after `T`, and one removed
        before `T`.
   2. Otherwise `E.approverCredential` is required, even when the passkey is
      also a trust anchor admin passkey in the key log: the approver then acts
      for the organisation of their member credential. Verify it as in step 1 and
      call its payload `AC`. Require a member `vct` and
      `AC.iat <= P.iat <= AC.exp` (for an instruction, `issuedAt` in place of
      `P.iat`). The entry of `AC.authenticators` whose `credentialId` equals
      `E.credentialId` gives the key. `E.approver` MUST equal `AC.sub`, the
      organisation of `AC` and `AC.role`. The current revocation status of
      `AC` is deliberately not checked: a later revocation of the approver does
      not undo what they approved. The residual risk is a back-dated payload:
      since the issuer chooses `P.iat`, a stolen signing key and a former
      admin's passkey can place a new approval inside the window of an `AC`
      that was revoked since. Verifiers cannot detect it; the issuer MUST
      check the status of `AC` before signing (below).
6. Verify the signature over `authenticatorData || SHA-256(clientDataJSON)`,
   both as raw bytes. For an EC P-256 key the WebAuthn signature is ASN.1 DER
   (convert it to `r || s` for WebCrypto; tolerate redundant leading zeros,
   reject trailing bytes). For an Ed25519 key the signature is raw. Any other
   key type fails.
7. Check authority. "Trust anchor admin" means step 5.1, or an `AC` whose
   organisation is the trust anchor and whose role is `admin`.
   - Organisation credential: `P.iss` MUST be the trust anchor DID and the
     approver a trust anchor admin. Endorsements are not allowed.
   - Member credential of organisation `org` (the first `memberOf` entry):
     `P.iss` MUST equal `org`. Every further `memberOf` entry MUST equal `org`
     or be one of the verifier's programme DIDs, otherwise
     `member-of-not-vouched`; the trust anchor DID is never a programme DID,
     even when the caller lists it. The approver MUST be an admin. When `org` is
     the trust anchor itself, only a trust anchor admin may approve.
     Otherwise the approver MUST be an admin whose organisation is `org`, or
     a trust anchor admin when `P.role` is `admin`. A trust anchor admin
     approving a `member` credential of another organisation fails with
     `approver-wrong-organisation`. The trust anchor seats an organisation's
     admins; the organisation's own admins approve its members. A verifier
     cannot tell a first admin from a later one, since the trust anchor
     issues the organisation credential and could reissue it, so limiting
     the trust anchor to the first admin is the issuer's policy.
   - Endorsement: the approver MUST come from step 5.2 with `AC.sub = P.sub`,
     the same organisation as `P` and `AC.role = P.role`. Compare the complete
     issuer-signed payloads of `AC` and `P`: only `authenticators`, `iat`, `jti`,
     `credentialStatus` and `evidence` MAY differ. These permit passkey updates,
     a new revocation entry and reissue metadata; every other claim MUST remain
     identical, including `exp`, `vct`, `cnf`, disclosure hashes, and all
     membership entries. `P.credentialStatus` is either identical to
     `AC.credentialStatus` (both absent included) or a non-empty array whose
     every entry is an object with an `id` of the form `0x` and 64 lowercase
     hex digits, and a `type`, `statusPurpose` and `statusServiceOperator`
     that one of `AC`'s entries carries together. Added or removed claims
     outside this allowlist also fail with `endorsement-payload-mismatch`.
     Preserve disclosure salts when reissuing.
     An endorsement that retires a compromised passkey carries a new
     `credentialStatus` entry, so that the old credential can be revoked
     without revoking its successor. When `P.credentialStatus` differs from
     `AC.credentialStatus`, the issuer MUST revoke `AC` through its old entry
     when it signs `P`. Revoking `AC` does not stop verifiers from accepting
     it as an approver credential inside its window (step 5.2); what refuses
     new approvals by the compromised passkey is the issuer's status check
     before signing. A verifier cannot tell whether a new entry is fresh or
     belongs to another credential of the same operator; the issuer MUST
     allocate a new entry for the successor.
8. If step 5.2 was used, repeat from step 1 with `AC` as `P` at depth + 1. Fail
   when the depth would exceed 8. The chain succeeds when it ends in a trust
   anchor admin passkey of the key log (step 5.1).

The result is `{ ok: true, approvers }` with one entry
`{ sub, memberOf, via: "trust-anchor" | "credential" }` per level, nearest
first, or `{ ok: false, reason, depth }`. Chain verification does not check the
expiry or revocation of `P` itself.

For an **instruction** (`verify_instruction_evidence` /
`verifyInstructionEvidence`), the inputs also include the target credential
`C`, the issuer JWT of the credential the instruction names, a maximum age
(`max_age` / `maxAge`, in seconds, default 600) and an optional nonce hook
(`nonce_seen` / `nonceSeen`). In this order:

1. Require a well-formed instruction (`malformed-instruction`) and evidence
   with `E.kind = approval` (`malformed-evidence`), and
   `E.approver.sub = actor` (`approver-mismatch`).
2. Freshness against the current time `now`: `issuedAt` MUST NOT exceed
   `now + 60` (`issued-in-future`) and MUST NOT be below `now - max_age`
   (`instruction-expired`). A caller that re-verifies an old instruction, for
   an audit, passes the time it acted on it as `now`.
3. Resolve the trust anchor document and replay the key log as for a
   credential.
4. Verify `C` as a credential with the same inputs, programme DIDs included:
   its issuer JWT (step 1) and its own evidence chain up to the trust anchor
   (steps 2 to 8). Any failure is `instruction-target-invalid`, with the
   inner reason and depth as detail. A target forged with the signing key
   alone therefore cannot lend its `iss` or `sub` to step 6. Then require
   `C.jti` to equal `credential` and one entry of `C.credentialStatus` to
   have `id` equal to `entry`, otherwise `instruction-target-mismatch`. A
   verifier cannot tell whether that entry is the one the issuer allocated to
   `C`; the revocation registry operator, which allocated it, MUST check that
   before it revokes.
5. Run steps 2 to 6 against `challenge(instruction, E)` with `issuedAt` as the
   anchor time.
6. Authority: the approver MUST be a trust anchor admin (as in step 7), an
   admin whose organisation is `C.iss`, or the holder of `C` acting in that
   organisation (`E.approver.sub = C.sub` and organisation `C.iss`), otherwise
   `approver-not-authorised`. A person's own passkey therefore revokes their
   own credential, and a credential of another organisation that carries the
   same `sub` does not.
7. Verify the approver credential's own chain from step 1 at depth 1.
8. Replay: when the caller supplies the nonce hook, the verifier calls it once
   with `nonce`, after every other check passed, and fails with
   `nonce-replayed` when it answers that the nonce was seen. The hook is the
   caller's replay store; it SHOULD record the nonce in the same atomic step.
   **When the caller supplies no hook, the verifier does not check replay at
   all**, and a valid instruction verifies as often as it is presented within
   `max_age`. A caller that acts on instructions (the revocation registry
   operator) MUST supply the hook or keep its own replay store.

**Before signing**, an issuer runs the same checks on the unsigned payload
with `evidence: [E]` added (`verify_evidence_for_payload` /
`verifyEvidenceForPayload`), so that a signature always follows a human
decision that was already checked. The issuer MUST also check the current
revocation status of every approver credential in the chain and MUST NOT sign
when one of them is revoked; chain verification does not do this (step 5.2).

**Offboarding.** A chain through a member or admin credential does not contain
the organisation credential, so revoking the organisation credential alone
stops nothing that a verifier checks. An offboarding MUST therefore revoke
every admin and member credential of the organisation with its organisation
credential; a trust anchor admin can approve these revocations in batches
(§5) of up to 1024 under the default path bound (§5.2). Before an issuer signs
a credential, or the revocation registry operator acts on an instruction, that
was approved through an approver credential of an organisation, it MUST also
check that the organisation credential is unrevoked.

### 4.4 Failure reasons

Implementations report the first failing check with one of these reasons, so
results compare across runtimes:

| Step | Reasons |
|------|---------|
| Before step 1: trust anchor document, key log (§4.5) | `did-resolution-failed` (the trust anchor document), `relying-party-missing`, `key-log-unavailable` (fetch or resolution failed), `key-log-invalid` (chain, signature, evidence or shape of the log) |
| 1 | `malformed-credential`, `unexpected-typ`, `unsupported-alg`, `did-resolution-failed`, `issuer-key-not-found`, `bad-issuer-signature`, `issued-in-future`, `unknown-vct`, `evidence-count`, `malformed-evidence`, `malformed-instruction` |
| 2 | `client-data-invalid`, `digest-mismatch`, `cross-origin` |
| 3 | `origin-not-allowed` |
| 4 | `authenticator-data-invalid`, `rp-id-hash-mismatch`, `user-not-present`, `user-not-verified` |
| 5 | `approver-credential-missing`, `approver-credential-not-member`, `approver-credential-out-of-window`, `approver-key-not-found`, `approver-mismatch`, `approver-sub-mismatch` |
| 6 | `bad-webauthn-signature`, `unsupported-alg` |
| 7 | `approver-not-admin`, `approver-wrong-organisation`, `approver-not-trust-anchor`, `issuer-not-organisation`, `issuer-not-trust-anchor`, `member-of-not-vouched`, `endorsement-subject-mismatch`, `endorsement-payload-mismatch` |
| 8 | `depth-exceeded` |
| Instruction (§4.3, its steps 2, 4, 6 and 8) | `issued-in-future`, `instruction-expired`, `instruction-target-invalid`, `instruction-target-mismatch`, `approver-not-authorised`, `nonce-replayed` |

`depth` is 0 for the credential itself and *n* for the *n*-th approver
credential down the chain. Failures before step 1 are reported at depth 0.

### 4.5 The trust anchor key log

The trust anchor key log is an append-only, hash-chained list of the events
that seat and unseat trust anchor admins. It answers which passkeys could
approve as a trust anchor admin at a given time, so the trust anchor DID
document, which only shows the present, never decides a past approval. It is
**self-certifying**: every entry that seats or unseats an admin carries a
passkey approval that the entries before it make verifiable, back to the
first admin, so the party that signs credentials and serves the log cannot
seat an admin by itself.

Each entry is

```json
{
  "seq": 1,
  "kind": "credential",
  "at": 1797408060,
  "prev": null,
  "hash": "<base64url, 32 bytes>",
  "material": { "kind": "credential", "jwt": "<issuer JWT>~" }
}
```

with `material` one of

| `kind` | `material` | Logged when |
|--------|------------|-------------|
| `credential` | `{ "kind": "credential", "jwt": "<issuer JWT>~" }` | the trust anchor issues a member credential of its own organisation to a trust anchor admin, or the successor of one (a demotion is its successor with `role: member`) |
| `revocation` | `{ "kind": "revocation", "instruction": { ... }, "evidence": { ... } }` | a trust anchor admin credential is revoked: the `haven:RevokeCredential` instruction (§3) and its evidence |
| `passkey_revoked` | `{ "kind": "passkey_revoked", "sub": "urn:uuid:...", "credentialId": "<rawId>" }` | one passkey of a trust anchor admin is removed |

`at` is the time the event took effect, in epoch seconds. `kind` repeats
`material.kind`; the two MUST agree.

A `credential` entry names the person whose passkeys it adds: the `sub` of the
logged credential. The replay binds every `credentialId` of its
`authenticators` to that `sub`, a `credentialId` belongs to one `sub` across
the whole log (chain check 2), and §4.3 step 5.1 accepts an approval with such
a passkey only for `E.approver.sub` equal to that `sub`. The audit trail of a
trust anchor approval therefore names the person the log seated, not a label
the issuer chose.

**Chain check.** Any violation fails the whole verification with
`key-log-invalid`:

1. `seq` is 1-based and gap-free in array order. `prev` of entry 1 is `null`;
   `prev` of entry n+1 is the `hash` of entry n. Every `hash` recomputes as
   `base64url(SHA-256(UTF-8(JCS({ seq, kind, at, prev, material }))))`. `at` is
   non-decreasing, and no entry's `at` is more than 60 seconds after the
   current time. An entry dated later could not have been appended yet: a
   self-approval dated after every active admin key lapses would otherwise
   pass the bootstrap rule below while those keys are still active.
2. A `credential` entry's `jwt` is an issuer JWT with one trailing `~`. It
   verifies as in §4.3 step 1 against the trust anchor's `assertionMethod`
   key named by its `kid`; the replay resolves no other DID, whatever an
   entry names. Its payload has `iss` the trust anchor, a member
   `vct`, `memberOf` whose first entry is the trust anchor DID and whose
   further entries are the trust anchor DID or programme DIDs the verifier
   lists (as in §4.3 step 7), `role`, `sub`, `jti`,
   integer `iat` and `exp`, `authenticators`, and exactly one evidence object
   `E`. `iat` MUST NOT exceed the entry's `at`. The `jti` MUST NOT have been
   logged before, and no `credentialId` in `authenticators` may already belong
   to a credential entry of another `sub`. `E` is then verified with §4.3
   steps 2 to 6 against the admins seated by the entries **before** this one:
   `E.kind` MUST be `approval` without `approverCredential`, and
   `E.credentialId` MUST be in `keysAt(iat)` of that state, or, when that
   state has no active key at `iat` **and none at the entry's `at`**, be one of
   the credential's own `authenticators` approving itself. That is the
   bootstrap; the replay records the digest (§3) of the logged payload as a
   bootstrap entry for §4.3 step 5.1. A self-approval appended while any admin
   key is active, or dated into the past, therefore fails the whole log, and
   so does a credential whose approval nobody in the log could have given.
3. A `revocation` entry carries an `instruction` (§3,
   `haven:RevokeCredential`) and its `evidence`. The evidence is verified like
   a credential entry's, at anchor time `instruction.issuedAt` and with
   `E.approver.sub = instruction.actor`: the actor MUST be a trust anchor admin
   active at `issuedAt`, and `issuedAt` MUST NOT exceed the entry's `at`.
   `instruction.credential` is the `jti` it revokes. A `passkey_revoked` entry
   carries `sub` and `credentialId` and **no evidence**: it is the operator's
   assertion. It can only remove a key, but an entry dated before approvals
   that key signed makes them fail; authenticating it is open (§7).

**Replay.** The state is a map of trust anchor admins by `sub`, each
`{ jti, iat, exp, authenticators: credentialId -> jwk }`. Entries apply in
order and take effect at their `at`, inclusive:

- `credential` replaces the record of its `sub`; when its `role` is not
  `admin`, the record is removed instead.
- `revocation` removes the record whose `jti` equals `instruction.credential`;
  no effect when no current record has that `jti`.
- `passkey_revoked` removes `credentialId` from the record of `sub`; no effect
  when absent.

`keysAt(t)` applies every entry with `at <= t`, then drops the records whose
credential does not cover `t` (`iat <= t <= exp`). The result maps each
`credentialId` to `{ sub, jwk }`. A `credentialId` belongs to one admin; if two
records list the same one, the record from the later entry wins.

The issuer stamps `iat` when it prepares a credential and logs it when it
signs, so a credential entry's `at` is at or after its `iat`. Its key only
counts for approvals whose anchor time is at or after `at`.

**Compromise stance.** Approvals signed while a key was active stay valid. A
compromised key is answered by revoking what it approved through the
revocation registry, never by rewriting the log. The chain check makes every
seat and every revocation accountable to an earlier admin's passkey, so
neither the trust anchor signing key nor control of the log server adds an
admin by itself. What they can still do is rewrite history that only removes
keys: insert a `passkey_revoked` entry, or drop a `revocation` entry and
recompute the hashes after it, which resurrects the revoked admin. Nothing in
this version lets a verifier notice such a rewrite: the hashes are not signed
and no head is pinned. A verifier that remembers the `hash` of the genesis
entry and of the latest entry it saw per trust anchor, and a witnessed head,
are future work (§7).

## 5. Batch approval

An admin who approves twenty new members, or offboards a team, should not need
twenty passkey taps. A batch lets one assertion approve N payloads (credentials,
instructions, or both) while every credential stays verifiable on its own,
without the rest of the batch.

### 5.1 Construction

Let `L_i = SHA-256(UTF-8(JCS(p_i without evidence/proof)))` be the raw digest
bytes of payload `i`, in an order the issuer chooses.

- **Leaf**: `L_i` itself.
- **Node**: `H(left, right) = SHA-256(0x01 || left || right)`.
- **Tree**: level 0 is the leaves. Each next level hashes pairs
  `(2k, 2k+1)` left to right; a lone last node is **promoted unchanged**, never
  duplicated. The single node of the last level is the **root**.
- **Challenge**: the root. The approver's passkey signs it as the WebAuthn
  challenge.

A batch of one has root `L_0`, so its challenge is `digest(p_0)`: single-payload
evidence is exactly a batch of size 1, and every verifier that implements §5
also verifies §4 evidence unchanged.

### 5.2 The path and the fold

Each credential's evidence carries the shared assertion values and its own
`merklePath`: the sibling digests from its leaf up to the root, each
`{ "hash": "<base64url, 32 bytes>", "position": "left" | "right" }`, where
`position` is the side the sibling occupies. A level at which the node was
promoted contributes no element. No leaf index is carried.

```text
fold(leaf, path):
  acc = leaf
  for {hash, position} in path:
    acc = H(hash, acc) if position == "left" else H(acc, hash)
  return acc
```

A path MUST be an array of at most `maxPathLength` elements, each with a
32-byte `hash` and a `position` of `left` or `right`; anything else fails with
`malformed-evidence`. `maxPathLength` is a verifier option
(`max_path_length` / `maxPathLength`) with the default **10**, so one
assertion approves at most 2^10 = 1024 payloads. A verifier that accepts larger
batches raises it explicitly. Verification otherwise proceeds exactly as in
§4.3, with
`challenge(P, E) = fold(L_P, E.merklePath)` in step 2.

### 5.3 Security notes

- **Domain separation.** Leaves carry no prefix so that size-1 batches stay
  byte-identical to single-payload evidence. A leaf preimage is JCS JSON text,
  which always starts with `{` (`0x7B`); a node preimage is 65 bytes starting
  with `0x01`. No input is both, so a node cannot be passed off as a payload
  digest without a SHA-256 collision. Verifiers always recompute the leaf from
  a payload and never accept a bare digest.
- **No duplication.** Promoting the odd node instead of duplicating it closes
  CVE-2012-2459, where two different batches share a root.
- **Independence.** A credential's path reveals only sibling hashes. Payloads
  contain random identifiers (`jti`, CRSet entry ids, disclosure salts), so the
  hashes reveal nothing about the other members of the batch.
- **What the person sees.** The authenticator shows no payload, only the
  issuer's approval screen does; this holds for single approvals too. For a
  batch, that screen MUST list every payload in the batch and their number.
  A misleading screen is amplified by the batch size, which is why the path
  bound (§5.2) defaults to 1024 payloads per tap and is raised only by a
  verifier's explicit choice.
- **Authority is per payload.** One assertion proves one decision by one
  person, but step 7 runs for each credential separately. A batch cannot give
  an approver authority they do not have for any individual member. Each
  evidence object picks its approver form on its own (§4.3 step 5), so a
  person who is a trust anchor admin in the key log and an admin of another
  organisation can
  approve trust anchor items without `approverCredential` and that
  organisation's items with it, under one assertion.
- **Approver window.** `AC.iat <= P.iat <= AC.exp` is checked per credential,
  so all payloads of a batch should share the approval time as `iat`.

### 5.4 Issuer procedure

1. Prepare every payload, fixing disclosure salts (`build_sd_jwt_payload`).
   Keep the batch within 1024 payloads unless every verifier of its
   credentials raises `maxPathLength` (§5.2).
2. Compute the challenge and paths (`build_batch` / `buildBatch`), show the
   approval screen, and request one WebAuthn assertion over the challenge.
   `build_batch` refuses a batch whose paths exceed its `max_path_length` /
   `maxPathLength` option, which defaults to the verifiers' default.
3. For each payload, build the evidence with its path
   (`build_webauthn_evidence` / `buildWebAuthnEvidence`), check it with
   `verify_evidence_for_payload`, then add it as `evidence: [E]` and sign.

## 6. Test vectors

- `tests/fixtures/evidence/evidence-vectors.json`: DID documents, the trust
  anchor key log (`keyLogs`, a map from trust anchor DID to its entries),
  credentials and instructions with their expected results, covering single
  approvals, the root and a programme membership about the trust anchor
  itself (without evidence, and approved by a trust anchor admin),
  endorsements (one with a new `credentialStatus` entry, others
  with an emptied, malformed, foreign-operator or missing one, and one
  without `approverCredential`), revocation instructions, batches of 3 and 5, a
  mixed credential and instruction batch, a batch of 1025 payloads (past the
  default path bound, and within a raised one), key log replay (keys added,
  removed by `passkey_revoked`, demoted and revoked before and after `iat`, the
  bootstrap rule, self-approval while an admin is active, a self-approved
  credential that reuses the genesis entry's `jti` and `sub`, alone and as
  an approver credential, a passkey listed only in the DID document, an expired admin, a re-bootstrap after the last
  admin revoked themself), broken logs (`prev`, `seq`, `hash`, `at`, a
  foreign credential, an unavailable log, a logged credential whose approval
  is unverifiable, missing or by a stranger, a back-dated bootstrap, a
  re-logged `jti`, a shared `credentialId`, a revocation with unverifiable
  evidence or by a non-admin, an entry before its `iat`), and negative cases
  (tampered
  payloads and signatures, wrong approvers, origins and flags, malformed
  paths), secondary `memberOf` entries (a listed programme, an unlisted one,
  the trust anchor DID listed as a programme, an organisation credential with
  programme entries), the `sub` binding of key log passkeys, and revocation
  instructions by the holder, an organisation admin, a trust anchor admin, a
  plain member, another organisation's admin and a namesake in another
  organisation, stale, future, mismatched, replayed or with a target forged
  with the signing key alone; logged admin credentials with an unlisted and a
  listed further `memberOf` entry, with at least one case
  for every failure reason in §4.4. The top-level `programmeDids` lists the
  programme DIDs every case passes. A case may carry its own `didDocuments`,
  `keyLogs`, `maxDepth` or `programmeDids`, which replace the shared
  documents, the top-level key log map, the default depth limit and the
  top-level programme DIDs for that case, and `maxPathLength`, which raises
  the path bound. An instruction case carries its
  `targetCredential`, and may carry `maxAge` and `seenNonces` (the nonces the
  caller's replay store holds; the case passes a nonce hook only when present).
  Both runtimes must return the same `ok`, `approvers`, `reason` and `depth`
  for every case.
- `tests/fixtures/evidence/merkle-vectors.json`: known answers for the tree,
  batch sizes 1 to 9.

Both files are written by `tests/fixtures/evidence/gen_evidence_vectors.py`.

## 7. Scope

Not covered here yet: presentation evidence (a passkey assertion carried in
the key binding JWT), the revocation snapshot chain, evidence for
`passkey_revoked` entries, pinning or witnessing the head of the trust
anchor key log, and retiring a signing key that something still verifies
against (§2). The changes a proposed combined design would make are listed on
the model page, under [Spec changes the combined design
implies](passkey-evidence-model.md#spec-changes-the-combined-design-implies).

Verifiers that implement only §4 ignore `merklePath` and so reject batch
evidence with `digest-mismatch`, which fails safe.
