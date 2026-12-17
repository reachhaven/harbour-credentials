# Passkey evidence: the protocol model

- **Describes:** [Passkey Evidence](passkey-evidence.md) 2.0.0, the version of the specification that the library
  implements, and a proposed combined design.
- **Models:** `keylog.qnt` (the trust anchor key log) and `chain.qnt` (evidence chains), in
  `src/typescript/harbour/models/`. Its `README.md` says how to run them and how a result is recorded.
- **Run time:** the 108 modules with a record took 95 hours of model checking together, measured with up to four jobs
  at once. The other 10 modules do not finish at their bounds within the run limit of ten hours, and a module with
  smaller bounds stands in for each.
- **State charts:** [Passkey evidence state charts](passkey-evidence-states.md), one chart per family of modules.

This page answers one question. What can an operator that holds every issuer signing key do with passkey evidence,
and what in a credential stops it? It is for maintainers of the credential library who know verifiable credentials
and passkeys. You need §4 of the [specification](passkey-evidence.md), not the model code.

## The result in short

**What is protected.** A passkey approval by the right person is the only way to seat a trust anchor admin, onboard
an organisation, approve a member or remove any of them. The operator holds every issuer signing key and runs the
log server, so its signature alone must create no authority.

**From whom.** The operator is the attacker. It signs anything, rewrites and reorders the logs it serves, and holds
every passkey its owner replaced, lost or no longer uses. Against the design it may also hold the passkey of an
insider, a current admin or member who signs whatever the operator shows them. In the key log it may also hold a
recovery share, a key that the key log names for recovery when too few admins remain. It holds fewer of
each than m, the number of trust anchor admins who must approve a critical key log entry such as a new admin seat.
See [the attacker](#the-attacker).

**The verdict.** Every guarantee of the design below is claimed only within the [bounds](#bounds) of the models and
under the [assumptions](#assumptions). Every claim names the rules that carry it, and [How each attack is
resolved](#how-each-attack-is-resolved) names the pairs of modules that differ in one of those rules.

- **2.0.0 against the operator alone.** The operator seats its own passkey as a trust anchor admin, empties the admin
  set, and serves a forked key log that a verifier accepts (§4.5, see [The operator alone rewrites the key
  log](#kl-fork)). A trust anchor admin whom the key log removed keeps their authority through an approver credential
  of the trust anchor with role `admin` (§4.3 step 7, see [A removed or revoked credential still
  approves](#ch-removed)).
- **The four limits of 2.0.0.** A limit is a weakness that the models state as a property (see [Words for
  results](#words-for-results)). A former admin, one whom the key log removed but who kept their passkey, approves
  after the removal. In the evidence chain, a retired passkey keeps approving in three ways.
- **Where these two bullets come from.** They follow from the spec text and the functions of both runtimes, which
  the "Today" line of each group cites. The models restate them as properties.
- **What the design is meant to close in the trust anchor key log.** Within the bounds, pinning, signed
  `passkey_revoked` entries and recovery keys instead of a re-bootstrap are meant to close the seat, the emptied admin
  set and the fork. Pinning means that the verifier keeps the first entry and the head it accepted last. A witness
  and the check at `at` are meant to close the limit. The witness is a party other than the operator that cosigns
  every head of the log. The check at `at` asks that the approving passkey is still active when the entry is logged,
  not only at the credential's `iat`.
- **What the design is meant to close in the evidence chain.** Within the bounds, trust anchor authority only from
  the key log is meant to close the removed admin's authority. The witness, rules (a) and (b), and the check of every
  embedded approver credential are meant to close the three limits. Rule (a) says that a witnessed successor of an
  approver credential retires it. Rule (b) says that a witnessed removal of a credential retires it. Both rules work
  only for a verifier that reads the complete witnessed credential log. A real verifier reads the retirement index of
  [Q1](#q1) instead, which is argued, not modelled.
- **Against an operator with one insider or one recovery share.** The design adds rules to both layers (see [The
  design, layer by layer](#the-design-layer-by-layer)). Before the decisions, the design admits three limits in
  the key log. Admins can lower m to what the operator holds, the operator can renew an insider's seat, and a recovery
  restores one admin instead of m.
- **The decided key log.** The [decisions](#decisions-taken) are meant to close the three limits and to leave the key
  log no state it cannot leave. m is at least 2 and at most n, a renewal needs m approvals, recovery opens while fewer
  admins than m remain and needs a threshold of its own, m admins can replace the recovery shares, and no anchored
  entry stops the log from replaying. The modules `logDecided`, `logDecidedThreeAdmins`
  and `logDecidedFourAdmins` check two, three and four admins. The table below lists every scenario the register leaves open (see [Limits the
  design admits](#limits-the-design-admits)).
- **Code.** No rule of the design has code yet. The library implements 2.0.0.

<!-- mves:begin status -->
108 of 118 modules have a record of the current model text; 10 do not finish at their bounds within the run limit (`chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll`). What the records show of each claim above (details in the [evidence tables](#evidence-tables)):

| Claim | What the records show |
| --- | --- |
| 2.0.0, key log: the operator alone seats its passkey, empties the admin set, and serves a fork | breaks in `logV200`: `operatorAloneSeatsNoAdmin`, `operatorAloneCannotEmptyAdmins`, `pinnedVerifierRejectsFork` |
| 2.0.0, evidence chain: a removed trust anchor admin keeps their authority through an approver credential | breaks in `chainV200`: `trustAnchorAuthorityNeedsActiveAdmin` |
| 2.0.0, key log limit: a former admin's passkey approves after its removal | breaks in `logV200`: `removalNotYetSeenIsWithheld` |
| 2.0.0, evidence chain limits: a retired passkey keeps approving, three ways | breaks in `chainV200`: `removedOrgAdminApprovesNothingNew`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive` |
| The design is meant to close the seat, the emptied admin set and the fork: pinning, signed `passkey_revoked` entries, recovery keys | shown for `operatorAloneSeatsNoAdmin`, `operatorAloneCannotEmptyAdmins`, `pinnedVerifierRejectsFork` |
| The design is meant to close the key log limit: the witness and the check at `at` | shown for `removalNotYetSeenIsWithheld` |
| The design is meant to close the removed trust anchor admin's authority: trust anchor authority from the key log alone | shown for `trustAnchorAuthorityNeedsActiveAdmin` |
| The design is meant to close the three chain limits: the witness, rules (a) and (b), the approver chain check | shown for `removedOrgAdminApprovesNothingNew`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive` |
| The key log limits against one insider or one recovery share | breaks in `logAll`: `loweredQuorumKeepsLogHonest`, `operatorRenewsNoSeat`, `quorumCanBeRestored` |
| The decided key log is meant to close them and never to get stuck: m of at least 2, a renewal by m, recovery below m with a threshold of its own, replaceable recovery shares, an anchored log that always replays (for the honest parties' entries; the skip of a failing entry the operator anchors is argued), and a stall that ends with the seat the honest parties gave | shown for `loweredQuorumKeepsLogHonest`, `operatorRenewsNoSeat`, `quorumCanBeRestored`, `sharesCanBeReplaced`, `witnessedLogReplays`, `stallIsBounded` |
| What the design leaves open, by the register: 4 scenarios | [S37](#s37), [S38](#s38), [S49](#s49), [S56](#s56): each says why in [Scenario by scenario](#scenario-by-scenario) |
<!-- mves:end status -->

### Decisions taken

Every question under [Decisions](#decisions) was decided on 2026-12-15. The rule behind them is that the trust anchor
key log has at least two admins and m of at least 2 (n ≥ 2, m ≥ 2, m ≤ n), and that every larger setup must work.
Each question keeps its options and their consequences, and gives the decision with its basis and cost. Six
decisions differ from the recommendation this analysis made before, and each says why: [Q1](#q1), [Q7](#q7),
[Q9](#q9), [Q10](#q10), [Q12](#q12) and [Q16](#q16). [Q13](#q13) had no recommendation. [Q26](#q26) and [Q27](#q27)
are new. The models of the decided key log are the family `logDecided` in `keylog.qnt`.

## How to read this page

Every result is **bounded**. TLC, the model checker, explores every reachable state of a module, but only for the
small number of people, clock steps, log entries, credentials and attacker moves listed under [Bounds](#bounds).
"Holds" means that no state within those bounds breaks the property. It is not a proof for every size, and no result
on this page is unbounded.

The status of a result comes only from the generated tables. Every table between `mves` markers is written by
`check.mts` from the recorded runs, and `just check-models` fails when a table no longer matches the records or a
record no longer matches the model text. The prose never states a verdict. The generated block of each group
names the pairs of modules that `plans.mts` expects to show a rule, the controls it expects to change no verdict at
these bounds, and the pairs it plans no verdict for, and gives what the records show. A claim that no run can show
names its source instead: the specification, a library function in both runtimes, a verifier test, or "argued, not modelled".

### Words for results

| Word | Meaning |
| --- | --- |
| module | The model with every constant set. A **design** module sets the constants of a design. A **control** differs from its design in one constant: one rule switched off, or one more thing in the operator's hands. A **family** is a design and its controls. The state chart page draws one chart per family. |
| guarantee | A property that must hold in every state. Its verdict is "holds" or "breaks". |
| limit | A known weakness, stated as a property and checked to break where it is open. A break shows that the attack is real. It is not a fault of the model. 2.0.0 has four limits, which the design is meant to close: `removalNotYetSeenIsWithheld`, `removedOrgAdminApprovesNothingNew`, `retiredPasskeyEndorsesNothing` and `approvalsSignedWhileActive`. Besides these, 2.0.0 does not keep several guarantees against the operator alone (see [The result in short](#the-result-in-short)). The design before the decisions (`logAll`) admits three: `loweredQuorumKeepsLogHonest`, `operatorRenewsNoSeat` and `quorumCanBeRestored`. The decided design closes them (`logDecided`). |
| observation | A situation the model must be able to reach, so that a guarantee does not hold only because nothing happens. Its verdict is "reached" or "never reached". |
| no evidence | The guarantee holds, but the module never reaches the situation the guarantee is about (see [Premises](#premises)). |
| definitional | The property restates what the verifier is given in `chain.qnt`, a rule it applies, or a rule the honest parties follow (`honestEntriesListNoFormerKey` restates `FreshPasskeys`). It breaks only where that input or rule is switched off. |
| open | No rule of the design closes it. |
| not run yet | The module has no record of the current model text. A record of an older model text counts as none. |
| not shown yet | No recorded pair of modules shows it yet. The cell names the pair that will, and which of its modules is not run yet. |
| not checked | The module does not check that property. |
| not recorded | The record holds no such number. |
| 2.0.0, design, candidate, option | The status of a rule. 2.0.0: in the spec now. Design: part of the combined design, not yet in the spec. Candidate: examined, and whether the design takes it is a decision. Option: a mechanism the smallest design leaves out. |

### Names of people and passkeys

| Name | Who |
| --- | --- |
| A1 to A4 | Trust anchor admins in `keylog.qnt`. A3 only in `logDecidedThreeAdmins`, `logDecidedThreeAdminsSharedThreshold` and `logDecidedFourAdmins`, A4 only in `logDecidedFourAdmins`. In `logAll`, its controls and the `logDecided` modules, A1 is the insider. On a chart, A1' is A1's replacement passkey, A1+ their second passkey, and A1'', A1''' the new passkeys a seat lists after those (`FreshPasskeys`). |
| R1, R2 (R in the 2.0.0 modules), R3 | Recovery shareholders. In `logAll`, its controls and the `logDecided` modules the operator holds R1. R3 is the share that replaces R1 in a `recovery_shares` entry. |
| X | The operator's passkey in `keylog.qnt`. In `chain.qnt` it is X0. |
| A, passkey A0 | The trust anchor admin in `chain.qnt`. G0 is the passkey of a second trust anchor admin, only with `TaQuorum = 2`. |
| O1, O2 | Organisations. |
| B, passkeys B0, B1, B2 | O1's admin. B0 is the first passkey, B2 the recovery passkey, B1 the replacement. |
| C, passkey C0 | A member of O1. |
| D, passkey D0 | O2's admin. |
| E, passkey E0 | O1's second admin. |
| AC | An approver credential, in the rules. |
| m, n | n is the number of trust anchor admins. m is the number of them that an entry of the security layer needs. The model names m "threshold" or "quorum". |

### Terms

- **Seat.** An admin's standing in the trust anchor key log, which the replay keeps as the admin's record. A
  credential seats or renews the admin, and the seat ends at that credential's `exp`.
- **Own entry.** A credential or `passkey_revoked` entry for an admin, approved by nothing but that admin's own
  passkeys. For an insider, the operator's passkey also counts once the insider's record lists it. An own entry
  changes the admin's passkeys. Under m-of-n an own entry needs one approval. Before the decisions a credential
  entry also renews the seat, because every credential carries a new `exp`. In the decided design an own entry keeps
  the seat's `exp`, and a renewal needs m ([Q9](#q9)).
- **`at`.** The time a key log entry was logged. With a witness, it is the time the witness cosigned the entry.
  "The check at `at`" asks that the approving passkey is active at `at` as well as at the credential's `iat`.
- **Insider.** A current admin or member whose passkey signs whatever the operator shows it. A **former admin** was
  removed but kept their passkey.
- **Above the compromise.** Every m the admins have chosen so far exceeds both the number of insiders and the number
  of recovery shares the operator holds. The model calls this condition `quorumExceedsCompromise`. Once the admins
  lower m to what the operator holds, the condition is false for good, even if they raise m again.
- **Revocation instruction.** A signed `haven:RevokeCredential` (§3). In the design every removal is a revocation
  instruction that the witness logs.
- **Witness statement.** What the witness gives with each credential and each instruction: its position in the
  witnessed log and its witnessed time. In the decided design it is the anchoring position on the witness chain, which
  the author gets before signing and puts in `evidence` ([Q6](#q6)).

## What is protected, and from whom

This section says what the design must keep true, who attacks it, and what the results take as given. Every result
on this page holds only under these assumptions.

### What is protected

- **The trust anchor key log** (§4.5) decides who is a trust anchor admin at each instant. A verifier must accept
  only the seats, removals and changes of m that the admins approved with their passkeys.
- **The evidence chain** (§4.3) leads from a credential through approver credentials up to a passkey of the key log.
  A credential must verify only when a passkey that spoke for the right role approved each level.
- **Removals.** Once an admin, a member or an organisation is removed, their passkey must approve nothing new.

### The parties

- **The operator** runs the service. It holds every issuer signing key and serves the trust anchor key log and the
  CRSet. The model treats it as the attacker. It signs anything, recomputes any hash, drops or reorders log entries,
  and serves different data to different verifiers. It cannot make a passkey assertion for a passkey it does not
  hold.
- **The issuer** is the same signing keys, used honestly. The issuer has three duties. It checks the status of every
  approver credential before it signs (`issuerChecksApproverStatus`, §4.3 "Before signing"). It allocates a fresh
  CRSet entry (`issuerAllocatesFreshEntry`, §4.3 step 7). It stamps `iat` with the current time when it prepares a credential
  (`issuerStampsNow`, §4.5). These duties are explicit steps of the honest actions in `chain.qnt`. The operator's
  actions are the same signatures without them.
- **Trust anchor admins** hold passkeys that the trust anchor key log lists. **Recovery shareholders** hold recovery
  keys that the first log entry names.
- **Organisation admins and members** hold passkeys that their credentials list.
- **Insiders** are current admins or members whose passkey signs whatever the operator shows it. An insider may be
  misled by the approval screen or by a batch, robbed, or disloyal (S36, S37, S49 to S51, S53, S54). The model does
  not tell these apart, because a log entry or a credential does not either.
- **The verifier** checks a credential. In `keylog.qnt` it keeps the head it last accepted (pinning) and fetches
  when it chooses, so its head can be stale. In `chain.qnt` a *current* verifier holds the honest heads of every log
  as of now, the best case. A *fresh* verifier holds nothing, the worst case.
- **The witness** is part of the design, and a switch of the models. It is a party other than the operator, such as
  a transparency-log witness in the style of C2SP tlog-witness. It cosigns a head only as a consistent extension of
  the last head it cosigned, and only at the time the head is shown to it. An RFC 3161 time-stamping authority gives
  the time, but not that check ([Q7](#q7)). In the design the witness also logs every credential and every
  revocation instruction the issuer signs, in order, and a verifier accepts a credential only with proof that the
  witness logged it.

### The attacker

The analysis gives the operator more in three steps. Each step is a set of modules, listed module by module under
[Bounds](#bounds).

1. **The operator alone.** It holds every signing key and the log server. In the key log it also holds former
   admins' passkeys. It holds no insider's passkey and no recovery share. In the modules whose names start with
   `logV200`, `logDesign` and `logCombined`, its own entries are seats of its passkey, unsigned `passkey_revoked`
   entries, drops and forks, and a former admin's passkey signs seats only. In `logV200AllAttacks` and the `logReplay*` modules it also logs an entry a second time. In
   `logV200AllAttacks` it also makes former and replaced passkeys sign any entry. In every chain module it signs
   credentials without the issuer's duties and uses every passkey whose holder no longer speaks for their role
   (`usable` in `chain.qnt`).
2. **The operator with insiders below m.** In `logAll`, its controls and the `logDecided` modules, the operator also
   holds insider A1's passkeys and recovery share R1, with m = 2. It makes every passkey and share it holds sign any
   entry (`ColludersSignAnything`), holds the passkeys their owners replaced (`RotatedOutKeys`) and logs entries
   again (`Relogging`). In the chain, the `chainInsider*` modules make one passkey at a time an insider: O1's admin
   (`chainInsiderOrgAdmin`), member C (`chainInsiderMember`), trust anchor admin A (`chainInsiderTrustAnchor`,
   `chainInsiderTrustAnchorQuorum`) or O2's admin (`chainInsiderOtherOrganisation`).
3. **The operator with m insiders or m shares.** `logAllTwoInsiders` gives it A1 and A2, `logAllTwoShares` R1 and R2,
   and `logAllQuorum1` sets m = 1, so one insider is a quorum. These modules are beyond the assumption below, and
   they show what the operator then does (see [Limits the design admits](#limits-the-design-admits)).

### Assumptions

- Passkeys and signatures are unforgeable, and hashes are collision-free. The model treats cryptography as given.
- **The operator stays above the compromise.** m-of-n protects only while every m the admins choose exceeds both the
  insiders and the recovery shares the operator holds. Most key log guarantees are stated under this condition (see
  [Guarantees](#guarantees)), and `unchangedQuorumKeepsLogHonest` is stated without it.
- **Fewer than m admins are misled at once.** The operator renders the approval screen (§5.3, §5.4). Both verifiers
  accept the evidence of a key log entry through a batch path: `_verify_logged_assertion` in
  `src/python/harbour/evidence.py` passes the entry's `merklePath` to `_challenge`, and `verifyLoggedAssertion` in
  `src/typescript/harbour/evidence.ts` passes it to `challengeFor`. A screen or a batch that misleads is a common
  cause for every admin who approves through it, and it defeats this assumption (S56, [Q15](#q15), [Q16](#q16)).
- **No key log entry is dated after now.** The operator picks an entry's `at`, but never later than the current time
  (`operatorMayStamp` in `keylog.qnt`). Both verifiers enforce this: a log with an entry more than 60 seconds after
  the verification time fails with `key-log-invalid` (§4.5 chain check 1). Without the check, a self-approval dated
  after every active admin lapses passes the bootstrap rule while those admins are still active.
- The witness does not collude with the operator. One witness stands for a witness quorum.
- **Honest writes reach the witness.** The model has no move that delays or drops an honest key log entry,
  credential or revocation instruction before the witness logs it. Every "closes" on this page holds only under this
  assumption. Censoring an honest removal is a safety failure, not a delay, and it reopens S18, S19, S23 and S26
  ([Q5](#q5)).
- **The verifier reads the complete witnessed credential log.** The chain results for rules (a), (b) and (c) hold
  only for such a verifier. A real verifier receives the presented credentials and their inclusion proofs, and an
  inclusion proof cannot show that no successor or removal of an approver credential was logged before an approval
  ([Q1](#q1)).
- **Witness freshness across logs.** The model gives every verifier the latest cosigned head of every log at once.
  Within one log the witnessed order decides, so the age of the head does not matter. Across logs it does. A
  credential's approval is checked against the trust anchor key log (S23, S27), and with the CRSet option against
  the CRSet (S21). A verifier that accepts a key log or CRSet head δ old does not see a removal or revocation from
  the last δ.
- **A passkey lost to the operator speaks for its holder until the holder's successor credential is witnessed.** In
  the model the operator uses a lost passkey only once it no longer speaks for its holder. Between the loss and the
  rotation nothing tells a verifier that the passkey is in the wrong hands ([Q4](#q4)).
- In the design (`Pinning`), the verifier is configured with the first key log entry out of band. 2.0.0 has no such
  configuration: `replay_trust_anchor_key_log` and `replayTrustAnchorKeyLog` take no first entry and no head.

## The design, layer by layer

This section lists every rule of the design as it stood before the [decisions](#decisions) of 2026-12-15. The
decisions add rules and change some below: see the decisions and [Changes the decisions
add](#changes-the-decisions-add). Each rule says what 2.0.0 does today, with the spec section and the
functions in both runtimes, then what the design changes, then the constant that switches the rule in the model. The
two are never in one sentence. Today is what the code does, and the design is a proposed spec change. Where a rule
reverses a decision written in the 2.0.0 spec, in a commit or on this page as committed in cf34e9c, it links that
decision.

The design has two layers, after the `DIDMultisigController` of ASCS-eV/on-chain-ssi:

- **Speed layer.** One passkey suffices for routine approvals. A trust anchor admin onboards an organisation, an
  organisation admin approves a member, and a holder endorses their own replacement passkey. The decisions make
  onboarding an organisation need m trust anchor admins ([Q10](#q10)).
- **Security layer.** m of n trust anchor admins approve the critical changes: the genesis entry of the key log,
  seating and removing a trust anchor admin, changing m, and recovery. Recovery after every admin key is gone needs m
  of n recovery shareholders. The decisions open recovery while fewer admins than m remain, under a threshold of its
  own ([Q11](#q11), [Q14](#q14)). A key log entry then carries a list of evidence objects with a threshold.

on-chain-ssi gets ordering and witnessing from its chain. This design is off-chain. The operator orders the log, so
the witness stays a separate switch of the model. The decisions anchor the key log on the Base chain ([Q7](#q7)).

### The trust anchor key log

The 2.0.0 replay is `replay_trust_anchor_key_log` in `src/python/harbour/evidence.py` and `replayTrustAnchorKeyLog`
in `src/typescript/harbour/evidence.ts`. Its view at an instant is `TrustAnchorKeys.keys_at` and
`TrustAnchorKeys.keysAt` in the same files.

- **m-of-n for the security layer.**
  - *Today.* A credential entry carries exactly one evidence object, by one admin active at its `iat` (§4.5 chain
    check 2). A `revocation` entry carries one, by an admin active at `instruction.issuedAt` (chain check 3). Both
    replays enforce this.
  - *The design.* The genesis entry seats the n founding admins, carries m of their approvals, and names the
    recovery shareholders and m. Seating, demoting and revoking an admin, changing m and recovery need m approvals.
    A credential entry approved by nothing but its holder's own passkeys needs one. The decisions keep its seat's
    `exp`, so a renewal needs m ([Q9](#q9)).
  - *Model.* `MultiSig`, `Quorum`, `QuorumAdminChanges`.
- **The quorum counts admins, not passkeys.**
  - *Today.* The replay binds every `credentialId` to the `sub` of the credential that lists it, and a
    `credentialId` belongs to one `sub` across the log (§4.5 chain check 2). Both replays refuse a `credentialId`
    under a second `sub`. With one approval per entry there is nothing to count.
  - *The design.* The threshold counts distinct `sub`, so one admin's two passkeys are one approval.
  - *Model.* `QuorumByPerson`. This reverses the quorum of m distinct passkeys that this page proposed as committed in
    cf34e9c: [Q21](#q21).
- **A `passkey_revoked` entry carries an approval, and removing another admin's passkey needs m.**
  - *Today.* A `passkey_revoked` entry carries no evidence. It is the operator's assertion, and authenticating it is
    open (§4.5 chain check 3, §7). Both replays apply it without a check.
  - *The design.* The entry carries evidence. Its owner removes their own passkey alone. Another admin's passkey
    needs m admins.
  - *Model.* `SignedPkRevoked`, `PkRevNeedsQuorum`. The second part reverses the rule that this page proposed as
    committed in cf34e9c, evidence by the owner or by one active admin: [Q22](#q22).
- **Only an active passkey approves a `passkey_revoked` entry**, its own removal included.
  - *Today.* The entry carries no evidence (above).
  - *The design.* The owner's evidence is checked against `keysAt`, like every approval.
  - *Model.* `RemovalByActiveKey`. Part of [Q22](#q22).
- **Self-approval only in the first entry. Later, recovery keys seat an admin.**
  - *Today.* A credential entry may approve itself whenever the state before it has no active key at its `iat` and
    none at its `at` (§4.5 chain check 2). The bootstrap rule of §4.3 step 5.1 admits "the first trust anchor admin
    and a re-bootstrap after every admin key was lost". `_verify_logged_assertion` accepts such an entry through
    `_own_passkey`, and `verifyLoggedAssertion` through `ownPasskey`.
  - *The design.* Only the genesis entry approves itself. Later, while no admin passkey is active, only m recovery
    shareholders seat an admin, and a recovery entry seats one. The decisions open recovery while fewer admins than
    m remain, under a threshold of its own ([Q11](#q11), [Q14](#q14)).
  - *Model.* `Bootstrap = "Recovery"`. This reverses the re-bootstrap 2.0.0 allows: [Q20](#q20).
- **No entry is logged twice.**
  - *Today.* A credential `jti` is logged once (§4.5 chain check 2). Both replays refuse a `jti` logged before.
  - *The design.* The replay also refuses an entry whose signed content an earlier entry carries. Instructions,
    signed `passkey_revoked` entries and changes of m carry a `nonce` for this, as an instruction does in §3.
  - *Model.* `LoggedOnce = "All"`.
- **A `revocation` removes the admin the revoked credential was logged for.**
  - *Today.* The replay removes the record whose current `jti` equals `instruction.credential` (§4.5 "Replay"). Both
    `keys_at` and `keysAt` delete the admins whose record has that `jti`.
  - *The design.* The replay removes the record of the `sub` whose credential had that `jti`, whichever credential
    they hold now.
  - *Model.* `RevokeRemovesHolder`. This reverses the rule of 2.0.0 §4.5, which commits e1bfe70 and 84b0bc7 kept in
    the model: [Q18](#q18).
- **The witness, and the check at `at`.**
  - *Today.* The approval of a credential entry is checked against `keysAt(iat)` of the entries before it, and `iat`
    must not exceed `at` (§4.5 chain check 2). Both replays check `iat` against `at`, and check the approval through
    `_verify_logged_assertion` and `verifyLoggedAssertion`. No party other than the operator fixes `at`, and §7
    lists witnessing the head as not covered.
  - *The design.* A witness cosigns every head, only as an extension of the head it cosigned before, and at the time
    it is shown. The verifier takes each entry's `at` from the witness, requires the approving passkey in
    `keysAt(at)` as well as in `keysAt(iat)`, and accepts only the head the witness cosigned last.
    The decisions make the Base chain the witness ([Q7](#q7)).
  - *Model.* `Witness`, `CheckAtLogTime`.
- **Pinning.**
  - *Today.* Every entry carries `prev` and `hash`, and the replay recomputes the chain (§4.5 chain check 1). The
    verifier keeps no head of its own, and §7 lists pinning as not covered.
  - *The design.* The verifier is configured with the first entry and accepts only a log that extends the head it
    accepted before.
  - *Model.* `Pinning`. The model has no check of the configured first entry of its own: the pinned head and the
    witness's log stand in for it. Without both, a verifier accepts a log whose first entry is the operator's own
    self-approved seat (`logCombinedMinimal` against `logCombinedMinimalNoPinning`, where
    `operatorAloneSeatsNoAdmin` and `pinnedVerifierRejectsFork` break and `aForkIsDetected` is never reached).

### The evidence chain

The 2.0.0 chain check is `verify_evidence_chain` with `_verify_payload_chain` in `src/python/harbour/evidence.py`,
and `verifyEvidenceChain` with `verifyPayloadChain` in `src/typescript/harbour/evidence.ts`.

- **The witness logs every credential and every revocation instruction**, in order, and timestamps each.
  - *Today.* Nothing logs a credential or an instruction outside the trust anchor key log.
  - *The design.* A credential and an instruction carry a witness statement: their position in the witnessed log and
    their witnessed time. The verifier checks an approval at that time as well as at `iat`. Where the statement
    travels is open ([Q6](#q6)).
  - *Model.* `Witness`.
- **Rule (a): a witnessed successor retires its predecessor.**
  - *Today.* A verifier accepts an approver credential `AC` inside its window, `AC.iat <= P.iat <= AC.exp`, and
    deliberately does not check its revocation status (§4.3 step 5.2). `_verify_assertion` and `verifyAssertion`
    check that `AC` is a member credential, that `P.iat` lies in its window and that `AC` lists the approving
    passkey, and they check no status. A successor of `AC` retires nothing.
  - *The design.* A verifier rejects an approval or endorsement through `AC` that the witness logged after a
    successor of `AC`. A successor counts only when its own chain verifies, so a successor the operator logs
    without a valid endorsement retires nothing.
  - *Model.* `SuccessorRetires`, `SuccessorMustVerify`. With rule (b), this reverses part of the choice that 2.0.0
    made deliberately in §4.3 step 5.2: [Q23](#q23). Without rule (a), B's lost passkey B0 still speaks after B
    rotates to the recovery passkey: the operator has B0 approve a credential of B for the operator's passkey and
    sign a revocation of B's credential that counts (`chainRotation` against `chainRotationNoRuleA`).
- **Rule (b): a witnessed removal retires the removed credential.**
  - *Today.* As for rule (a), a later revocation of `AC` does not undo what it approves inside its window (§4.3 step
    5.2). 2.0.0 defines the revocation instruction `haven:RevokeCredential` (§3) and how to verify it (§4.3 "For an
    instruction", `verify_instruction_evidence` and `verifyInstructionEvidence`). A chain check does not consult it.
  - *The design.* Every removal is a revocation instruction that the witness logs. A trust anchor admin removes an
    organisation admin, an admin revokes a member, and a holder revokes their own credential, each with such an
    instruction. A verifier rejects an approval, endorsement or instruction through `AC` that the witness logged
    after a revocation instruction for `AC`. This holds for every credential that such an instruction names, member
    credentials included. An instruction is checked at its own witnessed position, so a removal logged later does not
    void it.
  - *Model.* `WitnessedRemovals`. With rule (a), this reverses part of the choice that 2.0.0 made deliberately in
    §4.3 step 5.2: [Q23](#q23). That every removal is a signed revocation instruction is not a rule of the models.
    The register `rules.mts` gives it as a feature of the modelled world, `SignedRemovals`, which the chain modules
    with a state chart assume. No module shows what happens without it, since no two modules differ in it alone. The
    spec change for rule (b) must therefore require it. Without it the modelled world is smaller, not weaker: a
    removal is then an unsigned event that only the honest side makes, the operator logs no instruction and no holder
    revokes, so every attack through an instruction disappears with it. What guards against an instruction the
    operator logs is the next rule.
- **A logged removal counts only when the verifier accepts it.**
  - *Today.* The instruction check verifies the target `C` as a credential (`instruction-target-invalid`). It
    requires `C.jti` and one of its status entries to be the ones the instruction names
    (`instruction-target-mismatch`). It requires a signer who is a trust anchor admin, an admin of `C.iss` or the
    holder (`approver-not-authorised`). These are §4.3 "For an instruction", steps 4 and 6. `verify_instruction_evidence` with `_check_instruction_authority`, and
    `verifyInstructionEvidence` with `checkInstructionAuthority`, do this. Model: `InstructionRules = "Full"`.
  - *The design.* Rules (b) and (c) count a logged instruction only when it passes these checks at its own witnessed
    position.
  - *Model.* `RemovalMustVerify`. Without it, an unsigned removal of B that the operator logs counts and retires B,
    so the member credential the issuer signed on B0's approval no longer verifies (`chainRemovals` against
    `chainRemovalsJunkCounted`, where `removalsCountExactlyWhenAuthorised`, `issuerSignedCredentialsVerify` and
    `everyIssuerCheckedCredentialVerifies` break).
- **Rule (c): a witnessed offboarding retires the organisation's approver credentials.**
  - *Today.* Nothing. A verifier of a member chain never sees the organisation credential.
  - *The design.* A verifier rejects an approval through an approver credential of organisation O that the witness
    logged after a revocation of O's organisation credential. The logged removal records the kind and the subject of
    its target. Which fields carry them is open ([Q8](#q8)).
  - *Model.* `OrgRemovalRetires`. Without it, after A0 revokes O1's organisation credential, the operator has the
    former admin B0 approve a new admin credential of O1 for B with the operator's passkey (`chainOffboarding`
    against `chainOffboardingNoRuleC`).
- **The witness order decides, not the timestamps.**
  - *Today.* A trust anchor approval is checked by time. The passkey must be in `keysAt(P.iat)` (§4.3 step 5.1).
  - *The design.* The witness statement of a credential or an instruction names the key log head the witness had
    cosigned when it logged it. The verifier looks the approving passkey up in the key log up to that head.
  - *Model.* `WitnessOrder = "Witness"`. Both readings of a timestamp tie break (see
    [A removed or revoked credential still approves](#ch-removed)): `chainRemovals` against
    `chainRemovalsByTimestamp` and against `chainRemovalsByTimestampInclusive`.
- **Trust anchor authority comes only from the key log.**
  - *Today.* "Trust anchor admin" means step 5.1, or an `AC` whose organisation is the trust anchor and whose role is
    `admin` (§4.3 step 7). `_is_ta_admin` and `isTaAdmin` accept both.
  - *The design.* "Trust anchor admin" means step 5.1 only.
  - *Model.* `TaViaCredential = false`. This reverses the definition 2.0.0 records: [Q19](#q19). The pair is
    `chainRemovals` against `chainRemovalsTaViaCredential`.
- **The verifier verifies the chain of every embedded approver credential.** The design keeps this 2.0.0 rule.
  - *Today.* Step 8 repeats from step 1 with `AC` at depth + 1, up to a passkey of the key log (§4.3 step 8).
    `_verify_payload_chain` and `verifyPayloadChain` call themselves with the approver credential.
  - *Model.* `VerifyApproverChain`.

Rules (a) and (b) take the retirement of a passkey out of the operator's hands. It follows from the order of the
witnessed log, not from a CRSet publish the operator schedules. Both rules need the verifier to know that no
successor or removal of `AC` precedes the approval in the witnessed log. The model gives the verifier the complete
witnessed credential log. How a verifier gets that in practice is [Q1](#q1).

### Options the design leaves out

The register (`rules.mts`) gives these the kind `option`. The smallest design does not need them, and no module with
an insider or with signed removals switches them on.

- **CRSet check of approver credentials** (`Crset`).
  - *Today.* The verifier deliberately does not check the revocation status of `AC` (§4.3 step 5.2). The issuer
    checks it before signing (§4.3 "Before signing"). That is the issuer's duty, and no library function checks
    status.
  - *The option.* The verifier checks that `AC` was not revoked in the CRSet at the anchor time. The CRSet is built
    as the main consumer builds it: one revocation set per tenant, signed by the operator and published on a
    cadence, so a revocation takes effect at the next publish. The operator runs the issuer, so it decides when a
    snapshot is published, and it can delay or skip one. "Was a credential revoked at time t" is answered from the
    history. A cascade answers only for entries it was built with, so it cannot prove that an entry did not exist
    yet. Removing an admin revokes their credential in the CRSet.
  - *Why the design leaves it out.* The operator decides when to publish, so the CRSet does not retire a passkey on
    time (see [A retired passkey approves in the evidence chain](#a-retired-passkey-approves-in-the-evidence-chain)).
    It keeps its use for consumers that check revocation status.
- **CRSet pinning** (`CrsetPinning`). Each snapshot names the previous one's hash (`prev`), and the history is served by
  version. A verifier pins the head it accepted, walks gaps, and fails closed on a broken link, a lower version, or a
  different snapshot at a known version. With a witness, the witness cosigns the heads of the CRSet as well as those of
  the key logs. In the model it matters only for a current verifier without the witness: there it keeps a published
  revocation honoured (`chainCombinedCrset` against `chainCombinedCrsetNoPinning`). No scenario of the catalogue needs
  it: S21 needs a fresh verifier, and the witness closes it (see [A split view of the
  CRSet](#a-split-view-of-the-crset)).
- **Organisation key logs** (`OrgLogs`, issue reachhaven/harbour-credentials#20). An organisation admin's authority
  comes from a key log of the organisation, with the rules of the trust anchor key log, instead of from the attached
  approver credential. A per-organisation log was one answer to [Q1](#q1), which took a retirement index on the
  witness chain instead.

What each option is for, from the pairs of modules that differ in it alone:

<!-- mves:begin options -->
| Option | What carries it in the credential model | Status | Scenarios it closes | Without it these break | Shown by |
| --- | --- | --- | --- | --- | --- |
| <a id="rule-chain-OrgLogs"></a>Organisation admins approve only through a key log of their organisation (`chain` `OrgLogs`) | Issue #20: a key log per organisation with the rules of the trust anchor key log. | option | [S26](#s26) | `removedOrgAdminApprovesNothingNew` | `chainDesignOrgLogs` against `chainDesign`<br>`chainCombinedOrgLogs` against `chainCombinedMinimal` |
| <a id="rule-chain-Crset"></a>The verifier checks that the approver credential was not revoked in the CRSet at the anchor time (`chain` `Crset`) | `credentialStatus` of the approver credential and the published CRSet snapshots. | option | not shown yet | not shown yet | no pair of modules is planned to break a property without it |
| <a id="rule-chain-CrsetPinning"></a>The verifier pins the CRSet head it accepted and walks the `prev` links (`chain` `CrsetPinning`) | `prev` and version of every CRSet snapshot, and the head the verifier keeps. | option | not shown yet | also breaks in the pair, not credited to it: `publishedRevocationIsHonoured` | `chainCombinedCrset` against `chainCombinedCrsetNoPinning` |
<!-- mves:end options -->

**Guidance, not a rule.** Two admins per organisation are recommended, each with two passkeys in independent
storage. 2.0.0 already allows this: `authenticators` is a list (§2), and the second passkey endorses a replacement
through the existing endorsement path (S10). The trust anchor stays an organisation's last-resort recovery, since it
may seat an organisation's admins (§4.3 step 7, [Q3](#q3)).

### Candidates

These were examined as candidates. The decisions of 2026-12-15 take all four ([Q9](#q9), [Q10](#q10), [Q14](#q14),
[Q15](#q15)).

- **Two trust anchor admins approve every organisation credential and every organisation admin seat.** Model:
  `TaQuorum = 2`. See [Q10](#q10).
- **A credential that ends later than its holder's seat needs m approvals**, the holder's own renewal included.
  Model: `RenewalNeedsQuorum`. See [Q9](#q9).
- **Recovery opens while fewer admins than m have an active passkey**, not only once none has. Model:
  `RecoveryBelowQuorum`. See [Q14](#q14).
- **Key log entries are not approved through a batch path.** Not modelled. See [Q15](#q15).

### The smallest design

Within the bounds, under every [assumption](#assumptions), and given a verifier that reads the complete witnessed
credential log, these rules are meant to close every limit of 2.0.0 against the operator alone. Every module named
here also has pinning, signed `passkey_revoked` entries and recovery keys, the rules meant to keep the 2.0.0
guarantees against the operator alone (see [The operator alone rewrites the key log](#kl-fork)).

- For the trust anchor key log, **the witness with the check at `at`**. The pairs are `logCombinedWitness` against
  `logCombinedMinimal`, which differs from it in `Witness` alone, and against `logCombinedWitnessNoAtCheck`, which
  differs in `CheckAtLogTime` alone.
- For the evidence chain, **the witness logging every credential and revocation instruction, rules (a) and (b),
  rule (a) counting only verified successors, and the verifier verifying every embedded approver credential's
  chain**. The pairs are `chainCombinedRules` against the controls `chainCombinedRulesNoWitness`,
  `chainCombinedSuccessorRule`, `chainCombinedRemovalRuleOnly` and `chainCombinedJunkSuccessor`. Each of rules (a)
  and (b) has no shown effect on its own at these bounds: `chainCombinedRemovalRuleOnly` and
  `chainCombinedSuccessorRule` against `chainCombinedWitness`, which has neither, break the same properties, because
  the attack keeps a second path that only the other rule closes. `chainCombinedRulesInstructions` is the same
  design with revocation instructions and member rotation on, and it has no controls. The pair for the approver
  chain check is `chainCombinedFresh` against `chainCombinedFreshUnverifiedApprover`, which differ in that check
  alone.

`logCombinedWitness` and `chainCombinedRules` have no m-of-n and no CRSet. m-of-n narrows what a single stolen or
former passkey can do without a witness, but only while m stays above the number of colluding former admins. Pinning
has no shown effect in the model with the witness at these bounds. `logCombinedWitnessNoPinning` differs from
`logCombinedWitness` in `Pinning` alone, and `plans.mts` expects neither to break a property. Approval freshness,
binding an approval to a recent challenge from the issuer, is left out too. A challenge proves at most that the
approval was made after the challenge was issued. The operator issues the challenges, so it can hand a retired
passkey an old one. Every open attack dates a late approval early. Closing it needs proof that the approval existed
before the passkey was retired, from a party other than the operator, and the witness gives that.

Against an operator with an insider below m the design adds rules, and the assumption grows. The operator holds
fewer insiders and fewer recovery shares than any m the admins choose.

- The key log adds m-of-n by admin for the security layer, m approvals for a `passkey_revoked` entry of another
  admin's passkey, approvals by active passkeys only, every entry logged once, and revocation by holder.
- The evidence chain adds rule (b) for every credential, a logged removal that counts only when the verifier
  accepts it, rule (c), the witness's order instead of timestamps, and trust anchor authority only through the key
  log. The models assume that every removal is a signed revocation instruction that the witness logs (see rule (b)
  under [The evidence chain](#the-evidence-chain)).

m-of-n matters then, because with m = 1 a single insider is a quorum (`logAllQuorum1`). Pinning and signed
`passkey_revoked` entries have no shown effect in the model against the operator with an insider at these bounds.
`plans.mts` expects their controls `logAllNoPinning` and `logAllUnsignedPkRev` to break only the three limits, which
`logAll` breaks too. The reasons follow. Without pinning, a verifier still accepts only the log the witness cosigns,
and that log only grows. With unsigned `passkey_revoked` entries such an entry counts as one approver. With m
approvals needed for another admin's passkey, it passes only once m is 1, which only the limit
`loweredQuorumKeepsLogHonest` covers. Each of the two rules has a pair where the other rules are off. `logV200` and
`logV200Pinned` differ in pinning alone (`pinnedVerifierRejectsFork`), and so do `logCombinedMinimal` and
`logCombinedMinimalNoPinning`, where a verifier without the first entry accepts the operator's own log that starts
with its own seat (`operatorAloneSeatsNoAdmin`). `logV200Pinned` and `logV200PinnedSignedRemovals` differ in
signed `passkey_revoked` entries alone (`operatorAloneCannotEmptyAdmins`).

### Rule by rule

Every rule of the design is a constant of the models. For every rule, the check looks for two modules that differ in
that rule alone, and for the properties that hold with the rule and break without it. The table below is generated
from those pairs, and so is [Scenario by scenario](#scenario-by-scenario). A rule that no recorded pair shows yet
says "not shown yet" and names the pairs that will show it. Its "Status" column uses the words 2.0.0, design and
candidate. An attack is credited only to the rules its group names, and a limit to none.

The rules of the trust anchor key log:

<!-- mves:begin rules-keylog -->
| Rule | What carries it in the credential model | Status | Scenarios it closes | Without it these break | Shown by |
| --- | --- | --- | --- | --- | --- |
| <a id="rule-keylog-Bootstrap"></a>Self-approval only in the first entry. Later, with no admin passkey active, only the recovery keys the first entry names seat an admin (`keylog` `Bootstrap`) | §4.5 chain check 2. The first key log entry names the recovery keys, and a verifier is configured with that entry. 2.0.0 accepts a self-approval whenever no admin key is active. | design | [S15](#s15), [S16](#s16) | `operatorAloneSeatsNoAdmin`, `operatorSeatsNoAdmin`, `operatorRemovesNoAdmin`<br>also breaks in the pair, not credited to it: `acceptedLogIsHonest`, `acceptedStateIsHonest`, `removedAdminApprovesNothingNew`, `unchangedQuorumKeepsLogHonest` | `logDesignNoAtCheck` against `logV200PinnedSignedRemovals`<br>`logAll` against `logAllBootstrapWhileEmpty` |
| <a id="rule-keylog-SignedPkRevoked"></a>A `passkey_revoked` entry carries a passkey approval (`keylog` `SignedPkRevoked`) | §4.5 chain check 3: an `evidence` object in the `passkey_revoked` material, verified like the evidence of a `revocation` entry. 2.0.0 has none (§7). | design | [S16](#s16) | `operatorAloneCannotEmptyAdmins` | `logV200PinnedSignedRemovals` against `logV200Pinned` |
| <a id="rule-keylog-CheckAtLogTime"></a>The approving passkey is active at the entry's `at`, not only at the credential's `iat` (`keylog` `CheckAtLogTime`) | §4.5 chain check 2: `E.credentialId` is in `keysAt(iat)` and in `keysAt(at)`. With a witness, `at` is the time the witness cosigned the entry. | design | [S18](#s18), [S19](#s19), [S23](#s23), [S35](#s35) | `removedAdminApprovesNothingNew`, `removalNotYetSeenIsWithheld`, `replacedPasskeyApprovesNothing`<br>also breaks in the pair, not credited to it: `acceptedLogIsHonest`, `acceptedStateIsHonest`, `operatorSeatsNoAdmin`, `operatorRemovesNoAdmin`, `operatorChangesNoThreshold`, `recoverySharesBelowQuorumSeatNobody`, `belowQuorumApprovesOnlyOwnChanges`, `unchangedQuorumKeepsLogHonest` | `logDesignRecovery` against `logDesignNoAtCheck`<br>`logCombinedWitness` against `logCombinedWitnessNoAtCheck`<br>`logCombinedFull` against `logCombinedFullNoAtCheck`<br>`logAll` against `logAllNoAtCheck` |
| <a id="rule-keylog-Pinning"></a>A verifier accepts only a log that starts with the first entry it is configured with and extends the head it accepted before (`keylog` `Pinning`) | The `prev` and `hash` of every entry (§4.5 chain check 1) and two hashes the verifier keeps: the first entry's and the latest head's (§7 names this as future work). | design | [S15](#s15), [S20](#s20) | `pinnedVerifierRejectsFork`, `operatorAloneSeatsNoAdmin` | `logV200Pinned` against `logV200`<br>`logCombinedMinimal` against `logCombinedMinimalNoPinning` |
| <a id="rule-keylog-MultiSig"></a>A key log entry carries a list of evidence objects, and the first entry seats every founder (`keylog` `MultiSig`) | §4.1: `evidence` of a logged credential holds one object per approver. §4.5: the first entry names the founders, m and the recovery keys. | design | [S36](#s36) | `unchangedQuorumKeepsLogHonest`<br>also breaks in the pair, not credited to it: `removedAdminApprovesNothingNew` | `logAll` against `logAllQuorum1` |
| <a id="rule-keylog-Quorum"></a>m = 2 admins approve an entry of the security layer (`keylog` `Quorum`) | m stands in the first entry and in every entry that changes it. The replay counts the evidence objects of an entry against the m in force. | design | [S36](#s36) | `unchangedQuorumKeepsLogHonest`<br>also breaks in the pair, not credited to it: `removedAdminApprovesNothingNew` | `logAll` against `logAllQuorum1` |
| <a id="rule-keylog-QuorumAdminChanges"></a>Seating, demoting and revoking a trust anchor admin needs m approvals (`keylog` `QuorumAdminChanges`) | §4.5 chain checks 2 and 3 count m evidence objects on a `credential` entry that seats or demotes and on a `revocation` entry. A credential approved by its holder's own passkeys alone needs no other approval. It changes the holder's passkeys and, since every credential carries a new `exp`, may renew the seat too; with `RenewalNeedsQuorum` (Q9) it keeps the seat's `exp`, and a renewal needs m. | design | [S36](#s36), [S58](#s58) | `acceptedLogIsHonest`, `acceptedStateIsHonest`, `operatorChangesNoThreshold`, `recoverySharesBelowQuorumSeatNobody`, `unchangedQuorumKeepsLogHonest`<br>also breaks in the pair, not credited to it: `operatorSeatsNoAdmin`, `operatorRemovesNoAdmin`, `replacedPasskeyApprovesNothing`, `belowQuorumApprovesOnlyOwnChanges`, `removedAdminApprovesNothingNew` | `logAll` against `logAllQuorumSecurityLayerOnly` |
| <a id="rule-keylog-Witness"></a>A witness cosigns every head of the key log, only as an extension of the head it cosigned before and at the time it is shown (`keylog` `Witness`) | A cosigned checkpoint of the key log, from a party other than the operator that checks every head extends the one it cosigned before, in the style of a C2SP tlog-witness. An RFC 3161 timestamp over the head `hash` gives the time but not that check. The verifier takes every `at` from it and accepts only the head cosigned last (§7 names this as future work). | design | [S15](#s15), [S18](#s18), [S19](#s19), [S20](#s20), [S23](#s23), [S35](#s35) | `removalNotYetSeenIsWithheld`, `operatorAloneSeatsNoAdmin`, `pinnedVerifierRejectsFork`, `acceptedLogDropsNothing`, `acceptedLogIsComplete`, `operatorSeatsNoAdmin`, `replacedPasskeyApprovesNothing`<br>also breaks in the pair, not credited to it: `acceptedLogIsHonest`, `acceptedStateIsHonest`, `operatorRemovesNoAdmin`, `operatorChangesNoThreshold`, `recoverySharesBelowQuorumSeatNobody`, `unchangedQuorumKeepsLogHonest` | `logCombinedWitness` against `logCombinedMinimal`<br>`logCombinedWitnessNoPinning` against `logCombinedMinimalNoPinning`<br>`logCombinedFull` against `logCombinedFullNoWitness`<br>`logAll` against `logAllNoWitness` |
| <a id="rule-keylog-QuorumByPerson"></a>A quorum counts admins, each once, whatever the number of their passkeys (`keylog` `QuorumByPerson`) | §4.5: the replay binds every `credentialId` to the `sub` of the credential that lists it, and the threshold counts distinct `sub`. | design | [S33](#s33), [S36](#s36) | `acceptedLogIsHonest`, `acceptedStateIsHonest`, `operatorChangesNoThreshold`, `quorumCountsAdmins`, `unchangedQuorumKeepsLogHonest`<br>also breaks in the pair, not credited to it: `operatorSeatsNoAdmin`, `operatorRemovesNoAdmin`, `belowQuorumApprovesOnlyOwnChanges`, `loweredQuorumKeepsLogHonest`, `operatorRenewsNoSeat`, `quorumCanBeRestored`, `operatorChangesNoShares`, `stallIsBounded` | `logAll` against `logAllQuorumByPasskey`<br>`logDecided` against `logDecidedQuorumByPasskey` |
| <a id="rule-keylog-PkRevNeedsQuorum"></a>Removing another admin's passkey needs the approvals of a removal (`keylog` `PkRevNeedsQuorum`) | §4.5 chain check 3: a `passkey_revoked` entry that the owner of the passkey did not approve carries m evidence objects. | design | [S34](#s34), [S36](#s36) | `acceptedLogIsHonest`, `acceptedStateIsHonest`, `operatorRemovesNoAdmin`, `unchangedQuorumKeepsLogHonest`<br>also breaks in the pair, not credited to it: `replacedPasskeyApprovesNothing`, `belowQuorumApprovesOnlyOwnChanges`, `removedAdminApprovesNothingNew` | `logAll` against `logAllPkRevBySingle` |
| <a id="rule-keylog-RemovalByActiveKey"></a>A passkey that approves its own `passkey_revoked` entry must be listed and active, like any approver (`keylog` `RemovalByActiveKey`) | §4.5 chain check 3: the owner's evidence is checked against `keysAt`, as every approval is. | design | [S57](#s57) | `acceptedLogIsHonest`, `operatorRemovesNoAdmin`<br>also breaks in the pair, not credited to it: `belowQuorumApprovesOnlyOwnChanges`, `unchangedQuorumKeepsLogHonest` | `logAll` against `logAllRemovalByAnyKey` |
| <a id="rule-keylog-LoggedOnce"></a>Nothing signed is logged twice: a credential by its `jti`, an instruction by its `nonce` (`keylog` `LoggedOnce`) | `jti` of a logged credential (§4.5 chain check 2, in 2.0.0) and `nonce` of a logged instruction (§3). New: the replay refuses an instruction whose `nonce` an earlier entry carries. | design | [S40](#s40) | `nothingIsLoggedTwice`<br>also breaks in the pair, not credited to it: `acceptedLogIsHonest`, `acceptedLogDropsNothing`, `acceptedLogIsComplete`, `acceptedStateIsHonest`, `operatorRemovesNoAdmin`, `operatorChangesNoThreshold`, `removedAdminApprovesNothingNew`, `loweredQuorumKeepsLogHonest`, `unchangedQuorumKeepsLogHonest` | `logAll` against `logAllRelogInstructions`<br>`logReplayThreshold` against `logReplayThresholdJtiOnly`<br>`logReplayRemoval` against `logReplayRemovalJtiOnly`<br>`logReplayPasskey` against `logReplayPasskeyJtiOnly` |
| <a id="rule-keylog-RevokeRemovesHolder"></a>A `revocation` entry removes the admin the revoked credential was logged for, whichever credential they hold now (`keylog` `RevokeRemovesHolder`) | §4.5 replay of `revocation`: remove the record of the `sub` whose credential had that `jti`. 2.0.0 removes only a record whose current `jti` matches, which a successor credential evades. | design | [S36](#s36) | `acceptedStateIsHonest` | `logAll` against `logAllRevokeByJti` |
| <a id="rule-keylog-RenewalNeedsQuorum"></a>A credential that ends later than its holder's seat needs m approvals, the holder's own renewal included (`keylog` `RenewalNeedsQuorum`) | §4.5 chain check 2: the replay compares the `exp` of a logged credential with the `exp` of its holder's record. A later one counts m evidence objects. A credential approved by its holder alone keeps the record's `exp`. | design | [S54](#s54), [S62](#s62) | `operatorRenewsNoSeat`, `stallIsBounded` | `logAllRenewalNeedsQuorum` against `logAll`<br>`logDecided` against `logDecidedNoRenewalQuorum` |
| <a id="rule-keylog-RecoveryBelowQuorum"></a>m recovery shareholders seat someone without an active passkey while fewer admins than m have one, not only once none has (`keylog` `RecoveryBelowQuorum`) | §4.5 chain check 2: the replay counts the admins with an active passkey at the entry's `iat` and at its log time, and opens recovery while they are fewer than m, for a `sub` that is none of them. An entry that carries a recovery share counts recovery shares alone. New: no recovery evidence object exists in 2.0.0 (see the spec changes). | design | [S41](#s41), [S55](#s55) | `quorumCanBeRestored` | `logAllRecoveryBelowQuorum` against `logAll`<br>`logDecided` against `logDecidedRecoveryWhileEmpty` |
| <a id="rule-keylog-MinQuorum"></a>m is never below 2: no single admin and no single stolen passkey acts on the security layer (`keylog` `MinQuorum`) | §4.5 chain check 2: the replay refuses a change of m below 2, and the first entry seats at least two founders with m of at least 2. 2.0.0 has one admin and no m. The models show the refusal of a lower m; only the honest genesis writes a first entry, so its count of founders is argued, not modelled. | design | [S39](#s39) | `loweredQuorumKeepsLogHonest`<br>also breaks in the pair, not credited to it: `stallIsBounded` | `logDecided` against `logDecidedNoQuorumFloor` |
| <a id="rule-keylog-ShareRotation"></a>m admins replace the recovery shares, so a lost or leaked share does not stay in force (`keylog` `ShareRotation`) | §4.5 chain check 2: a new `recovery_shares` entry, approved like a change of m, names the shares in force from then on. The replay checks a recovery share against the shares in force, not against the first entry's. | design | [S59](#s59) | `sharesCanBeReplaced` | `logDecided` against `logDecidedFixedShares` |
| <a id="rule-keylog-RecoveryThreshold"></a>Recovery needs a threshold of its own, never above the number of recovery shares, not the m in force (`keylog` `RecoveryThreshold`) | §4.5 chain check 2: the first entry and every `recovery_shares` entry set the recovery threshold, at least 2 and at most the shares they name. A recovery entry needs that many shares. A change of m leaves it as it is. | design | [S61](#s61) | `quorumCanBeRestored`<br>also breaks in the pair, not credited to it: `sharesCanBeReplaced` | `logDecidedThreeAdmins` against `logDecidedThreeAdminsSharedThreshold` |
| <a id="rule-keylog-AnchorChecks"></a>The honest parties build on the anchored log, and no entry that fails on it counts (`keylog` `AnchorChecks`) | §4.5 and §7: an author reads the anchored key log and submits only an entry that passes the chain check on it, and the replay skips an anchored entry that fails, so no entry anyone anchors stops the log from replaying. The models check the first half; their operator anchors only a log that replays, so the skip is argued, not modelled. | design | [S60](#s60) | `witnessedLogReplays` | `logDecided` against `logDecidedUncheckedAnchoring` |
| <a id="rule-keylog-FreshPasskeys"></a>No honest entry lists a passkey again once it is no longer active (`keylog` `FreshPasskeys`) | §4.5: a seat lists the holder's passkey only while it is active; anyone whose passkey was removed or whose seat lapsed registers a new one, a recovery included, and a removed second passkey is not added again. The replay can check it: a credential entry that lists a passkey an earlier entry listed and that is no longer active fails. | design | [S63](#s63) | `honestEntriesListNoFormerKey` | `logDecided` against `logDecidedRelistsPasskeys` |
<!-- mves:end rules-keylog -->

The rules of the evidence chain:

<!-- mves:begin rules-chain -->
| Rule | What carries it in the credential model | Status | Scenarios it closes | Without it these break | Shown by |
| --- | --- | --- | --- | --- | --- |
| <a id="rule-chain-TaViaCredential"></a>Trust anchor authority comes from the key log alone, never from an approver credential (`chain` `TaViaCredential`) | §4.3 step 7: "trust anchor admin" means step 5.1 only. 2.0.0 also accepts an approver credential of the trust anchor with role `admin`, which a removal in the key log does not touch. | design | [S17](#s17), [S27](#s27) | `trustAnchorAuthorityNeedsActiveAdmin`, `noOrganisationWithoutTrustAnchorPasskey`, `operatorCredentialsNeedInsider`<br>also breaks in the pair, not credited to it: `approvalsSignedWhileActive`, `approvalsSignedWithAuthority`, `trustAnchorInsiderApprovesNothingAlone` | `chainDesign` against `chainV200`<br>`chainCombinedFreshUnverifiedApprover` against `chainUnverifiedApprover`<br>`chainRemovals` against `chainRemovalsTaViaCredential` |
| <a id="rule-chain-InstructionRules"></a>A revocation instruction needs an authorised signer and a target credential whose own chain verifies (`chain` `InstructionRules`) | §4.3 "For an instruction", steps 4 and 6: the target is verified as a credential, and its `jti` and status entry must be the ones the instruction names. | 2.0.0 | [S24](#s24), [S50](#s50) | `instructionNeedsAuthority` | `chainV200` against `chainAt82c4c76`<br>`chainV200` against `chainV200NoTargetCheck`<br>`chainInsiderMemberOneTick` against `chainInsiderMemberNoTargetCheckOneTick` |
| <a id="rule-chain-Witness"></a>A witness logs every credential and every removal instruction in order, and cosigns the key log heads (`chain` `Witness`) | A witness statement with each credential and each instruction: its position in the witnessed log and its witnessed time. The verifier checks an approval at that time as well as at `iat`. Where the statement travels is an open design question. | design | [S14](#s14), [S21](#s21), [S22](#s22), [S23](#s23), [S25](#s25), [S26](#s26), [S43](#s43) | `trustAnchorAuthorityNeedsActiveAdmin`, `removedOrgAdminApprovesNothingNew`, `publishedRevocationIsHonoured`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive`, `approvalsSignedWithAuthority`<br>also breaks in the pair, not credited to it: `removalsCountExactlyWhenAuthorised`, `operatorCredentialsNeedInsider`, `trustAnchorInsiderApprovesNothingAlone` | `chainCombinedWitness` against `chainCombinedFresh`<br>`chainCombinedFull` against `chainCombinedFullNoWitness`<br>`chainCombinedRules` against `chainCombinedRulesNoWitness`<br>`chainCombinedFullRules` against `chainCombinedFullRulesNoWitness`<br>`chainRemovals` against `chainRemovalsNoWitness`<br>`chainExpiry` against `chainExpiryNoWitness` |
| <a id="rule-chain-VerifyApproverChain"></a>The verifier verifies the chain of every embedded approver credential up to the key log (`chain` `VerifyApproverChain`) | §4.3 step 8: repeat from step 1 with the approver credential, until a passkey of the key log. | 2.0.0 | [S17](#s17) | `noMemberWithoutOrgAdminPasskey`, `operatorCredentialsNeedInsider`<br>also breaks in the pair, not credited to it: `approvalsSignedWhileActive`, `organisationInsiderStaysInOrganisation` | `chainCombinedFresh` against `chainCombinedFreshUnverifiedApprover`<br>`chainRemovals` against `chainRemovalsUnverifiedApprover` |
| <a id="rule-chain-SuccessorRetires"></a>Rule (a): a witnessed successor retires its predecessor (`chain` `SuccessorRetires`) | §4.3 step 7 (new): an approval or endorsement through approver credential AC is invalid when the witness logged it after a successor of AC. The witnessed position of both decides. | design | [S14](#s14), [S22](#s22), [S25](#s25), [S43](#s43) | `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive`, `approvalsSignedWithAuthority`<br>also breaks in the pair, not credited to it: `removedOrgAdminApprovesNothingNew`, `issuerSignedCredentialsVerify`, `everyIssuerCheckedCredentialVerifies`, `removalsCountExactlyWhenAuthorised`, `operatorCredentialsNeedInsider` | `chainCombinedRules` against `chainCombinedRemovalRuleOnly`<br>`chainCombinedFullRules` against `chainCombinedFullRemovalRuleOnly`<br>`chainRotation` against `chainRotationNoRuleA` |
| <a id="rule-chain-SuccessorMustVerify"></a>Rule (a) counts only a successor whose own chain verifies (`chain` `SuccessorMustVerify`) | §4.3 step 7 (new): the successor is verified as a credential, endorsement included, before it retires anything. | design | [S29](#s29) | `issuerSignedCredentialsVerify`<br>also breaks in the pair, not credited to it: `everyIssuerCheckedCredentialVerifies`, `removalsCountExactlyWhenAuthorised` | `chainCombinedRules` against `chainCombinedJunkSuccessor`<br>`chainRotation` against `chainRotationJunkSuccessor` |
| <a id="rule-chain-WitnessedRemovals"></a>Rule (b): a witnessed removal retires the removed credential (`chain` `WitnessedRemovals`) | §4.3 step 7 (new): a removal is a `haven:RevokeCredential` instruction the witness logs. An approval, endorsement or instruction through the credential it names, logged after it, is invalid. The instruction names the credential by `credential` (its `jti`) and `entry`. | design | [S14](#s14), [S22](#s22), [S25](#s25), [S26](#s26), [S43](#s43) | `removedOrgAdminApprovesNothingNew`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive`, `approvalsSignedWithAuthority`<br>also breaks in the pair, not credited to it: `removalsCountExactlyWhenAuthorised`, `operatorCredentialsNeedInsider` | `chainCombinedRules` against `chainCombinedSuccessorRule`<br>`chainCombinedFullRules` against `chainCombinedFullSuccessorRule`<br>`chainRemovals` against `chainRemovalsNoRuleB`<br>`chainTwoAdminsOneTick` against `chainTwoAdminsNoRuleBOneTick` |
| <a id="rule-chain-RemovalMustVerify"></a>Rules (b) and (c) count only a removal instruction that verifies (`chain` `RemovalMustVerify`) | §4.3 "For an instruction": the logged instruction is verified, authority and target included, at its own witnessed position. | design | [S44](#s44) | `everyIssuerCheckedCredentialVerifies`, `removalsCountExactlyWhenAuthorised`<br>also breaks in the pair, not credited to it: `issuerSignedCredentialsVerify` | `chainRemovals` against `chainRemovalsJunkCounted`<br>`chainInsiderMemberOneTick` against `chainInsiderMemberJunkCountedOneTick` |
| <a id="rule-chain-WitnessOrder"></a>The witness's order, not the timestamps, decides whether a trust anchor admin signed before their removal (`chain` `WitnessOrder`) | New: the witness statement of a credential or instruction names the key log head the witness had cosigned when it logged it. The verifier looks the approving passkey up in the log up to that head. | design | [S43](#s43) | `approvalsSignedWithAuthority`<br>also breaks in the pair, not credited to it: `removedOrgAdminApprovesNothingNew`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive`, `everyIssuerCheckedCredentialVerifies`, `removalsCountExactlyWhenAuthorised`, `operatorCredentialsNeedInsider`, `trustAnchorAuthorityNeedsActiveAdmin`, `issuerSignedCredentialsVerify`, `trustAnchorInsiderApprovesNothingAlone` | `chainRemovals` against `chainRemovalsByTimestamp`<br>`chainRemovals` against `chainRemovalsByTimestampInclusive` |
| <a id="rule-chain-OrgRemovalRetires"></a>Rule (c): a witnessed removal of an organisation credential retires every approver credential of that organisation (`chain` `OrgRemovalRetires`) | New: the logged removal records the kind and the subject of its target. A verifier of a member chain never sees the organisation credential, so the instruction alone has to say that it removes organisation O. | design | [S43](#s43), [S48](#s48) | `approvalsSignedWithAuthority`, `offboardedOrganisationApprovesNothingNew`<br>also breaks in the pair, not credited to it: `removedOrgAdminApprovesNothingNew`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive`, `operatorCredentialsNeedInsider` | `chainOffboarding` against `chainOffboardingNoRuleC` |
| <a id="rule-chain-TaQuorum"></a>m trust anchor admins, two in the models, approve an organisation credential and an organisation admin's seat (`chain` `TaQuorum`) | §4.1: `evidence` of a credential that needs trust anchor authority holds m objects by different admins of the key log, the m of the key log (Q10); the models set two. 2.0.0 allows exactly one. | design | [S51](#s51) | `trustAnchorInsiderApprovesNothingAlone`<br>also breaks in the pair, not credited to it: `trustAnchorAuthorityNeedsActiveAdmin`, `approvalsSignedWhileActive` | `chainInsiderTrustAnchorQuorumOneTickOneMove` against `chainInsiderTrustAnchorOneTickOneMove` |
<!-- mves:end rules-chain -->

## How each attack is resolved

This section takes every attack of the [catalogue](#scenario-catalogue) in groups. Each group says, in this order:

- **The attack**, in plain words.
- **Today**: what 2.0.0 does about it, with the spec section and the functions in both runtimes.
- **The design adds**: the rules that close it, each a proposed spec change (see
  [Spec changes](#spec-changes-the-combined-design-implies)).
- **What is left**: the open decision or the limit.
- **In the model**: the model text that the group rests on, where it matters for reading the result.

A generated block closes each group. It lists the scenarios of the group and the charts that draw them, then the rules
that close them, each with every pair of modules that differ in it alone: the pairs `plans.mts` expects to break a
property of the group, the controls it expects to show no effect at these bounds, and the pairs it plans no verdict
for. Last, the result of each property of the scenarios in every module that checks it, from the recorded runs.

The groups of the trust anchor key log come first, then those of the evidence chain. The attacks that no rule closes
are under [Limits the design admits](#limits-the-design-admits).

<a id="kl-fork"></a>

### The operator alone rewrites the key log

**Scenarios** S15, S16, S20, S60. **Charts:** [the key log against everything the operator can do][c-keylog-attacks]
and [the decided design][c-keylog-decided].

- **The attack.** With every signing key and the log server, the operator appends an entry that seats its own
  passkey (S15). Or it appends unsigned `passkey_revoked` entries until no admin is left, to reopen the bootstrap
  (S16). Or it serves a fork that drops or replaces entries, or starts from a first entry of its own (S20).
- **Today.** A credential entry needs the approval of an admin active at its `iat`, or the bootstrap (§4.5 chain
  check 2). A `passkey_revoked` entry carries no evidence (chain check 3), so the operator removes passkeys alone
  until no key is active, and then a self-approved seat passes. The verifier keeps no head, so a whole new log with
  its own first entry passes chain check 1. `replay_trust_anchor_key_log` and `replayTrustAnchorKeyLog` do exactly
  this.
- **The design adds.** The verifier is configured with the first entry and pins the head it accepted (`Pinning`). A
  `passkey_revoked` entry carries a passkey approval (`SignedPkRevoked`). Self-approval only in the first entry
  (`Bootstrap`, [Q20](#q20)).
- **What is left.** Nothing against the operator alone. With an insider, the insider's own entries pass, and that is
  a limit ([An insider's seat](#an-insiders-seat)).
- **In the model.** `operatorAloneSeatsNoAdmin` counts an entry an insider's passkey approves as the operator's. The
  modules with an insider therefore check `operatorSeatsNoAdmin` and its companions, which exempt an insider's own
  entries (`breach` in `keylog.qnt`). `logAllBootstrapWhileEmpty` keeps the 2.0.0 bootstrap. Once no admin key is
  active, a seat approved by its own passkey passes. So once every seat has lapsed, a former admin who colludes can
  seat itself again with the operator's passkey beside its own.
- **The first entry the verifier is configured with.** The model has it only as the pinned head (`Pinning`) or the
  witness's log, so S15 is closed by the verifier knowing the first entry, not by `Bootstrap` alone. With neither, a
  verifier accepts the operator's own log that starts with its self-approved seat: `logCombinedMinimal` against
  `logCombinedMinimalNoPinning` breaks `operatorAloneSeatsNoAdmin` and `pinnedVerifierRejectsFork`, and
  `logCombinedWitnessNoPinning` against `logCombinedMinimalNoPinning` breaks them too.
- **A log nobody can accept again (S60).** With a witness that holds whatever it is given, one entry that fails the
  chain check ends the log. Every later log must extend the witnessed one, and the replay checks every entry again.
  In the design before the decisions the honest parties build on their own record. Once an insider's own entry has
  replaced the insider's passkey in the anchored log, an honest entry approved by the old passkey passes in their
  record, fails in the anchored log, and is anchored all the same. The decided design closes it with `AnchorChecks`:
  the honest parties read the anchored log and submit only an entry that passes on it, and the replay skips an
  anchored entry that fails ([Q7](#q7)). `witnessedLogReplays` is the property for the honest parties' half,
  `logDecided` against `logDecidedUncheckedAnchoring` the pair. The model's operator anchors only a log that replays,
  so the skip of an entry the operator anchors is argued, not modelled. With the rule the honest parties also see what the operator anchored
  through an insider, so they act on the log a verifier accepts.

<!-- mves:begin group-kl-fork -->
Scenarios of this group, in `keylog`:

- [S15](#s15), attack: The operator alone seats a trust anchor admin.
- [S16](#s16), attack: The operator alone removes admin passkeys to reopen the bootstrap.
- [S20](#s20), attack: The operator serves a forked key log.
- [S60](#s60), failure: An honest entry that fails on the anchored log is anchored, and no log replays again.

Drawn in: [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do), [The decided design: two admins, never stuck](passkey-evidence-states.md#the-decided-design-two-admins-never-stuck).

The rules and options that close them, as the register names them, with every pair of modules that differ in one of them alone: the pairs planned to break a property of these scenarios, the controls planned to show no effect, and the pairs without a planned verdict:

| Rule | Status | Pair (with, without) | Result |
| --- | --- | --- | --- |
| [`Bootstrap`](#rule-keylog-Bootstrap) | design | `logDesignRecovery` against `logDesignGenesisOnly` | no shown effect at these bounds: `logDesignGenesisOnly` breaks nothing that `logDesignRecovery` keeps; both recorded |
| [`Bootstrap`](#rule-keylog-Bootstrap) | design | `logDesignNoAtCheck` against `logV200PinnedSignedRemovals` | breaks without it: `operatorAloneSeatsNoAdmin` |
| [`Bootstrap`](#rule-keylog-Bootstrap) | design | `logAll` against `logAllBootstrapWhileEmpty` | breaks without it: `operatorSeatsNoAdmin`, `operatorRemovesNoAdmin` |
| [`Pinning`](#rule-keylog-Pinning) | design | `logV200Pinned` against `logV200` | breaks without it: `pinnedVerifierRejectsFork` |
| [`Pinning`](#rule-keylog-Pinning) | design | `logCombinedMinimal` against `logCombinedMinimalNoPinning` | breaks without it: `operatorAloneSeatsNoAdmin`, `pinnedVerifierRejectsFork` |
| [`Pinning`](#rule-keylog-Pinning) | design | `logCombinedWitness` against `logCombinedWitnessNoPinning` | no shown effect at these bounds: `logCombinedWitnessNoPinning` breaks nothing that `logCombinedWitness` keeps; both recorded |
| [`Pinning`](#rule-keylog-Pinning) | design | `logAll` against `logAllNoPinning` | no shown effect at these bounds: `logAllNoPinning` breaks nothing that `logAll` keeps; both recorded |
| [`Witness`](#rule-keylog-Witness) | design | `logCombinedWitness` against `logCombinedMinimal` | not for these scenarios (other properties, or constants they do not need): breaks `removalNotYetSeenIsWithheld` |
| [`Witness`](#rule-keylog-Witness) | design | `logCombinedWitnessNoPinning` against `logCombinedMinimalNoPinning` | breaks without it: `operatorAloneSeatsNoAdmin`, `pinnedVerifierRejectsFork` |
| [`Witness`](#rule-keylog-Witness) | design | `logCombinedFull` against `logCombinedFullNoWitness` | not for these scenarios (other properties, or constants they do not need): breaks `removalNotYetSeenIsWithheld` |
| [`Witness`](#rule-keylog-Witness) | design | `logAll` against `logAllNoWitness` | breaks without it: `operatorSeatsNoAdmin`, `acceptedLogDropsNothing`, `acceptedLogIsComplete` |
| [`SignedPkRevoked`](#rule-keylog-SignedPkRevoked) | design | `logV200PinnedSignedRemovals` against `logV200Pinned` | breaks without it: `operatorAloneCannotEmptyAdmins` |
| [`SignedPkRevoked`](#rule-keylog-SignedPkRevoked) | design | `logAll` against `logAllUnsignedPkRev` | no shown effect at these bounds: `logAllUnsignedPkRev` breaks nothing that `logAll` keeps; both recorded |
| [`AnchorChecks`](#rule-keylog-AnchorChecks) | design | `logDecided` against `logDecidedUncheckedAnchoring` | breaks without it: `witnessedLogReplays` |

Each property of these scenarios, in the modules that check it with the constants a scenario needs:

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| A log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. | [`operatorAloneSeatsNoAdmin`](#property-operatorAloneSeatsNoAdmin) | guarantee | breaks in `logV200`, `logV200Pinned`, `logV200PinnedSignedRemovals`, `logCombinedMinimalNoPinning`<br>holds in `logDesignRecovery`, `logDesignGenesisOnly`, `logDesignNoAtCheck`, `logCombinedMinimal`, `logCombinedQuorum`, `logCombinedWitness`, `logCombinedWitnessNoPinning`, `logCombinedFull` |
| An accepted log holds no credential the operator made beyond an insider's own entries. | [`operatorSeatsNoAdmin`](#property-operatorSeatsNoAdmin) | guarantee | breaks in `logAllNoWitness`, `logAllNoAtCheck`, `logAllBootstrapWhileEmpty`, `logAllQuorumByPasskey`, `logAllQuorumSecurityLayerOnly`, `logV200AllAttacks`, `logDecidedQuorumByPasskey`<br>holds in `logAll`, `logAllUnsignedPkRev`, `logAllNoPinning`, `logAllPkRevBySingle`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logReplayThreshold`, `logReplayThresholdJtiOnly`, `logReplayRemoval`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskey`, `logReplayPasskeyJtiOnly`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoInsiders`, `logAllTwoShares`: `aLogIsAcceptedAboveTheCompromise` is never reached there |
| Every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. | [`operatorAloneCannotEmptyAdmins`](#property-operatorAloneCannotEmptyAdmins) | guarantee | breaks in `logV200`, `logV200Pinned`<br>holds in `logV200PinnedSignedRemovals`, `logDesignRecovery`, `logDesignGenesisOnly`, `logDesignNoAtCheck`, `logCombinedMinimal`, `logCombinedMinimalNoPinning`, `logCombinedQuorum`, `logCombinedWitness`, `logCombinedWitnessNoPinning`, `logCombinedFull` |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | [`operatorRemovesNoAdmin`](#property-operatorRemovesNoAdmin) | guarantee | breaks in `logAllNoWitness`, `logAllNoAtCheck`, `logAllBootstrapWhileEmpty`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logV200AllAttacks`, `logReplayThresholdJtiOnly`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskeyJtiOnly`, `logDecidedQuorumByPasskey`<br>holds in `logAll`, `logAllUnsignedPkRev`, `logAllNoPinning`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logReplayThreshold`, `logReplayRemoval`, `logReplayPasskey`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoInsiders`, `logAllTwoShares`: `aLogIsAcceptedAboveTheCompromise` is never reached there |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | [`pinnedVerifierRejectsFork`](#property-pinnedVerifierRejectsFork) | guarantee | breaks in `logV200`, `logCombinedMinimalNoPinning`, `logV200AllAttacks`<br>holds in `logV200Pinned`, `logV200PinnedSignedRemovals`, `logDesignRecovery`, `logDesignGenesisOnly`, `logDesignNoAtCheck`, `logCombinedMinimal`, `logCombinedQuorum`, `logCombinedWitness`, `logCombinedWitnessNoPinning`, `logCombinedFull`, `logAll`, `logAllNoWitness`, `logAllNoAtCheck`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorum1`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllTwoInsiders`, `logAllTwoShares`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logReplayThreshold`, `logReplayThresholdJtiOnly`, `logReplayRemoval`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskey`, `logReplayPasskeyJtiOnly`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold` |
| A verifier that holds a head rejects a fork the operator serves. | `aForkIsDetected` | observation | reached in `logCombinedMinimal`, `logCombinedQuorum`, `logCombinedQuorumK1`, `logCombinedQuorumK1NoAtCheck`, `logCombinedQuorumGenesisOnly`, `logCombinedWitness`, `logCombinedWitnessNoPinning`, `logCombinedFull`, `logCombinedFullNoWitness`<br>never reached in `logCombinedMinimalNoPinning` |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. | [`acceptedLogDropsNothing`](#property-acceptedLogDropsNothing) | guarantee | breaks in `logAllNoWitness`, `logV200AllAttacks`, `logReplayThresholdJtiOnly`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskeyJtiOnly`<br>holds in `logAll`, `logAllNoAtCheck`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logReplayThreshold`, `logReplayRemoval`, `logReplayPasskey`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoInsiders`, `logAllTwoShares`: `aLogIsAcceptedAboveTheCompromise` is never reached there |
| A log a verifier accepts holds every entry an honest party appended. | [`acceptedLogIsComplete`](#property-acceptedLogIsComplete) | guarantee | breaks in `logAllNoWitness`, `logV200AllAttacks`, `logReplayThresholdJtiOnly`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskeyJtiOnly`<br>holds in `logAll`, `logAllNoAtCheck`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logReplayThreshold`, `logReplayRemoval`, `logReplayPasskey`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoInsiders`, `logAllTwoShares`: `aLogIsAcceptedAboveTheCompromise` is never reached there |
| WitnessedLogReplays (`Witness`): the anchored log replays, so the witness never holds a log that no verifier can accept again. | [`witnessedLogReplays`](#property-witnessedLogReplays) | guarantee | breaks in `logDecidedUncheckedAnchoring`<br>holds in `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold` |
<!-- mves:end group-kl-fork -->

<a id="kl-retired"></a>

### A removed, lapsed or replaced passkey approves a key log entry

**Scenarios** S18, S19, S35, S57, and S23 in the key log. **Chart:**
[the key log against everything the operator can do][c-keylog-attacks], controls `logAllNoWitness`,
`logAllNoAtCheck` and `logAllRemovalByAnyKey`.

- **The attack.** A former admin who kept their passkey approves a seat for the operator, and the operator dates it
  before the removal or withholds the removal from the verifier (S18). S19 is the same with as many former admins as
  m. A passkey its owner replaced or removed approves an entry (S35). A passkey that no longer speaks for its holder
  signs its own `passkey_revoked` entry, and the operator logs it alone (S57). Without a witness, the operator drops a
  demotion before a verifier has seen it, and the demoted admin's passkey approves a seat for the operator dated
  before the demotion.
- **Today.** The approval of an entry is checked against `keysAt(iat)` of the entries before it (§4.5 chain check
  2), and the issuer chooses `iat`. No party other than the operator fixes `at`. A `passkey_revoked` entry carries
  no evidence. `_verify_logged_assertion` and `verifyLoggedAssertion` look the approving passkey up at `iat`, and use
  the entry's `at` only in the bootstrap condition.
- **The design adds.** A witness cosigns every head, and the verifier checks each approval at the entry's witnessed
  `at` as well as at `iat` (`Witness`, `CheckAtLogTime`). The witness fixes the time of every entry and refuses any
  history that does not extend the last one it cosigned. The check at `at` then rejects an approval by a passkey
  that was not active at that time. Only an active passkey approves a `passkey_revoked` entry
  (`RemovalByActiveKey`).
- **Why m-of-n alone does not close it.** m-of-n protects only while m stays above the number of colluding former
  admins, and an honest change of m can end that. Once the admins lower m to 1 and demote an admin, the operator
  drops the demotion before the verifier has seen it, and the former admin alone approves a seat for the operator.
  `logCombinedQuorum` (founders A1 and A2, m = 2, no witness) checks `removalNotYetSeenIsWithheld` for this, and so
  do the controls `logCombinedQuorumK1` (m = 1) and `logCombinedQuorumGenesisOnly` (m only for the genesis,
  recovery and changes of m). `logCombinedQuorumK1NoAtCheck` checks `removedAdminApprovesNothingNew` for a removal
  followed by a colluded approval.
- **Any number of former admins.** Argued, not modelled: each approval is checked on its own against the witnessed
  log at its witnessed `at`, and a removal the witness has logged stands before it. So no approval by a former admin
  passes, whatever their number.
- **What is left.** An honest removal the operator keeps from the witness ([Q5](#q5)). A verifier whose key log head
  is older than δ (see [Assumptions](#assumptions)).
- **In the model.** At this bound two founders cannot both be removed by log entries, because that needs four
  entries. So `logCombinedFull` covers former admins who lapsed, or were removed and lapsed, not two removals. S23 in
  the evidence chain is under [A removed or revoked credential still approves](#ch-removed). Where one approval
  carries an entry, the operator can add the evidence object of a removed admin's passkey beside it: the verifier
  does not count that object and accepts the entry, and the accepted log shows the removed admin's approval
  ([Q24](#q24)).
- **Reading the block.** In the controls without the check at `at` (`logCombinedWitnessNoAtCheck`,
  `logCombinedFullNoAtCheck`), the operator can wait until the founders' passkeys have lapsed and then log a seat dated
  while they were active. `logAllRemovalByAnyKey` lets a `passkey_revoked` entry pass when the passkey it removes signed
  it, active or not, so a lapsed passkey that the operator holds as a former admin's can sign its own removal.
  `logCombinedWitnessNoPinning` checks the witness without a head of the verifier's own.

<!-- mves:begin group-kl-retired -->
Scenarios of this group, in `keylog`:

- [S18](#s18), attack: The operator and one former trust anchor admin back-date a seat.
- [S19](#s19), attack: The operator holds m former admins' passkeys.
- [S23](#s23), attack: The operator withholds a trust anchor admin's removal from a fresh verifier.
- [S35](#s35), attack: A passkey its owner replaced approves an entry.
- [S57](#s57), attack: A passkey that no longer speaks for its holder signs its own removal, and the operator logs it alone.

Drawn in: [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do), [Removals in the credential chain](passkey-evidence-states.md#removals-in-the-credential-chain).

The rules and options that close them, as the register names them, with every pair of modules that differ in one of them alone: the pairs planned to break a property of these scenarios, the controls planned to show no effect, and the pairs without a planned verdict:

| Rule | Status | Pair (with, without) | Result |
| --- | --- | --- | --- |
| [`Witness`](#rule-keylog-Witness) | design | `logCombinedWitness` against `logCombinedMinimal` | breaks without it: `removalNotYetSeenIsWithheld` |
| [`Witness`](#rule-keylog-Witness) | design | `logCombinedWitnessNoPinning` against `logCombinedMinimalNoPinning` | breaks without it: `removalNotYetSeenIsWithheld` |
| [`Witness`](#rule-keylog-Witness) | design | `logCombinedFull` against `logCombinedFullNoWitness` | breaks without it: `removalNotYetSeenIsWithheld` |
| [`Witness`](#rule-keylog-Witness) | design | `logAll` against `logAllNoWitness` | breaks without it: `replacedPasskeyApprovesNothing` |
| [`CheckAtLogTime`](#rule-keylog-CheckAtLogTime) | design | `logDesignRecovery` against `logDesignNoAtCheck` | breaks without it: `removedAdminApprovesNothingNew` |
| [`CheckAtLogTime`](#rule-keylog-CheckAtLogTime) | design | `logCombinedQuorumK1` against `logCombinedQuorumK1NoAtCheck` | no shown effect at these bounds: `logCombinedQuorumK1NoAtCheck` breaks nothing that `logCombinedQuorumK1` keeps; both recorded |
| [`CheckAtLogTime`](#rule-keylog-CheckAtLogTime) | design | `logCombinedWitness` against `logCombinedWitnessNoAtCheck` | breaks without it: `removedAdminApprovesNothingNew`, `removalNotYetSeenIsWithheld` |
| [`CheckAtLogTime`](#rule-keylog-CheckAtLogTime) | design | `logCombinedFull` against `logCombinedFullNoAtCheck` | breaks without it: `removedAdminApprovesNothingNew`, `removalNotYetSeenIsWithheld` |
| [`CheckAtLogTime`](#rule-keylog-CheckAtLogTime) | design | `logAll` against `logAllNoAtCheck` | breaks without it: `removedAdminApprovesNothingNew`, `replacedPasskeyApprovesNothing` |
| [`RemovalByActiveKey`](#rule-keylog-RemovalByActiveKey) | design | `logAll` against `logAllRemovalByAnyKey` | breaks without it: `acceptedLogIsHonest`, `operatorRemovesNoAdmin` |

Each property of these scenarios, in the modules that check it with the constants a scenario needs:

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. | [`removedAdminApprovesNothingNew`](#property-removedAdminApprovesNothingNew) | guarantee | breaks in `logV200`, `logV200Pinned`, `logV200PinnedSignedRemovals`, `logDesignNoAtCheck`, `logCombinedQuorumK1NoAtCheck`, `logCombinedWitnessNoAtCheck`, `logCombinedFullNoAtCheck`, `logAllNoAtCheck`, `logAllBootstrapWhileEmpty`, `logAllPkRevBySingle`, `logAllQuorum1`, `logAllQuorumSecurityLayerOnly`, `logV200AllAttacks`, `logReplayThresholdJtiOnly`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`<br>holds in `logDesignRecovery`, `logDesignGenesisOnly`, `logCombinedMinimal`, `logCombinedMinimalNoPinning`, `logCombinedQuorum`, `logCombinedWitness`, `logCombinedWitnessNoPinning`, `logCombinedFull`, `logAll`, `logAllNoWitness`, `logAllUnsignedPkRev`, `logAllNoPinning`, `logAllQuorumByPasskey`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllTwoInsiders`, `logAllTwoShares`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logReplayThreshold`, `logReplayRemoval`, `logReplayPasskey`, `logReplayPasskeyJtiOnly`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold` |
| Every honest approval in an accepted log was made while its key was active in the honest log. | [`removalNotYetSeenIsWithheld`](#property-removalNotYetSeenIsWithheld) | limit | breaks in `logV200`, `logDesignRecovery`, `logDesignGenesisOnly`, `logCombinedMinimal`, `logCombinedMinimalNoPinning`, `logCombinedQuorum`, `logCombinedQuorumK1`, `logCombinedQuorumGenesisOnly`, `logCombinedFullNoWitness`, `logCombinedWitnessNoAtCheck`, `logCombinedFullNoAtCheck`<br>holds in `logCombinedWitness`, `logCombinedWitnessNoPinning`, `logCombinedFull` |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | [`replacedPasskeyApprovesNothing`](#property-replacedPasskeyApprovesNothing) | guarantee | breaks in `logAllNoWitness`, `logAllNoAtCheck`, `logAllPkRevBySingle`, `logAllQuorumSecurityLayerOnly`, `logV200AllAttacks`<br>holds in `logAll`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllQuorumByPasskey`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoInsiders`, `logAllTwoShares`: `aLogIsAcceptedAboveTheCompromise` is never reached there |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | [`operatorRemovesNoAdmin`](#property-operatorRemovesNoAdmin) | guarantee | breaks in `logAllNoWitness`, `logAllNoAtCheck`, `logAllBootstrapWhileEmpty`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logV200AllAttacks`, `logReplayThresholdJtiOnly`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskeyJtiOnly`, `logDecidedQuorumByPasskey`<br>holds in `logAll`, `logAllUnsignedPkRev`, `logAllNoPinning`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logReplayThreshold`, `logReplayRemoval`, `logReplayPasskey`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoInsiders`, `logAllTwoShares`: `aLogIsAcceptedAboveTheCompromise` is never reached there |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. | [`acceptedLogIsHonest`](#property-acceptedLogIsHonest) | guarantee | breaks in `logAllNoWitness`, `logAllNoAtCheck`, `logAllBootstrapWhileEmpty`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logV200AllAttacks`, `logReplayThresholdJtiOnly`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskeyJtiOnly`, `logDecidedQuorumByPasskey`<br>holds in `logAll`, `logAllUnsignedPkRev`, `logAllNoPinning`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logReplayThreshold`, `logReplayRemoval`, `logReplayPasskey`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoInsiders`, `logAllTwoShares`: `aLogIsAcceptedAboveTheCompromise` is never reached there |
<!-- mves:end group-kl-retired -->

<a id="kl-quorum"></a>

### One admin, or the operator, fills a quorum

**Scenarios** S04, S33, S34, S38, S40, S58. **Charts:** [the key log against everything the operator can
do][c-keylog-attacks], controls `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorumSecurityLayerOnly`,
`logAllRelogInstructions`, `logAllRevokeByJti` and `logAllTwoShares`. Also [a change of m logged
again][c-replay-threshold], [a revocation logged again][c-replay-removal] and [a passkey removal logged
again][c-replay-passkey].

- **The attack.** One admin's two passkeys approve an entry that needs two admins (S33). One admin's passkey removes
  another admin's passkey with a `passkey_revoked` entry, where removing the admin needs m (S34). While no admin passkey
  is active, the operator's recovery share counts as one approval of a seat (S58); as many shares as m are beyond the
  assumption (S38). The operator logs a change of m, a revocation or a passkey removal a second time (S40). An insider's
  own passkey change is one entry that needs only the insider's approval and gets a new `jti`, here with the operator's
  passkey added. The honest quorum then revokes the `jti` it knows, and that revocation removes nobody (S36, in
  [Insiders among the trust anchor admins](#kl-insider); `logAll` against `logAllRevokeByJti`).
- **Today.** Every credential and revocation entry carries exactly one evidence object, so there is no quorum to
  fill. A `passkey_revoked` entry carries no evidence. Only a credential `jti` is logged once (§4.5 chain check 2).
  A `revocation` removes the record whose current `jti` equals `instruction.credential` (§4.5 "Replay"), in
  `keys_at` and `keysAt`.
- **The design adds.**
  - The quorum counts distinct `sub` (`QuorumByPerson`, [Q21](#q21)).
  - Another admin's passkey needs m approvals to remove (`PkRevNeedsQuorum`, [Q22](#q22)).
  - Seating, demoting and revoking an admin need m (`QuorumAdminChanges`).
  - No entry is logged twice (`LoggedOnce = "All"`). An instruction is told apart by its `nonce` (§3).
  - A `revocation` removes the holder of the credential it names, as a demotion by `sub` already does
    (`RevokeRemovesHolder`, [Q18](#q18)), against an insider's renewed `jti` (S36).
- **Why every entry is logged once.** Argued from the replay rules: under revocation by
  holder, a `revocation` the operator logs again removes its holder again after they were seated again. Under
  revocation by `jti`, the copy removes nobody, because the holder seated again holds a new `jti`. That is not enough
  on its own. `logReplayRemovalJtiOnly` (by holder, only a credential's `jti` logged once) and `logReplayRemovalByJti`
  (by `jti`, the same logging rule) model the two cases, and their records show the same nine broken properties and
  the same state count. Under revocation by `jti` the operator logs a `passkey_revoked` entry again instead: A1
  removes their passkey, A2 seats A1 again with it, and the copy removes it a second time. So every entry is logged
  once under either revocation rule.
- **What is left.** As many recovery shares as m in the operator's hands is beyond the assumption
  ([m insiders, and m lowered](#m-insiders-and-m-lowered)).
- **In the model.** Each replay needs a log of four or five entries, so each has a design module of its own (see
  [Bounds](#bounds)). `logAll` and its controls never raise m (`ThresholdRaises` is off), so the only change of m to
  log again there lowers m to 1. Once the admins have chosen m = 1 with insider A1, the operator is no longer above
  the compromise, and the guarantees stated under that condition claim nothing from then on.
- **Reading the block.** `logAllQuorumSecurityLayerOnly` keeps m for the genesis, recovery and changes of m only. There
  seating, demoting and revoking take one approval, and a seat whose first evidence object is not a share is no recovery
  entry, so a share the operator holds can pass as that one approval. With only a credential's `jti` logged once
  (`logReplayThresholdJtiOnly`, `logAllRelogInstructions`), the operator can log the admins' change of m again, so m
  falls back after they raised it ([a change of m logged again][c-replay-threshold]).

<!-- mves:begin group-kl-quorum -->
Scenarios of this group, in `keylog`:

- [S04](#s04), honest: A trust anchor admin is removed (demotion, or revocation of their credential by jti).
- [S33](#s33), attack: One admin's two passkeys fill a quorum of two.
- [S34](#s34), attack: One admin's passkey removes another admin's passkey with a `passkey_revoked` entry, where removing the admin needs m.
- [S38](#s38), attack, open: The operator holds recovery shares.
- [S40](#s40), attack: The operator logs an entry again: a change of m, a revocation, a passkey removal.
- [S58](#s58), attack: While no admin passkey is active, the operator holds one recovery share and counts it as one approval of a seat.

Drawn in: [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do), [A change of m logged again](passkey-evidence-states.md#a-change-of-m-logged-again), [A revocation logged again](passkey-evidence-states.md#a-revocation-logged-again), [A passkey removal logged again](passkey-evidence-states.md#a-passkey-removal-logged-again).

The rules and options that close them, as the register names them, with every pair of modules that differ in one of them alone: the pairs planned to break a property of these scenarios, the controls planned to show no effect, and the pairs without a planned verdict:

| Rule | Status | Pair (with, without) | Result |
| --- | --- | --- | --- |
| [`QuorumByPerson`](#rule-keylog-QuorumByPerson) | design | `logAll` against `logAllQuorumByPasskey` | breaks without it: `quorumCountsAdmins` |
| [`QuorumByPerson`](#rule-keylog-QuorumByPerson) | design | `logDecided` against `logDecidedQuorumByPasskey` | planned to break `quorumCountsAdmins`; both recorded; `logDecidedQuorumByPasskey` breaks nothing that `logDecided` keeps |
| [`PkRevNeedsQuorum`](#rule-keylog-PkRevNeedsQuorum) | design | `logAll` against `logAllPkRevBySingle` | breaks without it: `operatorRemovesNoAdmin` |
| [`LoggedOnce`](#rule-keylog-LoggedOnce) | design | `logAll` against `logAllRelogInstructions` | breaks without it: `nothingIsLoggedTwice` |
| [`LoggedOnce`](#rule-keylog-LoggedOnce) | design | `logReplayThreshold` against `logReplayThresholdJtiOnly` | breaks without it: `nothingIsLoggedTwice` |
| [`LoggedOnce`](#rule-keylog-LoggedOnce) | design | `logReplayRemoval` against `logReplayRemovalJtiOnly` | breaks without it: `nothingIsLoggedTwice` |
| [`LoggedOnce`](#rule-keylog-LoggedOnce) | design | `logReplayPasskey` against `logReplayPasskeyJtiOnly` | breaks without it: `nothingIsLoggedTwice` |
| [`QuorumAdminChanges`](#rule-keylog-QuorumAdminChanges) | design | `logCombinedQuorum` against `logCombinedQuorumGenesisOnly` | no shown effect at these bounds: `logCombinedQuorumGenesisOnly` breaks nothing that `logCombinedQuorum` keeps; both recorded |
| [`QuorumAdminChanges`](#rule-keylog-QuorumAdminChanges) | design | `logAll` against `logAllQuorumSecurityLayerOnly` | breaks without it: `recoverySharesBelowQuorumSeatNobody` |

Each property of these scenarios, in the modules that check it with the constants a scenario needs:

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached in `logV200`, `logV200Pinned`, `logV200PinnedSignedRemovals`, `logDesignRecovery`, `logDesignGenesisOnly`, `logDesignNoAtCheck`, `logCombinedMinimal`, `logCombinedMinimalNoPinning`, `logCombinedQuorum`, `logCombinedQuorumK1`, `logCombinedQuorumK1NoAtCheck`, `logCombinedQuorumGenesisOnly`, `logCombinedWitness`, `logCombinedWitnessNoPinning`, `logCombinedFull`, `logCombinedFullNoWitness`, `logCombinedWitnessNoAtCheck`, `logCombinedFullNoAtCheck`, `logAll`, `logAllNoWitness`, `logAllNoAtCheck`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorum1`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllTwoInsiders`, `logAllTwoShares`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logV200AllAttacks`, `logReplayThreshold`, `logReplayThresholdJtiOnly`, `logReplayRemoval`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskey`, `logReplayPasskeyJtiOnly`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold` |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | [`quorumCountsAdmins`](#property-quorumCountsAdmins) | guarantee | breaks in `logAllQuorumByPasskey`, `logDecidedQuorumByPasskey`<br>holds in `logAll`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, where `aThresholdIsChanged` is reached<br>no evidence in `logDecided`: `aThresholdIsChanged` is never reached there<br>no evidence in `logAllNoWitness`, `logAllNoAtCheck`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllPkRevBySingle`, `logAllQuorum1`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllTwoInsiders`, `logAllTwoShares`, `logV200AllAttacks`, `logReplayPasskey`, `logReplayPasskeyJtiOnly`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold`: they do not check `aThresholdIsChanged` |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | [`operatorRemovesNoAdmin`](#property-operatorRemovesNoAdmin) | guarantee | breaks in `logAllNoWitness`, `logAllNoAtCheck`, `logAllBootstrapWhileEmpty`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logReplayThresholdJtiOnly`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logDecidedQuorumByPasskey`<br>holds in `logAll`, `logAllUnsignedPkRev`, `logAllNoPinning`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logReplayThreshold`, `logReplayRemoval`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoInsiders`, `logAllTwoShares`: `aLogIsAcceptedAboveTheCompromise` is never reached there |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. | [`unchangedQuorumKeepsLogHonest`](#property-unchangedQuorumKeepsLogHonest) | guarantee | breaks in `logAllTwoShares` |
| No two entries of an accepted log carry the same signed content. | [`nothingIsLoggedTwice`](#property-nothingIsLoggedTwice) | guarantee | breaks in `logAllRelogInstructions`, `logV200AllAttacks`, `logReplayThresholdJtiOnly`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskeyJtiOnly`<br>holds in `logAll`, `logAllNoWitness`, `logAllNoAtCheck`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorum1`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logAllRevokeByJti`, `logAllTwoInsiders`, `logAllTwoShares`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logReplayThreshold`, `logReplayRemoval`, `logReplayPasskey`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold` |
| The admins raise m again after lowering it. | `theAdminsRaiseTheThresholdAgain` | observation | reached in `logReplayThreshold` |
| A revoked admin is seated again. | `aRemovedAdminIsSeatedAgain` | observation | reached in `logReplayRemoval` |
| A removed passkey is listed again. | `aRemovedPasskeyIsListedAgain` | observation | reached in `logReplayPasskey` |
| No entry the operator made is accepted through a recovery share. | [`recoverySharesBelowQuorumSeatNobody`](#property-recoverySharesBelowQuorumSeatNobody) | guarantee | breaks in `logAllNoWitness`, `logAllNoAtCheck`, `logAllQuorumSecurityLayerOnly`<br>holds in `logAll`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoInsiders`: `aLogIsAcceptedAboveTheCompromise` is never reached there |
<!-- mves:end group-kl-quorum -->

<a id="ch-forge"></a>

### The operator forges a credential

**Scenario** S17. **Chart:** [removals in the credential chain][c-chain-removals], control
`chainRemovalsUnverifiedApprover`.

- **The attack.** The operator signs member or organisation credentials without any passkey approval, or with an
  approver credential it forged.
- **Today.** Step 8 verifies every embedded approver credential from step 1, up to a passkey of the key log (§4.3
  step 8, in `_verify_payload_chain` and `verifyPayloadChain`). Step 7 also lets an approver credential of the trust
  anchor with role `admin` act as a trust anchor admin (§4.3 step 7, in `_is_ta_admin` and `isTaAdmin`).
- **The design adds.** Trust anchor authority only through the key log (`TaViaCredential = false`, [Q19](#q19)).
  The approver chain check stays.
- **What is left.** Nothing against the operator alone.
- **In the model.** The member forgery needs only an unverified chain: `operatorForgesApprover` in `chain.qnt` has no
  guard. The organisation forgery also needs the trust anchor path: `operatorForgesTaApprover` is guarded by
  `TaViaCredential`, and `taAdmin` accepts an approver credential only with it.

<!-- mves:begin group-ch-forge -->
Scenarios of this group, in `chain`:

- [S17](#s17), attack: The operator alone forges a member or organisation credential.

Drawn in: [One passkey that signs what the operator shows it](passkey-evidence-states.md#one-passkey-that-signs-what-the-operator-shows-it).

The rules and options that close them, as the register names them, with every pair of modules that differ in one of them alone: the pairs planned to break a property of these scenarios, the controls planned to show no effect, and the pairs without a planned verdict:

| Rule | Status | Pair (with, without) | Result |
| --- | --- | --- | --- |
| [`VerifyApproverChain`](#rule-chain-VerifyApproverChain) | 2.0.0 | `chainCombinedFresh` against `chainCombinedFreshUnverifiedApprover` | breaks without it: `noMemberWithoutOrgAdminPasskey` |
| [`VerifyApproverChain`](#rule-chain-VerifyApproverChain) | 2.0.0 | `chainRemovals` against `chainRemovalsUnverifiedApprover` | breaks without it: `noMemberWithoutOrgAdminPasskey`, `operatorCredentialsNeedInsider` |
| [`TaViaCredential`](#rule-chain-TaViaCredential) | design | `chainDesign` against `chainV200` | not for these scenarios (other properties, or constants they do not need): breaks `trustAnchorAuthorityNeedsActiveAdmin` |
| [`TaViaCredential`](#rule-chain-TaViaCredential) | design | `chainCombinedFreshUnverifiedApprover` against `chainUnverifiedApprover` | breaks without it: `noOrganisationWithoutTrustAnchorPasskey` |
| [`TaViaCredential`](#rule-chain-TaViaCredential) | design | `chainRemovals` against `chainRemovalsTaViaCredential` | breaks without it: `operatorCredentialsNeedInsider` |

Each property of these scenarios, in the modules that check it with the constants a scenario needs:

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. | [`noMemberWithoutOrgAdminPasskey`](#property-noMemberWithoutOrgAdminPasskey) | guarantee | breaks in `chainUnverifiedApprover`, `chainCombinedFreshUnverifiedApprover`, `chainRemovalsUnverifiedApprover`, `chainInsiderOrgAdminOneTick`, `chainInsiderTrustAnchorOneTick`<br>holds in `chainAt82c4c76`, `chainV200`, `chainV200NoTargetCheck`, `chainDesign`, `chainDesignOrgLogs`, `chainCombinedMinimal`, `chainCombinedFresh`, `chainCombinedOrgLogs`, `chainCombinedCrset`, `chainCombinedCrsetFresh`, `chainCombinedWitness`, `chainCombinedFull`, `chainCombinedSuccessorRule`, `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainCombinedFullRules`, `chainCombinedFullRemovalRuleOnly`, `chainCombinedFullSuccessorRule`, `chainCombinedFullRulesNoWitness`, `chainRemovals`, `chainRemovalsNoRuleB`, `chainRemovalsJunkCounted`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainRotation`, `chainRotationNoRuleA`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainExpiryNoWitness`, `chainOffboarding`, `chainOffboardingNoRuleC`, `chainTwoAdminsOneTick`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | [`noOrganisationWithoutTrustAnchorPasskey`](#property-noOrganisationWithoutTrustAnchorPasskey) | guarantee | breaks in `chainUnverifiedApprover`<br>holds in `chainAt82c4c76`, `chainV200`, `chainV200NoTargetCheck`, `chainDesign`, `chainDesignOrgLogs`, `chainCombinedMinimal`, `chainCombinedFresh`, `chainCombinedOrgLogs`, `chainCombinedCrset`, `chainCombinedCrsetFresh`, `chainCombinedWitness`, `chainCombinedFull`, `chainCombinedSuccessorRule`, `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainCombinedFullRules`, `chainCombinedFullRemovalRuleOnly`, `chainCombinedFullSuccessorRule`, `chainCombinedFullRulesNoWitness`, `chainCombinedFreshUnverifiedApprover`, `chainRemovals`, `chainRemovalsNoRuleB`, `chainRemovalsJunkCounted`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainRotationNoRuleA`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainExpiryNoWitness`, `chainOffboarding`, `chainOffboardingNoRuleC`, `chainTwoAdminsOneTick`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOrgAdminOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. | [`operatorCredentialsNeedInsider`](#property-operatorCredentialsNeedInsider) | guarantee | breaks in `chainRemovalsNoRuleB`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainRemovalsUnverifiedApprover`, `chainRotationNoRuleA`, `chainExpiryNoWitness`, `chainOffboardingNoRuleC`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderOrgAdminOneTick`<br>holds in `chainRemovals`, `chainRemovalsJunkCounted`, `chainRotation`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainOffboarding`, `chainTwoAdminsOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
<!-- mves:end group-ch-forge -->

<a id="ch-endorsement"></a>

### An endorsement changes more than the passkeys

**Scenario** S28. **Chart:** [replacing a passkey][c-chain-rotation].

- **The attack.** An endorsement changes the role, the organisation or the validity, not only the passkeys.
- **Today.** An endorsement may change only `authenticators`, `iat`, `jti`, `credentialStatus` and `evidence`, and a
  new `credentialStatus` must name one of the old credential's operators (§4.3 step 7). `_verify_payload_chain` with
  `_status_carried`, and `verifyPayloadChain` with `statusCarried`, fail anything else with
  `endorsement-payload-mismatch`.
- **The design adds.** Nothing. The 2.0.0 rule stays.
- **Reading the block.** `endorsementChangesOnlyKeysAndStatus` restates the rule, so it is definitional: no module can
  break it while the rule stands. That a new status entry names one of the old operators is checked by the evidence
  vectors, not by this property.

<!-- mves:begin group-ch-endorsement -->
Scenarios of this group, in `chain`:

- [S28](#s28), attack: An endorsement changes more than the passkeys.

Drawn in: [Replacing a passkey](passkey-evidence-states.md#replacing-a-passkey).

The register names no rule that closes these scenarios.

Each property of these scenarios, in the modules that check it with the constants a scenario needs:

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | [`endorsementChangesOnlyKeysAndStatus`](#property-endorsementChangesOnlyKeysAndStatus) | definitional | holds in `chainAt82c4c76`, `chainV200`, `chainV200NoTargetCheck`, `chainDesign`, `chainDesignOrgLogs`, `chainCombinedMinimal`, `chainCombinedFresh`, `chainCombinedOrgLogs`, `chainCombinedCrset`, `chainCombinedCrsetFresh`, `chainCombinedWitness`, `chainCombinedFull`, `chainCombinedSuccessorRule`, `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainCombinedFullRules`, `chainCombinedFullRemovalRuleOnly`, `chainCombinedFullSuccessorRule`, `chainCombinedFullRulesNoWitness`, `chainRemovals`, `chainRemovalsNoRuleB`, `chainRemovalsJunkCounted`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainRotationNoRuleA`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainExpiryNoWitness`, `chainOffboarding`, `chainOffboardingNoRuleC`, `chainTwoAdminsOneTick`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOrgAdminOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
<!-- mves:end group-ch-endorsement -->

<a id="ch-retired"></a>

### A retired passkey approves in the evidence chain

**Scenarios** S14, S22, S25, S29, S52, and S43 for a replaced passkey. **Chart:** [replacing a passkey][c-chain-rotation], controls
`chainRotationNoRuleA` and `chainRotationJunkSuccessor`.

- **The attack.** A rotated or lost passkey endorses a new credential that lists the attacker's passkey (S25). A
  passkey that no longer speaks for its role signs, and the operator dates it back (S22). With a CRSet, the operator
  delays the publish and uses the retired passkey meanwhile (S14). For example, B replaces lost passkey B0 through
  their second passkey. The operator then has B0 approve a member, or endorse a credential that puts the operator's
  passkey into B's admin credential.
- **Today.** A verifier accepts an approver credential `AC` inside its window and deliberately does not check its
  revocation status (§4.3 step 5.2, in `_verify_assertion` and `verifyAssertion`). The issuer must check that status
  before signing (§1, §4.3 "Before signing"), and the operator skips that duty.
- **Why the CRSet option does not close it.** The operator decides when to publish. B replaces lost passkey B0 by
  recovery, and before any publish the operator has B0 endorse a credential that puts the operator's passkey into
  B's admin credential. Publishing with every revocation does not help either. The operator runs the issuer, so it
  can get its own credential witnessed between the successor and the snapshot. The modules whose retirement rests on
  the CRSet check this: `retiredPasskeyEndorsesNothing` in `chainCombinedCrset` and `chainCombinedFull`.
- **The design adds.** Rule (a), counting only a successor whose own chain verifies, rule (b), and the witness
  (`SuccessorRetires`, `SuccessorMustVerify`, `WitnessedRemovals`, `Witness`). The two rules work only together.
  With rule (a) alone, a removed admin's passkey keeps approving, because no successor retires it. With rule (b)
  alone, a passkey replaced by recovery keeps approving, because no removal retires it. Without the witness, the
  operator keeps the credential log and hides both the successor and the removal.
- **The junk successor (S29).** If rule (a) counted any successor, the operator would log a successor endorsed by a
  passkey that B's credential does not list, and retire B's honest credential. A member B approves afterwards would
  then no longer verify.
- **What is left.** How a verifier learns that no successor precedes an approval ([Q1](#q1)). An approval the issuer
  logs after the approver's rotation ([Q2](#q2)). A thief who logs a successor first ([Q4](#q4)).
- **In the model.** The operator's endorsement through B0 (`fromLostB` in `colludedChoices`) needs `usable("B0")`,
  which holds once B0 is retired or no longer speaks for B. Only where B0 is an insider (`chainInsiderOrgAdmin`) does
  the operator use it from the start.
- **Reading the block.** `chainCombinedFullRules` is `chainCombinedRules` with the options added. It is the only module
  with rules (a) and (b) and a CRSet, so it alone checks S14, which needs `Crset = true`. It differs from every other
  module in more than one constant, so it is in no pair.

<!-- mves:begin group-ch-retired -->
Scenarios of this group, in `chain`:

- [S14](#s14), attack: The operator delays or skips the CRSet publish after a rotation or removal and uses the retired passkey meanwhile.
- [S22](#s22), attack: The operator back-dates an approval by a passkey that no longer speaks for its role.
- [S25](#s25), attack: A retired (rotated or lost) passkey endorses a new credential.
- [S29](#s29), attack: The operator logs a successor its passkey cannot endorse, to retire an honest approver credential.
- [S43](#s43), attack: A passkey approves after it stopped speaking for its holder: removed, revoked, replaced, lapsed or offboarded.
- [S52](#s52), honest: A member and an admin replace their passkeys while removals have an effect.

Drawn in: [Removals in the credential chain](passkey-evidence-states.md#removals-in-the-credential-chain), [Replacing a passkey](passkey-evidence-states.md#replacing-a-passkey), [Expiry and renewal](passkey-evidence-states.md#expiry-and-renewal), [Offboarding an organisation](passkey-evidence-states.md#offboarding-an-organisation).

The rules and options that close them, as the register names them, with every pair of modules that differ in one of them alone: the pairs planned to break a property of these scenarios, the controls planned to show no effect, and the pairs without a planned verdict:

| Rule | Status | Pair (with, without) | Result |
| --- | --- | --- | --- |
| [`SuccessorRetires`](#rule-chain-SuccessorRetires) | design | `chainCombinedSuccessorRule` against `chainCombinedWitness` | no shown effect at these bounds: `chainCombinedWitness` breaks nothing that `chainCombinedSuccessorRule` keeps; both recorded |
| [`SuccessorRetires`](#rule-chain-SuccessorRetires) | design | `chainCombinedRules` against `chainCombinedRemovalRuleOnly` | breaks without it: `approvalsSignedWhileActive`, `retiredPasskeyEndorsesNothing` |
| [`SuccessorRetires`](#rule-chain-SuccessorRetires) | design | `chainCombinedFullRules` against `chainCombinedFullRemovalRuleOnly` | breaks without it: `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive` |
| [`SuccessorRetires`](#rule-chain-SuccessorRetires) | design | `chainCombinedFullSuccessorRule` against `chainCombinedFull` | no shown effect at these bounds: `chainCombinedFull` breaks nothing that `chainCombinedFullSuccessorRule` keeps; both recorded |
| [`SuccessorRetires`](#rule-chain-SuccessorRetires) | design | `chainRotation` against `chainRotationNoRuleA` | breaks without it: `approvalsSignedWhileActive`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWithAuthority` |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainCombinedRemovalRuleOnly` against `chainCombinedWitness` | no shown effect at these bounds: `chainCombinedWitness` breaks nothing that `chainCombinedRemovalRuleOnly` keeps; both recorded |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainCombinedRules` against `chainCombinedSuccessorRule` | breaks without it: `approvalsSignedWhileActive`, `retiredPasskeyEndorsesNothing` |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainCombinedFullRules` against `chainCombinedFullSuccessorRule` | breaks without it: `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive` |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainCombinedFullRemovalRuleOnly` against `chainCombinedFull` | no shown effect at these bounds: `chainCombinedFull` breaks nothing that `chainCombinedFullRemovalRuleOnly` keeps; both recorded |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainRemovals` against `chainRemovalsNoRuleB` | breaks without it: `approvalsSignedWhileActive`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWithAuthority` |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainTwoAdminsOneTick` against `chainTwoAdminsNoRuleBOneTick` | breaks without it: `approvalsSignedWhileActive`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWithAuthority` |
| [`Witness`](#rule-chain-Witness) | design | `chainCombinedWitness` against `chainCombinedFresh` | not for these scenarios (other properties, or constants they do not need): breaks `trustAnchorAuthorityNeedsActiveAdmin` |
| [`Witness`](#rule-chain-Witness) | design | `chainCombinedFull` against `chainCombinedFullNoWitness` | not for these scenarios (other properties, or constants they do not need): breaks `trustAnchorAuthorityNeedsActiveAdmin`, `removedOrgAdminApprovesNothingNew`, `publishedRevocationIsHonoured` |
| [`Witness`](#rule-chain-Witness) | design | `chainCombinedRules` against `chainCombinedRulesNoWitness` | breaks without it: `approvalsSignedWhileActive`, `retiredPasskeyEndorsesNothing` |
| [`Witness`](#rule-chain-Witness) | design | `chainCombinedFullRules` against `chainCombinedFullRulesNoWitness` | breaks without it: `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive` |
| [`Witness`](#rule-chain-Witness) | design | `chainRemovals` against `chainRemovalsNoWitness` | breaks without it: `approvalsSignedWhileActive`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWithAuthority` |
| [`Witness`](#rule-chain-Witness) | design | `chainExpiry` against `chainExpiryNoWitness` | breaks without it: `approvalsSignedWhileActive`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWithAuthority` |
| [`SuccessorMustVerify`](#rule-chain-SuccessorMustVerify) | design | `chainCombinedRules` against `chainCombinedJunkSuccessor` | breaks without it: `issuerSignedCredentialsVerify` |
| [`SuccessorMustVerify`](#rule-chain-SuccessorMustVerify) | design | `chainRotation` against `chainRotationJunkSuccessor` | breaks without it: `issuerSignedCredentialsVerify` |
| [`WitnessOrder`](#rule-chain-WitnessOrder) | design | `chainRemovals` against `chainRemovalsByTimestamp` | breaks without it: `approvalsSignedWithAuthority` |
| [`WitnessOrder`](#rule-chain-WitnessOrder) | design | `chainRemovals` against `chainRemovalsByTimestampInclusive` | breaks without it: `approvalsSignedWithAuthority` |
| [`OrgRemovalRetires`](#rule-chain-OrgRemovalRetires) | design | `chainOffboarding` against `chainOffboardingNoRuleC` | breaks without it: `approvalsSignedWithAuthority` |

Each property of these scenarios, in the modules that check it with the constants a scenario needs:

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| A passkey retired by a rotation endorses nothing dated after the rotation. | [`retiredPasskeyEndorsesNothing`](#property-retiredPasskeyEndorsesNothing) | limit | breaks in `chainAt82c4c76`, `chainV200`, `chainDesign`, `chainDesignOrgLogs`, `chainCombinedMinimal`, `chainCombinedFresh`, `chainCombinedOrgLogs`, `chainCombinedCrset`, `chainCombinedCrsetNoPinning`, `chainCombinedCrsetFresh`, `chainCombinedWitness`, `chainCombinedFull`, `chainCombinedFullNoWitness`, `chainCombinedSuccessorRule`, `chainCombinedRemovalRuleOnly`, `chainCombinedRulesNoWitness`, `chainCombinedFullRemovalRuleOnly`, `chainCombinedFullSuccessorRule`, `chainCombinedFullRulesNoWitness`, `chainRemovalsNoRuleB`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRotationNoRuleA`, `chainExpiryNoWitness`, `chainOffboardingNoRuleC`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderOrgAdminOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`<br>holds in `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainCombinedFullRules`, `chainRemovals`, `chainRemovalsJunkCounted`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainOffboarding`, `chainTwoAdminsOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| Every verified credential was approved by a passkey active when it really signed. | [`approvalsSignedWhileActive`](#property-approvalsSignedWhileActive) | limit | breaks in `chainAt82c4c76`, `chainV200`, `chainDesign`, `chainDesignOrgLogs`, `chainCombinedMinimal`, `chainCombinedFresh`, `chainCombinedOrgLogs`, `chainCombinedCrset`, `chainCombinedCrsetNoPinning`, `chainCombinedCrsetFresh`, `chainCombinedWitness`, `chainCombinedFull`, `chainCombinedFullNoWitness`, `chainCombinedSuccessorRule`, `chainCombinedRemovalRuleOnly`, `chainCombinedRulesNoWitness`, `chainCombinedFullRemovalRuleOnly`, `chainCombinedFullSuccessorRule`, `chainCombinedFullRulesNoWitness`, `chainRemovalsNoRuleB`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainRemovalsUnverifiedApprover`, `chainRotationNoRuleA`, `chainExpiryNoWitness`, `chainOffboardingNoRuleC`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderOrgAdminOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`<br>holds in `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainCombinedFullRules`, `chainRemovals`, `chainRemovalsJunkCounted`, `chainRotation`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainOffboarding`, `chainTwoAdminsOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. | [`issuerSignedCredentialsVerify`](#property-issuerSignedCredentialsVerify) | guarantee | breaks in `chainCombinedJunkSuccessor`, `chainRemovalsJunkCounted`, `chainRemovalsByTimestampInclusive`, `chainRotationJunkSuccessor`, `chainInsiderOrgAdminOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>holds in `chainCombinedSuccessorRule`, `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainRemovals`, `chainRemovalsNoRuleB`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRemovalsTaViaCredential`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainExpiry`, `chainExpiryNoWitness`, `chainOffboarding`, `chainOffboardingNoRuleC`, `chainTwoAdminsOneTick`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. | [`approvalsSignedWithAuthority`](#property-approvalsSignedWithAuthority) | guarantee | breaks in `chainRemovalsNoRuleB`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainRotationNoRuleA`, `chainExpiryNoWitness`, `chainOffboardingNoRuleC`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderOrgAdminOneTick`<br>holds in `chainRemovals`, `chainRemovalsJunkCounted`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainOffboarding`, `chainTwoAdminsOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| Member C's replaced passkey verifies. | `aMemberReplacesTheirPasskey` | observation | reached in `chainRotation`, `chainAllOneTick`<br>does not finish at these bounds: `chainAll` |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminReplacesALostPasskey` | observation | reached in `chainRotation`, `chainAllOneTick`<br>does not finish at these bounds: `chainAll` |
<!-- mves:end group-ch-retired -->

<a id="ch-removed"></a>

### A removed or revoked credential still approves

**Scenarios** S23, S26, S27, S30, S42, S43, S46. **Charts:** [removals in the credential chain][c-chain-removals]
and [two admins of one organisation][c-chain-two-admins].

- **The attack.** A removed organisation admin approves a member through their old approver credential (S26). A
  removed trust anchor admin approves through an approver credential instead of the key log (S27). The operator
  withholds a trust anchor admin's removal from a fresh verifier (S23). A passkey approves after its holder was
  removed or revoked (S43). A revoked holder endorses a successor that does not inherit the revoked status entry.
- **Today.**
  - A removal of an organisation admin is a revocation of their status entry, which a verifier does not check for an
    approver credential (§4.3 step 5.2, in `_verify_assertion` and `verifyAssertion`).
  - An approver credential of the trust anchor with role `admin` gives trust anchor authority (§4.3 step 7, in
    `_is_ta_admin` and `isTaAdmin`). A removal in the key log does not touch that credential.
  - An endorsement may carry a new `credentialStatus` entry (§4.3 step 7, in `_status_carried` and
    `statusCarried`). So a revoked holder's passkey and the signing key make a successor dated into the revoked
    credential's window, with a fresh entry, and it verifies. §1 of the spec names this risk.
- **The design adds.**
  - Rule (b) applies to every credential that a revocation instruction names (`WitnessedRemovals`), and every
    removal is such an instruction that the witness logs. An endorsement the witness logs after the revocation is
    rejected. The models assume that every removal is such an instruction and have no rule for it (`SignedRemovals`,
    see rule (b) under [The evidence chain](#the-evidence-chain)).
  - Trust anchor authority only through the key log (`TaViaCredential = false`, [Q19](#q19)).
  - The witness order decides, not the timestamps (`WitnessOrder = "Witness"`). The witness statement names the key
    log head the witness had cosigned, and the verifier looks the approving passkey up in the log up to that head.
- **Why timestamps cannot order a removal and a signature at one instant.** A trust anchor admin revokes B's
  credential at time 1 and is removed at time 1. If a trust anchor passkey counts at `t` while `t` is before its
  removal, the verifier refuses the honest revocation, because the admin is no longer active at 1. B's passkey,
  which the revocation retired, then endorses a successor of B's credential that lists the operator's passkey, dated
  time 0, and it verifies. If the passkey still counts at the instant of its removal, the honest revocation counts,
  but a removed admin's passkey also approves at that instant. `chainRemovalsByTimestamp` models the first reading,
  `chainRemovalsByTimestampInclusive` the second. The second reading also costs honest credentials: the operator
  logs a removal of B signed at time 0 by A's passkey, removed at 0, and it counts, so the member credential the
  issuer then signs on B's honest approval does not verify (`everyIssuerCheckedCredentialVerifies` and
  `issuerSignedCredentialsVerify` break in `chainRemovalsByTimestampInclusive`).
- **An instruction outlives its signer (S30).** An instruction signed by B stays accepted after B is removed,
  because it is checked at its own witnessed position (`anInstructionOutlivesItsSigner` in
  `chainCombinedRulesInstructions`).
- **What is left.** [Q1](#q1), the re-seat by the trust anchor ([Q3](#q3)), censorship ([Q5](#q5)) and the form of
  the witness statement ([Q6](#q6)).
- **In the model.** For a revoked holder, the model's operator makes the endorsement with member C's passkey once C
  is revoked (`colludedChoices` in `chain.qnt`).
- **Reading the block.** For a fresh verifier `trustAnchorAuthorityNeedsActiveAdmin` is definitional with the witness,
  which gives the verifier the heads of the key log (S23). Without the witness, the operator can withhold a trust anchor
  admin's removal from a verifier that pinned nothing, and the removed admin's passkey then approves an organisation
  credential. The option `OrgLogs` closes S26 for a current verifier only, where `removedOrgAdminApprovesNothingNew` is
  definitional. For a fresh verifier, as in `chainCombinedFullNoWitness` against `chainCombinedCrsetFresh`, the option
  is not expected to change a verdict.

<!-- mves:begin group-ch-removed -->
Scenarios of this group, in `chain`:

- [S23](#s23), attack: The operator withholds a trust anchor admin's removal from a fresh verifier.
- [S26](#s26), attack: A removed organisation admin approves a member.
- [S27](#s27), attack: A removed trust anchor admin approves through an approver credential.
- [S30](#s30), honest: A revocation instruction stays valid after its signer is removed.
- [S42](#s42), honest: A removal is a signed instruction with an effect: an admin revokes a member, a trust anchor admin removes an organisation admin, a holder revokes their own credential.
- [S43](#s43), attack: A passkey approves after it stopped speaking for its holder: removed, revoked, replaced, lapsed or offboarded.
- [S46](#s46), honest: An organisation has two admins: the first seats the second, either approves members, either removes the other.

Drawn in: [Removals in the credential chain](passkey-evidence-states.md#removals-in-the-credential-chain), [Replacing a passkey](passkey-evidence-states.md#replacing-a-passkey), [Expiry and renewal](passkey-evidence-states.md#expiry-and-renewal), [Two admins of one organisation](passkey-evidence-states.md#two-admins-of-one-organisation), [Offboarding an organisation](passkey-evidence-states.md#offboarding-an-organisation).

The rules and options that close them, as the register names them, with every pair of modules that differ in one of them alone: the pairs planned to break a property of these scenarios, the controls planned to show no effect, and the pairs without a planned verdict:

| Rule | Status | Pair (with, without) | Result |
| --- | --- | --- | --- |
| [`Witness`](#rule-chain-Witness) | design | `chainCombinedWitness` against `chainCombinedFresh` | breaks without it: `trustAnchorAuthorityNeedsActiveAdmin` |
| [`Witness`](#rule-chain-Witness) | design | `chainCombinedFull` against `chainCombinedFullNoWitness` | breaks without it: `trustAnchorAuthorityNeedsActiveAdmin`, `removedOrgAdminApprovesNothingNew` |
| [`Witness`](#rule-chain-Witness) | design | `chainCombinedRules` against `chainCombinedRulesNoWitness` | breaks without it: `removedOrgAdminApprovesNothingNew` |
| [`Witness`](#rule-chain-Witness) | design | `chainCombinedFullRules` against `chainCombinedFullRulesNoWitness` | breaks without it: `trustAnchorAuthorityNeedsActiveAdmin`, `removedOrgAdminApprovesNothingNew` |
| [`Witness`](#rule-chain-Witness) | design | `chainRemovals` against `chainRemovalsNoWitness` | breaks without it: `trustAnchorAuthorityNeedsActiveAdmin`, `removedOrgAdminApprovesNothingNew`, `approvalsSignedWithAuthority` |
| [`Witness`](#rule-chain-Witness) | design | `chainExpiry` against `chainExpiryNoWitness` | breaks without it: `trustAnchorAuthorityNeedsActiveAdmin`, `removedOrgAdminApprovesNothingNew`, `approvalsSignedWithAuthority` |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainCombinedRemovalRuleOnly` against `chainCombinedWitness` | no shown effect at these bounds: `chainCombinedWitness` breaks nothing that `chainCombinedRemovalRuleOnly` keeps; both recorded |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainCombinedRules` against `chainCombinedSuccessorRule` | breaks without it: `removedOrgAdminApprovesNothingNew` |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainCombinedFullRules` against `chainCombinedFullSuccessorRule` | not for these scenarios (other properties, or constants they do not need): breaks `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive` |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainCombinedFullRemovalRuleOnly` against `chainCombinedFull` | no shown effect at these bounds: `chainCombinedFull` breaks nothing that `chainCombinedFullRemovalRuleOnly` keeps; both recorded |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainRemovals` against `chainRemovalsNoRuleB` | breaks without it: `removedOrgAdminApprovesNothingNew`, `approvalsSignedWithAuthority` |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainTwoAdminsOneTick` against `chainTwoAdminsNoRuleBOneTick` | breaks without it: `removedOrgAdminApprovesNothingNew`, `approvalsSignedWithAuthority` |
| [`OrgLogs`](#rule-chain-OrgLogs) | option | `chainDesignOrgLogs` against `chainDesign` | breaks without it: `removedOrgAdminApprovesNothingNew` |
| [`OrgLogs`](#rule-chain-OrgLogs) | option | `chainCombinedOrgLogs` against `chainCombinedMinimal` | breaks without it: `removedOrgAdminApprovesNothingNew` |
| [`OrgLogs`](#rule-chain-OrgLogs) | option | `chainCombinedFullNoWitness` against `chainCombinedCrsetFresh` | no shown effect at these bounds: `chainCombinedCrsetFresh` breaks nothing that `chainCombinedFullNoWitness` keeps; both recorded |
| [`TaViaCredential`](#rule-chain-TaViaCredential) | design | `chainDesign` against `chainV200` | breaks without it: `trustAnchorAuthorityNeedsActiveAdmin` |
| [`TaViaCredential`](#rule-chain-TaViaCredential) | design | `chainCombinedFreshUnverifiedApprover` against `chainUnverifiedApprover` | not for these scenarios (other properties, or constants they do not need): breaks `noOrganisationWithoutTrustAnchorPasskey` |
| [`TaViaCredential`](#rule-chain-TaViaCredential) | design | `chainRemovals` against `chainRemovalsTaViaCredential` | breaks without it: `trustAnchorAuthorityNeedsActiveAdmin` |
| [`WitnessOrder`](#rule-chain-WitnessOrder) | design | `chainRemovals` against `chainRemovalsByTimestamp` | breaks without it: `approvalsSignedWithAuthority` |
| [`WitnessOrder`](#rule-chain-WitnessOrder) | design | `chainRemovals` against `chainRemovalsByTimestampInclusive` | breaks without it: `approvalsSignedWithAuthority` |
| [`SuccessorRetires`](#rule-chain-SuccessorRetires) | design | `chainCombinedSuccessorRule` against `chainCombinedWitness` | no shown effect at these bounds: `chainCombinedWitness` breaks nothing that `chainCombinedSuccessorRule` keeps; both recorded |
| [`SuccessorRetires`](#rule-chain-SuccessorRetires) | design | `chainCombinedRules` against `chainCombinedRemovalRuleOnly` | not for these scenarios (other properties, or constants they do not need): breaks `removedOrgAdminApprovesNothingNew`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive` |
| [`SuccessorRetires`](#rule-chain-SuccessorRetires) | design | `chainCombinedFullRules` against `chainCombinedFullRemovalRuleOnly` | not for these scenarios (other properties, or constants they do not need): breaks `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive` |
| [`SuccessorRetires`](#rule-chain-SuccessorRetires) | design | `chainCombinedFullSuccessorRule` against `chainCombinedFull` | no shown effect at these bounds: `chainCombinedFull` breaks nothing that `chainCombinedFullSuccessorRule` keeps; both recorded |
| [`SuccessorRetires`](#rule-chain-SuccessorRetires) | design | `chainRotation` against `chainRotationNoRuleA` | breaks without it: `approvalsSignedWithAuthority` |
| [`OrgRemovalRetires`](#rule-chain-OrgRemovalRetires) | design | `chainOffboarding` against `chainOffboardingNoRuleC` | breaks without it: `approvalsSignedWithAuthority` |

Each property of these scenarios, in the modules that check it with the constants a scenario needs:

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. | [`trustAnchorAuthorityNeedsActiveAdmin`](#property-trustAnchorAuthorityNeedsActiveAdmin) | guarantee | breaks in `chainAt82c4c76`, `chainV200`, `chainV200NoTargetCheck`, `chainCombinedFresh`, `chainCombinedCrsetFresh`, `chainCombinedFullNoWitness`, `chainCombinedFullRulesNoWitness`, `chainRemovalsNoWitness`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainExpiryNoWitness`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorOneTickOneMove`<br>holds in `chainDesign`, `chainDesignOrgLogs`, `chainCombinedMinimal`, `chainCombinedOrgLogs`, `chainCombinedCrset`, `chainCombinedWitness`, `chainCombinedFull`, `chainCombinedSuccessorRule`, `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainCombinedFullRules`, `chainCombinedFullRemovalRuleOnly`, `chainCombinedFullSuccessorRule`, `chainRemovals`, `chainRemovalsNoRuleB`, `chainRemovalsJunkCounted`, `chainRemovalsByTimestamp`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainRotationNoRuleA`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainOffboarding`, `chainOffboardingNoRuleC`, `chainTwoAdminsOneTick`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOrgAdminOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. | [`removedOrgAdminApprovesNothingNew`](#property-removedOrgAdminApprovesNothingNew) | limit | breaks in `chainAt82c4c76`, `chainV200`, `chainDesign`, `chainCombinedMinimal`, `chainCombinedFresh`, `chainCombinedCrset`, `chainCombinedCrsetNoPinning`, `chainCombinedCrsetFresh`, `chainCombinedWitness`, `chainCombinedFullNoWitness`, `chainCombinedSuccessorRule`, `chainCombinedRemovalRuleOnly`, `chainCombinedRulesNoWitness`, `chainCombinedFullRulesNoWitness`, `chainRemovalsNoRuleB`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRotationNoRuleA`, `chainExpiryNoWitness`, `chainOffboardingNoRuleC`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderOrgAdminOneTick`<br>holds in `chainDesignOrgLogs`, `chainCombinedOrgLogs`, `chainCombinedFull`, `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainCombinedFullRules`, `chainCombinedFullRemovalRuleOnly`, `chainCombinedFullSuccessorRule`, `chainRemovals`, `chainRemovalsJunkCounted`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainOffboarding`, `chainTwoAdminsOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| An instruction stays accepted after its signer's passkey is retired. | `anInstructionOutlivesItsSigner` | observation | reached in `chainCombinedRulesInstructions` |
| An admin revokes a member of their organisation. | `anAdminRevokesAMember` | observation | reached in `chainRemovals`, `chainAllOneTick`<br>does not finish at these bounds: `chainAll` |
| A trust anchor admin removes an organisation admin by a signed instruction. | `aTrustAnchorAdminRemovesAnOrgAdmin` | observation | reached in `chainRemovals`, `chainAllOneTick`<br>does not finish at these bounds: `chainAll` |
| A holder revokes their own credential. | `aHolderRevokesTheirOwnCredential` | observation | reached in `chainRemovals`, `chainAllOneTick`<br>does not finish at these bounds: `chainAll` |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. | [`approvalsSignedWithAuthority`](#property-approvalsSignedWithAuthority) | guarantee | breaks in `chainRemovalsNoRuleB`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainRotationNoRuleA`, `chainExpiryNoWitness`, `chainOffboardingNoRuleC`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderOrgAdminOneTick`<br>holds in `chainRemovals`, `chainRemovalsJunkCounted`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainOffboarding`, `chainTwoAdminsOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| O1's first admin seats a second. | `aSecondAdminIsSeated` | observation | reached in `chainTwoAdminsOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainAll` |
| The second admin approves a member. | `aSecondAdminApprovesAMember` | observation | reached in `chainTwoAdminsOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainAll` |
| One admin of O1 removes the other. | `anAdminRemovesAnotherAdmin` | observation | reached in `chainTwoAdminsOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainAll` |
<!-- mves:end group-ch-removed -->

<a id="ch-instruction"></a>

### A forged or junk revocation instruction

**Scenarios** S24, S44, S50. **Charts:** [removals in the credential chain][c-chain-removals], control
`chainRemovalsJunkCounted`, and [a member who signs what the operator shows them][c-chain-insider-member].

- **The attack.** A revocation instruction names a credential the operator forged (S24). The operator logs a removal
  that nobody with the authority signed, to retire an honest credential (S44). The operator shows member C a forged
  copy of B's admin credential that names C as its holder, and C's passkey signs its revocation as the holder's own
  (S50).
- **Today.** The instruction check verifies the target as a credential, and requires its `jti` and status entry to
  be the ones the instruction names (§4.3 "For an instruction", step 4). `verify_instruction_evidence` and
  `verifyInstructionEvidence` fail a forged target with `instruction-target-invalid` and a mismatch with
  `instruction-target-mismatch`. Once removals have an effect, this check carries weight. Without it, rule (b),
  which matches by `jti` and entry, would retire B's real credential in S50.
- **The design adds.** Rules (b) and (c) count only a logged instruction that the verifier accepts
  (`RemovalMustVerify`). The observation `removingAForgedCopyRetiresNobody` shows it for S50: C's passkey signs the
  removal of a forged copy, and the real credential it copies stays in force. It is an observation, not a guarantee:
  reachable with the rule, out of reach without it, where every such removal retires the real credential. The
  guarantee `removalsCountExactlyWhenAuthorised` cannot show the rule here, because a member insider breaks it with
  or without the rule (see below).
- **What is left.** The target check stops the forged copy. One member insider still keeps the operator a
  credential: C's passkey endorses a successor of C's credential with the operator's passkey, and rule (a) retires
  the credential C holds. A removal of C's credential, by C or by O1's admin, names that retired credential. The
  verifier refuses it, because the named credential no longer verifies (`RemovalMustVerify`); the issuer carries it
  out; and the successor with the operator's passkey still verifies (`removalsCountExactlyWhenAuthorised`). In the
  model an honest removal names only the credential that lists the holder's own passkey, never such a successor
  (`honestRevocations` in `chain.qnt`), so whether a removal that names the successor undoes it is not modelled.

<!-- mves:begin group-ch-instruction -->
Scenarios of this group, in `chain`:

- [S24](#s24), attack: A revocation instruction names a forged target.
- [S44](#s44), attack: The operator logs a removal that nobody with the authority signed, to retire an honest credential.
- [S50](#s50), attack: A member's passkey signs what the operator shows it: the revocation of a forged copy that names the member as its holder.

Drawn in: [Removals in the credential chain](passkey-evidence-states.md#removals-in-the-credential-chain), [A member who signs what the operator shows them](passkey-evidence-states.md#a-member-who-signs-what-the-operator-shows-them).

The rules and options that close them, as the register names them, with every pair of modules that differ in one of them alone: the pairs planned to break a property of these scenarios, the controls planned to show no effect, and the pairs without a planned verdict:

| Rule | Status | Pair (with, without) | Result |
| --- | --- | --- | --- |
| [`InstructionRules`](#rule-chain-InstructionRules) | 2.0.0 | `chainV200` against `chainAt82c4c76` | breaks without it: `instructionNeedsAuthority` |
| [`InstructionRules`](#rule-chain-InstructionRules) | 2.0.0 | `chainV200` against `chainV200NoTargetCheck` | breaks without it: `instructionNeedsAuthority` |
| [`InstructionRules`](#rule-chain-InstructionRules) | 2.0.0 | `chainInsiderMemberOneTick` against `chainInsiderMemberNoTargetCheckOneTick` | breaks without it: `instructionNeedsAuthority` |
| [`RemovalMustVerify`](#rule-chain-RemovalMustVerify) | design | `chainRemovals` against `chainRemovalsJunkCounted` | breaks without it: `everyIssuerCheckedCredentialVerifies`, `removalsCountExactlyWhenAuthorised` |
| [`RemovalMustVerify`](#rule-chain-RemovalMustVerify) | design | `chainInsiderMemberOneTick` against `chainInsiderMemberJunkCountedOneTick` | breaks without it: `everyIssuerCheckedCredentialVerifies` |

Each property of these scenarios, in the modules that check it with the constants a scenario needs:

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | [`instructionNeedsAuthority`](#property-instructionNeedsAuthority) | guarantee | breaks in `chainAt82c4c76`, `chainV200NoTargetCheck`, `chainInsiderMemberNoTargetCheckOneTick`<br>holds in `chainV200`, `chainDesign`, `chainDesignOrgLogs`, `chainCombinedRulesInstructions`, `chainInsiderMemberOneTick`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`<br>does not finish at these bounds: `chainInsiderMember`, `chainInsiderMemberNoTargetCheck` |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. | [`removalsCountExactlyWhenAuthorised`](#property-removalsCountExactlyWhenAuthorised) | guarantee | breaks in `chainRemovalsNoRuleB`, `chainRemovalsJunkCounted`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRemovalsByTimestampInclusive`, `chainRotationNoRuleA`, `chainRotationJunkSuccessor`, `chainExpiryNoWitness`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderOrgAdminOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>holds in `chainRemovals`, `chainRemovalsTaViaCredential`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainExpiry`, `chainOffboarding`, `chainOffboardingNoRuleC`, `chainTwoAdminsOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | [`everyIssuerCheckedCredentialVerifies`](#property-everyIssuerCheckedCredentialVerifies) | guarantee | breaks in `chainRemovalsJunkCounted`, `chainRemovalsByTimestamp`, `chainRemovalsByTimestampInclusive`, `chainRotationNoRuleA`, `chainRotationJunkSuccessor`, `chainInsiderOrgAdminOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>holds in `chainRemovals`, `chainRemovalsNoRuleB`, `chainRemovalsNoWitness`, `chainRemovalsTaViaCredential`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainExpiry`, `chainExpiryNoWitness`, `chainOffboarding`, `chainOffboardingNoRuleC`, `chainTwoAdminsOneTick`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| The witness logs an instruction the verifier does not accept. | `anInstructionIsRefused` | observation | reached in `chainRemovals`, `chainAllOneTick`<br>does not finish at these bounds: `chainAll` |
| The insider's passkey revokes the insider's own credential. | `theInsiderRevokesTheirOwnCredential` | observation | reached in `chainInsiderMemberOneTick`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`<br>does not finish at these bounds: `chainInsiderMember` |
| The insider's passkey signs a removal that shows a forged copy. | `aForgedCopyIsShown` | observation | reached in `chainInsiderMemberOneTick`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`<br>does not finish at these bounds: `chainInsiderMember` |
| The insider's passkey signs the removal of a forged copy, and the real credential it copies stays in force. | `removingAForgedCopyRetiresNobody` | observation | reached in `chainInsiderMemberOneTick`<br>never reached in `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`<br>does not finish at these bounds: `chainInsiderMember` |
<!-- mves:end group-ch-instruction -->

<a id="ch-expiry"></a>

### A credential in the chain expires

**Scenarios** S45, and S43 for a lapsed credential. **Chart:** [expiry and renewal][c-chain-expiry], control
`chainExpiryNoWitness`.

- **The attack.** A passkey approves after its holder's credential lapsed, and the operator dates the approval back
  into the window.
- **Today.** An approver credential counts only inside `AC.iat <= P.iat <= AC.exp`, with `issuedAt` for an
  instruction (§4.3 step 5.2). `_verify_assertion` and `verifyAssertion` fail with
  `approver-credential-out-of-window`. A key log passkey counts only while its record covers `T` (§4.5, in
  `keys_at` and `keysAt`).
  The issuer chooses `P.iat`, so a back-dated approval falls inside the window.
- **The design adds.** The witness statement gives the witnessed time, and the window is checked at that time too
  (§4.3, new). Renewal (S45) is a new credential with a new `exp`, approved like any other.
- **What is left.** Nothing beyond the witness questions ([Q6](#q6), [Q7](#q7)).
- **In the model.** An organisation passkey speaks for its holder only while a credential the issuer signed for it
  is in force (`speaks` in `chain.qnt`). A trust anchor passkey has no `exp` in `chain.qnt`. Only its removal
  retires it (`speaks`, `logActiveAt`). The expiry of a trust anchor seat is modelled in `keylog.qnt`. `anchors`
  gives the times a verifier checks: `iat`, and with a witness the witnessed time of signing. Without the witness
  (`chainExpiry` against `chainExpiryNoWitness`) the approval properties break, but every shortest run goes through
  a removal, as in `chainRemovalsNoWitness`, not through a lapse. The pair does not show the lapsed case apart.

<!-- mves:begin group-ch-expiry -->
Scenarios of this group, in `chain`:

- [S43](#s43), attack: A passkey approves after it stopped speaking for its holder: removed, revoked, replaced, lapsed or offboarded.
- [S45](#s45), honest: A credential in the chain reaches the end of its validity and is renewed, or lapses.

Drawn in: [Removals in the credential chain](passkey-evidence-states.md#removals-in-the-credential-chain), [Replacing a passkey](passkey-evidence-states.md#replacing-a-passkey), [Expiry and renewal](passkey-evidence-states.md#expiry-and-renewal), [Offboarding an organisation](passkey-evidence-states.md#offboarding-an-organisation).

The rules and options that close them, as the register names them, with every pair of modules that differ in one of them alone: the pairs planned to break a property of these scenarios, the controls planned to show no effect, and the pairs without a planned verdict:

| Rule | Status | Pair (with, without) | Result |
| --- | --- | --- | --- |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainCombinedRemovalRuleOnly` against `chainCombinedWitness` | no shown effect at these bounds: `chainCombinedWitness` breaks nothing that `chainCombinedRemovalRuleOnly` keeps; both recorded |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainCombinedRules` against `chainCombinedSuccessorRule` | not for these scenarios (other properties, or constants they do not need): breaks `removedOrgAdminApprovesNothingNew`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive` |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainCombinedFullRules` against `chainCombinedFullSuccessorRule` | not for these scenarios (other properties, or constants they do not need): breaks `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive` |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainCombinedFullRemovalRuleOnly` against `chainCombinedFull` | no shown effect at these bounds: `chainCombinedFull` breaks nothing that `chainCombinedFullRemovalRuleOnly` keeps; both recorded |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainRemovals` against `chainRemovalsNoRuleB` | breaks without it: `approvalsSignedWithAuthority` |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainTwoAdminsOneTick` against `chainTwoAdminsNoRuleBOneTick` | breaks without it: `approvalsSignedWithAuthority` |
| [`WitnessOrder`](#rule-chain-WitnessOrder) | design | `chainRemovals` against `chainRemovalsByTimestamp` | breaks without it: `approvalsSignedWithAuthority` |
| [`WitnessOrder`](#rule-chain-WitnessOrder) | design | `chainRemovals` against `chainRemovalsByTimestampInclusive` | breaks without it: `approvalsSignedWithAuthority` |
| [`Witness`](#rule-chain-Witness) | design | `chainCombinedWitness` against `chainCombinedFresh` | not for these scenarios (other properties, or constants they do not need): breaks `trustAnchorAuthorityNeedsActiveAdmin` |
| [`Witness`](#rule-chain-Witness) | design | `chainCombinedFull` against `chainCombinedFullNoWitness` | not for these scenarios (other properties, or constants they do not need): breaks `trustAnchorAuthorityNeedsActiveAdmin`, `removedOrgAdminApprovesNothingNew`, `publishedRevocationIsHonoured` |
| [`Witness`](#rule-chain-Witness) | design | `chainCombinedRules` against `chainCombinedRulesNoWitness` | not for these scenarios (other properties, or constants they do not need): breaks `removedOrgAdminApprovesNothingNew`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive` |
| [`Witness`](#rule-chain-Witness) | design | `chainCombinedFullRules` against `chainCombinedFullRulesNoWitness` | not for these scenarios (other properties, or constants they do not need): breaks `trustAnchorAuthorityNeedsActiveAdmin`, `removedOrgAdminApprovesNothingNew`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive`, `publishedRevocationIsHonoured` |
| [`Witness`](#rule-chain-Witness) | design | `chainRemovals` against `chainRemovalsNoWitness` | breaks without it: `approvalsSignedWithAuthority` |
| [`Witness`](#rule-chain-Witness) | design | `chainExpiry` against `chainExpiryNoWitness` | breaks without it: `approvalsSignedWithAuthority` |
| [`SuccessorRetires`](#rule-chain-SuccessorRetires) | design | `chainCombinedSuccessorRule` against `chainCombinedWitness` | no shown effect at these bounds: `chainCombinedWitness` breaks nothing that `chainCombinedSuccessorRule` keeps; both recorded |
| [`SuccessorRetires`](#rule-chain-SuccessorRetires) | design | `chainCombinedRules` against `chainCombinedRemovalRuleOnly` | not for these scenarios (other properties, or constants they do not need): breaks `removedOrgAdminApprovesNothingNew`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive` |
| [`SuccessorRetires`](#rule-chain-SuccessorRetires) | design | `chainCombinedFullRules` against `chainCombinedFullRemovalRuleOnly` | not for these scenarios (other properties, or constants they do not need): breaks `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive` |
| [`SuccessorRetires`](#rule-chain-SuccessorRetires) | design | `chainCombinedFullSuccessorRule` against `chainCombinedFull` | no shown effect at these bounds: `chainCombinedFull` breaks nothing that `chainCombinedFullSuccessorRule` keeps; both recorded |
| [`SuccessorRetires`](#rule-chain-SuccessorRetires) | design | `chainRotation` against `chainRotationNoRuleA` | breaks without it: `approvalsSignedWithAuthority` |
| [`OrgRemovalRetires`](#rule-chain-OrgRemovalRetires) | design | `chainOffboarding` against `chainOffboardingNoRuleC` | breaks without it: `approvalsSignedWithAuthority` |

Each property of these scenarios, in the modules that check it with the constants a scenario needs:

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. | [`approvalsSignedWithAuthority`](#property-approvalsSignedWithAuthority) | guarantee | breaks in `chainRemovalsNoRuleB`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainRotationNoRuleA`, `chainExpiryNoWitness`, `chainOffboardingNoRuleC`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderOrgAdminOneTick`<br>holds in `chainRemovals`, `chainRemovalsJunkCounted`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainOffboarding`, `chainTwoAdminsOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| O1's admin credential is renewed. | `anAdminCredentialIsRenewed` | observation | reached in `chainExpiry`, `chainAllOneTick`<br>does not finish at these bounds: `chainAll` |
| O1's admin credential lapses without a renewal. | `anAdminCredentialLapses` | observation | reached in `chainExpiry`<br>never reached in `chainAllOneTick`<br>does not finish at these bounds: `chainAll` |
<!-- mves:end group-ch-expiry -->

<a id="ch-offboard"></a>

### An organisation is offboarded

**Scenarios** S47, S48, and S43 for an offboarded organisation. **Chart:** [offboarding an organisation][c-chain-offboarding], control
`chainOffboardingNoRuleC`.

- **The attack.** An admin of an offboarded organisation approves a new member (S48).
- **Today.** Nothing a verifier checks. A revocation of O1's organisation credential leaves its admins' and members'
  credentials as they are, and a verifier of a member chain never sees the organisation credential. §4.3
  "Offboarding" asks that an offboarding revoke them all with it, and asks the issuer and the revocation registry
  operator to refuse to act through them afterwards. An operator that skips this is not stopped.
- **The design adds.** Rule (c): a witnessed revocation of O1's organisation credential retires O1's approver
  credentials for what the witness logs after it (`OrgRemovalRetires`). The logged removal must itself record that
  its target is the organisation credential of O1.
- **What is left.** Which fields of the instruction carry the kind and the subject of the target ([Q8](#q8)).
- **In the model.** The model assumes that the witness log carries both fields: `orgRemovedBefore` in `chain.qnt`
  reads them off the logged instruction's target.

<!-- mves:begin group-ch-offboard -->
Scenarios of this group, in `chain`:

- [S43](#s43), attack: A passkey approves after it stopped speaking for its holder: removed, revoked, replaced, lapsed or offboarded.
- [S47](#s47), honest: A trust anchor admin offboards an organisation.
- [S48](#s48), attack: An admin of an offboarded organisation approves a new member.

Drawn in: [Removals in the credential chain](passkey-evidence-states.md#removals-in-the-credential-chain), [Replacing a passkey](passkey-evidence-states.md#replacing-a-passkey), [Expiry and renewal](passkey-evidence-states.md#expiry-and-renewal), [Offboarding an organisation](passkey-evidence-states.md#offboarding-an-organisation).

The rules and options that close them, as the register names them, with every pair of modules that differ in one of them alone: the pairs planned to break a property of these scenarios, the controls planned to show no effect, and the pairs without a planned verdict:

| Rule | Status | Pair (with, without) | Result |
| --- | --- | --- | --- |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainCombinedRemovalRuleOnly` against `chainCombinedWitness` | no shown effect at these bounds: `chainCombinedWitness` breaks nothing that `chainCombinedRemovalRuleOnly` keeps; both recorded |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainCombinedRules` against `chainCombinedSuccessorRule` | not for these scenarios (other properties, or constants they do not need): breaks `removedOrgAdminApprovesNothingNew`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive` |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainCombinedFullRules` against `chainCombinedFullSuccessorRule` | not for these scenarios (other properties, or constants they do not need): breaks `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive` |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainCombinedFullRemovalRuleOnly` against `chainCombinedFull` | no shown effect at these bounds: `chainCombinedFull` breaks nothing that `chainCombinedFullRemovalRuleOnly` keeps; both recorded |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainRemovals` against `chainRemovalsNoRuleB` | breaks without it: `approvalsSignedWithAuthority` |
| [`WitnessedRemovals`](#rule-chain-WitnessedRemovals) | design | `chainTwoAdminsOneTick` against `chainTwoAdminsNoRuleBOneTick` | breaks without it: `approvalsSignedWithAuthority` |
| [`WitnessOrder`](#rule-chain-WitnessOrder) | design | `chainRemovals` against `chainRemovalsByTimestamp` | breaks without it: `approvalsSignedWithAuthority` |
| [`WitnessOrder`](#rule-chain-WitnessOrder) | design | `chainRemovals` against `chainRemovalsByTimestampInclusive` | breaks without it: `approvalsSignedWithAuthority` |
| [`Witness`](#rule-chain-Witness) | design | `chainCombinedWitness` against `chainCombinedFresh` | not for these scenarios (other properties, or constants they do not need): breaks `trustAnchorAuthorityNeedsActiveAdmin` |
| [`Witness`](#rule-chain-Witness) | design | `chainCombinedFull` against `chainCombinedFullNoWitness` | not for these scenarios (other properties, or constants they do not need): breaks `trustAnchorAuthorityNeedsActiveAdmin`, `removedOrgAdminApprovesNothingNew`, `publishedRevocationIsHonoured` |
| [`Witness`](#rule-chain-Witness) | design | `chainCombinedRules` against `chainCombinedRulesNoWitness` | not for these scenarios (other properties, or constants they do not need): breaks `removedOrgAdminApprovesNothingNew`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive` |
| [`Witness`](#rule-chain-Witness) | design | `chainCombinedFullRules` against `chainCombinedFullRulesNoWitness` | not for these scenarios (other properties, or constants they do not need): breaks `trustAnchorAuthorityNeedsActiveAdmin`, `removedOrgAdminApprovesNothingNew`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive`, `publishedRevocationIsHonoured` |
| [`Witness`](#rule-chain-Witness) | design | `chainRemovals` against `chainRemovalsNoWitness` | breaks without it: `approvalsSignedWithAuthority` |
| [`Witness`](#rule-chain-Witness) | design | `chainExpiry` against `chainExpiryNoWitness` | breaks without it: `approvalsSignedWithAuthority` |
| [`SuccessorRetires`](#rule-chain-SuccessorRetires) | design | `chainCombinedSuccessorRule` against `chainCombinedWitness` | no shown effect at these bounds: `chainCombinedWitness` breaks nothing that `chainCombinedSuccessorRule` keeps; both recorded |
| [`SuccessorRetires`](#rule-chain-SuccessorRetires) | design | `chainCombinedRules` against `chainCombinedRemovalRuleOnly` | not for these scenarios (other properties, or constants they do not need): breaks `removedOrgAdminApprovesNothingNew`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive` |
| [`SuccessorRetires`](#rule-chain-SuccessorRetires) | design | `chainCombinedFullRules` against `chainCombinedFullRemovalRuleOnly` | not for these scenarios (other properties, or constants they do not need): breaks `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive` |
| [`SuccessorRetires`](#rule-chain-SuccessorRetires) | design | `chainCombinedFullSuccessorRule` against `chainCombinedFull` | no shown effect at these bounds: `chainCombinedFull` breaks nothing that `chainCombinedFullSuccessorRule` keeps; both recorded |
| [`SuccessorRetires`](#rule-chain-SuccessorRetires) | design | `chainRotation` against `chainRotationNoRuleA` | breaks without it: `approvalsSignedWithAuthority` |
| [`OrgRemovalRetires`](#rule-chain-OrgRemovalRetires) | design | `chainOffboarding` against `chainOffboardingNoRuleC` | breaks without it: `approvalsSignedWithAuthority`, `offboardedOrganisationApprovesNothingNew` |

Each property of these scenarios, in the modules that check it with the constants a scenario needs:

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. | [`approvalsSignedWithAuthority`](#property-approvalsSignedWithAuthority) | guarantee | breaks in `chainRemovalsNoRuleB`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainRotationNoRuleA`, `chainExpiryNoWitness`, `chainOffboardingNoRuleC`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderOrgAdminOneTick`<br>holds in `chainRemovals`, `chainRemovalsJunkCounted`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainOffboarding`, `chainTwoAdminsOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| A trust anchor admin offboards O1. | `anOrganisationIsOffboarded` | observation | reached in `chainOffboarding`, `chainAllOneTick`<br>does not finish at these bounds: `chainAll` |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | [`offboardedOrganisationApprovesNothingNew`](#property-offboardedOrganisationApprovesNothingNew) | guarantee | breaks in `chainOffboardingNoRuleC`<br>holds in `chainOffboarding`, `chainAllOneTick`, where `anOrganisationIsOffboarded` is reached<br>does not finish at these bounds: `chainAll` |
<!-- mves:end group-ch-offboard -->

<a id="ch-insider"></a>

### An insider among the organisation or trust anchor admins

**Scenarios** S49, S51, S53. **Charts:** [one passkey that signs what the operator shows it][c-chain-insiders] and
[an insider among the trust anchor admins, with two approvals needed][c-chain-insider-ta].

- **The attack.** A trust anchor insider onboards an organisation of the operator (S51). An insider among O1's
  admins seats the operator as a further admin of O1, whose passkey then approves members (S49). An insider among
  O2's admins approves a member or an admin of O1 (S53).
- **Today.**
  - A credential carries exactly one evidence object, so one trust anchor admin approves an organisation credential
    and an organisation admin's seat (§4.1, §4.3 step 7). `_verify_payload_chain` and `verifyPayloadChain` require
    exactly one.
  - The authority check: a member credential of organisation `org` needs an admin whose organisation is `org`, or a
    trust anchor admin for an admin credential (§4.3 step 7). `_check_authority` and `checkAuthority` fail an O2
    admin's approval of an O1 member with `approver-wrong-organisation`. Within O1 the check passes.
- **The design adds.** The design's m-of-n covers key log entries only. For S51, the rule `TaQuorum`, decided in [Q10](#q10): m trust
  anchor admins approve, two in the models. S53 needs nothing new. An insider among O2's admins gets nothing
  in O1 to verify.
- **What is left.** S49: the harm stays inside the organisation, and removing the admin and what they approved
  undoes it. No rule closes it.
- **The issuer lags the verifier.** The issuer checks that an approver's passkey speaks for its holder
  (`issuerChecksApproverStatus` in `chain.qnt`); it does not read the witnessed log that the verifier reads. An
  insider makes the two differ. O1's insider passkey B0 endorses a successor of B's admin credential with the
  operator's passkey, and rule (a) retires B's credential for the verifier. The issuer still signs what B0 approves
  and still carries out B0's removals. Those credentials do not verify, B's removal of member C counts for the issuer
  but not for the verifier, and C's passkey, removed for the issuer and so usable by the operator in the model,
  endorses a copy of C's credential that verifies.
  A trust anchor insider's removal of O1's admin does the same from the other side: it counts for the verifier, and
  the issuer goes on signing through B0. The properties are `everyIssuerCheckedCredentialVerifies`,
  `issuerSignedCredentialsVerify`, `removalsCountExactlyWhenAuthorised` and `operatorCredentialsNeedInsider`. An
  issuer that checks the approver against the witnessed log, as the verifier does, removes the difference; that
  issuer is not modelled.
- **In the model.** `memberRule` in `chain.qnt` is the authority check. The co-signer G0 is never removed, and
  `cosigned` checks G0 with `logActive`, so whether a removed co-signer still counts is not modelled ([Q10](#q10)).
- **Reading the block.** `chainInsiderNone` is the base of the attacker pairs: `chainInsiderOrgAdmin` and
  `chainInsiderOtherOrganisation` each add one insider (`Insiders`), whose attacks are the observations
  `anInsiderSeatsTheOperator` and `theOperatorsAdminSeatApproves`, and `anotherOrganisationsAdminApprovesInO1`. In
  `chainInsiderTrustAnchor` the attack is the observation `aRogueOrganisationIsOnboarded`. No rule closes what an
  insider's own passkey approves inside its organisation, so the block lists these observations, not a rule.

<!-- mves:begin group-ch-insider -->
Scenarios of this group, in `chain`:

- [S49](#s49), attack, open: An organisation admin's passkey signs what the operator shows it.
- [S51](#s51), attack: A trust anchor admin's passkey signs what the operator shows it.
- [S53](#s53), attack: An admin of another organisation signs what the operator shows it: a member or an admin of O1.

Drawn in: [One passkey that signs what the operator shows it](passkey-evidence-states.md#one-passkey-that-signs-what-the-operator-shows-it), [An insider among the trust anchor admins, with two approvals needed](passkey-evidence-states.md#an-insider-among-the-trust-anchor-admins-with-two-approvals-needed).

The rules and options that close them, as the register names them, with every pair of modules that differ in one of them alone: the pairs planned to break a property of these scenarios, the controls planned to show no effect, and the pairs without a planned verdict:

| Rule | Status | Pair (with, without) | Result |
| --- | --- | --- | --- |
| [`TaQuorum`](#rule-chain-TaQuorum) | design | `chainInsiderTrustAnchorQuorumOneTickOneMove` against `chainInsiderTrustAnchorOneTickOneMove` | breaks without it: `trustAnchorInsiderApprovesNothingAlone` |

Each property of these scenarios, in the modules that check it with the constants a scenario needs:

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. | [`operatorCredentialsNeedInsider`](#property-operatorCredentialsNeedInsider) | guarantee | breaks in `chainInsiderOrgAdminOneTick`<br>does not finish at these bounds: `chainInsiderOrgAdmin` |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. | [`organisationInsiderStaysInOrganisation`](#property-organisationInsiderStaysInOrganisation) | guarantee | holds in `chainInsiderOrgAdminOneTick`, `chainInsiderOtherOrganisationOneTick`<br>does not finish at these bounds: `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation` |
| The insider's passkey seats the operator as an admin of O1. | `anInsiderSeatsTheOperator` | observation | reached in `chainInsiderOrgAdminOneTick`<br>does not finish at these bounds: `chainInsiderOrgAdmin` |
| The operator's passkey approves a member through that seat. | `theOperatorsAdminSeatApproves` | observation | reached in `chainInsiderOrgAdminOneTick`<br>does not finish at these bounds: `chainInsiderOrgAdmin` |
| No verified credential the issuer did not check rests on a trust anchor passkey. | [`trustAnchorInsiderApprovesNothingAlone`](#property-trustAnchorInsiderApprovesNothingAlone) | guarantee | breaks in `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorOneTickOneMove`<br>holds in `chainInsiderTrustAnchorQuorumOneTickOneMove`<br>does not finish at these bounds: `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum` |
| The insider's passkey onboards an organisation of the operator. | `aRogueOrganisationIsOnboarded` | observation | reached in `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorOneTickOneMove`<br>does not finish at these bounds: `chainInsiderTrustAnchor` |
| The insider's passkey approves a member or an admin of O1. | `anotherOrganisationsAdminApprovesInO1` | observation | reached in `chainInsiderOtherOrganisationOneTick`<br>does not finish at these bounds: `chainInsiderOtherOrganisation` |
<!-- mves:end group-ch-insider -->

<a id="ch-crset"></a>

### A split view of the CRSet

**Scenario** S21. **Chart:** none, because no module with a state graph has a CRSet.

- **The attack.** The operator serves a fresh verifier a CRSet history that leaves out a published revocation.
- **Today.** A verifier does not consult the CRSet for an approver credential (§4.3 step 5.2), and §7 lists the
  revocation snapshot chain as not covered.
- **With the CRSet options.** CRSet pinning keeps a published revocation honoured for a current verifier without the
  witness (`CrsetPinning`, see [Options the design leaves out](#options-the-design-leaves-out)). The design leaves both
  options out.
- **Reading the block.** `publishedRevocationIsHonoured` is definitional: it restates what a verifier that knows the
  CRSet does. Pinning the CRSet helps only a current verifier. For a fresh one the witness carries it (`knowsCrset` in
  `chain.qnt`). In the model the option matters only for a current verifier without the witness:
  `chainCombinedCrsetNoPinning` is planned to break `publishedRevocationIsHonoured`, which `chainCombinedCrset` keeps.
  No scenario of the catalogue needs it, since S21 needs a fresh verifier.

<!-- mves:begin group-ch-crset -->
Scenarios of this group, in `chain`:

- [S21](#s21), attack: The operator serves a CRSet history without a published revocation (split view).

No chart draws these scenarios.

The rules and options that close them, as the register names them, with every pair of modules that differ in one of them alone: the pairs planned to break a property of these scenarios, the controls planned to show no effect, and the pairs without a planned verdict:

| Rule | Status | Pair (with, without) | Result |
| --- | --- | --- | --- |
| [`Witness`](#rule-chain-Witness) | design | `chainCombinedWitness` against `chainCombinedFresh` | not for these scenarios (other properties, or constants they do not need): breaks `trustAnchorAuthorityNeedsActiveAdmin` |
| [`Witness`](#rule-chain-Witness) | design | `chainCombinedFull` against `chainCombinedFullNoWitness` | breaks without it: `publishedRevocationIsHonoured` |
| [`Witness`](#rule-chain-Witness) | design | `chainCombinedRules` against `chainCombinedRulesNoWitness` | not for these scenarios (other properties, or constants they do not need): breaks `removedOrgAdminApprovesNothingNew`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive` |
| [`Witness`](#rule-chain-Witness) | design | `chainCombinedFullRules` against `chainCombinedFullRulesNoWitness` | breaks without it: `publishedRevocationIsHonoured` |
| [`Witness`](#rule-chain-Witness) | design | `chainRemovals` against `chainRemovalsNoWitness` | not for these scenarios (other properties, or constants they do not need): breaks `trustAnchorAuthorityNeedsActiveAdmin`, `removedOrgAdminApprovesNothingNew`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive`, `approvalsSignedWithAuthority`, `removalsCountExactlyWhenAuthorised`, `operatorCredentialsNeedInsider`, `trustAnchorInsiderApprovesNothingAlone` |
| [`Witness`](#rule-chain-Witness) | design | `chainExpiry` against `chainExpiryNoWitness` | not for these scenarios (other properties, or constants they do not need): breaks `trustAnchorAuthorityNeedsActiveAdmin`, `removedOrgAdminApprovesNothingNew`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive`, `approvalsSignedWithAuthority`, `removalsCountExactlyWhenAuthorised`, `operatorCredentialsNeedInsider`, `trustAnchorInsiderApprovesNothingAlone` |

Each property of these scenarios, in the modules that check it with the constants a scenario needs:

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| No verified credential the issuer did not check is approved through an approver credential (or endorsed through a predecessor) whose CRSet entry a published snapshot revoked at or before the credential's `iat`. | [`publishedRevocationIsHonoured`](#property-publishedRevocationIsHonoured) | guarantee | breaks in `chainCombinedCrsetFresh`, `chainCombinedFullNoWitness`, `chainCombinedFullRulesNoWitness`<br>holds in `chainCombinedFull`, `chainCombinedFullRules`, `chainCombinedFullRemovalRuleOnly`, `chainCombinedFullSuccessorRule` |
<!-- mves:end group-ch-crset -->

### Signing keys

No scenario ID and no chart: the models take DID documents as given.

- **The attack.** A compromised signing key must be withdrawn, but withdrawing it breaks what it signed.
- **Today.** A verifier resolves the issuer's DID document as it is now (§2, §4.3 step 1). `verify_did_signed_jwt`
  and `verifyDidSignedJwt` fail a key that is no longer listed with `issuer-key-not-found`. The verifier tests
  `TestSigningKeyRotation` in `tests/python/harbour/test_evidence.py` and "signing key rotation" in
  `tests/typescript/harbour/evidence.test.ts` show three cases. A key added beside the old one keeps everything
  valid. An issuer key no longer listed fails that issuer's credentials with `issuer-key-not-found` at depth 0. A
  trust anchor signing key no longer listed that signed a key log entry fails the replay first, with
  `key-log-invalid`, and every chain with it.
- **A chain at a greater depth.** Argued from §4.3 step 8, not tested: a credential that embeds such an approver
  credential fails with `issuer-key-not-found` at that depth, because step 8 verifies an approver credential from
  step 1.
- **The design adds.** Nothing. A trust anchor signing key cannot be withdrawn while the log holds an entry it
  signed, and §2 of the spec says so.
- **What is left.** How to retire a signing key ([Q13](#q13)).

### Scenario by scenario

For every attack and failure of the catalogue, this table gives the rules whose absence lets a property of the
scenario break. What in the credential model carries each rule is in the rule's row. "Closed by" says "open" with a
sentence where no rule of the design closes the scenario, and "not shown yet" with the pair of modules that will show
a rule for it where no record shows one yet.

<!-- mves:begin resolved -->
| ID | Scenario | Closed by | The property that breaks without it |
| --- | --- | --- | --- |
| [S13](#s13) | Every trust anchor admin credential lapses (person loss, expiry) | [Self-approval only in the first entry. Later, with no admin passkey active, only the recovery keys the first entry names seat an admin](#rule-keylog-Bootstrap) (`Bootstrap`): both recorded: `logDesignRecovery` against `logDesignGenesisOnly`; `logDesignGenesisOnly` breaks nothing that `logDesignRecovery` keeps | not shown yet |
| [S14](#s14) | The operator delays or skips the CRSet publish after a rotation or removal and uses the retired passkey meanwhile | [Rule (a): a witnessed successor retires its predecessor](#rule-chain-SuccessorRetires) (`SuccessorRetires`)<br>[Rule (b): a witnessed removal retires the removed credential](#rule-chain-WitnessedRemovals) (`WitnessedRemovals`)<br>[A witness logs every credential and every removal instruction in order, and cosigns the key log heads](#rule-chain-Witness) (`Witness`) | `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive` |
| [S15](#s15) | The operator alone seats a trust anchor admin | [Self-approval only in the first entry. Later, with no admin passkey active, only the recovery keys the first entry names seat an admin](#rule-keylog-Bootstrap) (`Bootstrap`)<br>[A verifier accepts only a log that starts with the first entry it is configured with and extends the head it accepted before](#rule-keylog-Pinning) (`Pinning`)<br>[A witness cosigns every head of the key log, only as an extension of the head it cosigned before and at the time it is shown](#rule-keylog-Witness) (`Witness`) | `operatorAloneSeatsNoAdmin`, `operatorSeatsNoAdmin` |
| [S16](#s16) | The operator alone removes admin passkeys to reopen the bootstrap | [A `passkey_revoked` entry carries a passkey approval](#rule-keylog-SignedPkRevoked) (`SignedPkRevoked`)<br>[Self-approval only in the first entry. Later, with no admin passkey active, only the recovery keys the first entry names seat an admin](#rule-keylog-Bootstrap) (`Bootstrap`) | `operatorAloneCannotEmptyAdmins`, `operatorRemovesNoAdmin` |
| [S17](#s17) | The operator alone forges a member or organisation credential | [The verifier verifies the chain of every embedded approver credential up to the key log](#rule-chain-VerifyApproverChain) (`VerifyApproverChain`)<br>[Trust anchor authority comes from the key log alone, never from an approver credential](#rule-chain-TaViaCredential) (`TaViaCredential`) | `noMemberWithoutOrgAdminPasskey`, `operatorCredentialsNeedInsider`, `noOrganisationWithoutTrustAnchorPasskey` |
| [S18](#s18) | The operator and one former trust anchor admin back-date a seat | [A witness cosigns every head of the key log, only as an extension of the head it cosigned before and at the time it is shown](#rule-keylog-Witness) (`Witness`)<br>[The approving passkey is active at the entry's `at`, not only at the credential's `iat`](#rule-keylog-CheckAtLogTime) (`CheckAtLogTime`) | `removalNotYetSeenIsWithheld`, `removedAdminApprovesNothingNew` |
| [S19](#s19) | The operator holds m former admins' passkeys | [A witness cosigns every head of the key log, only as an extension of the head it cosigned before and at the time it is shown](#rule-keylog-Witness) (`Witness`)<br>[The approving passkey is active at the entry's `at`, not only at the credential's `iat`](#rule-keylog-CheckAtLogTime) (`CheckAtLogTime`) | `removalNotYetSeenIsWithheld` |
| [S20](#s20) | The operator serves a forked key log | [A verifier accepts only a log that starts with the first entry it is configured with and extends the head it accepted before](#rule-keylog-Pinning) (`Pinning`)<br>[A witness cosigns every head of the key log, only as an extension of the head it cosigned before and at the time it is shown](#rule-keylog-Witness) (`Witness`) | `pinnedVerifierRejectsFork`, `acceptedLogDropsNothing`, `acceptedLogIsComplete` |
| [S21](#s21) | The operator serves a CRSet history without a published revocation (split view) | [A witness logs every credential and every removal instruction in order, and cosigns the key log heads](#rule-chain-Witness) (`Witness`) | `publishedRevocationIsHonoured` |
| [S22](#s22) | The operator back-dates an approval by a passkey that no longer speaks for its role | [Rule (a): a witnessed successor retires its predecessor](#rule-chain-SuccessorRetires) (`SuccessorRetires`)<br>[Rule (b): a witnessed removal retires the removed credential](#rule-chain-WitnessedRemovals) (`WitnessedRemovals`)<br>[A witness logs every credential and every removal instruction in order, and cosigns the key log heads](#rule-chain-Witness) (`Witness`) | `approvalsSignedWhileActive` |
| [S23](#s23) | The operator withholds a trust anchor admin's removal from a fresh verifier | [A witness cosigns every head of the key log, only as an extension of the head it cosigned before and at the time it is shown](#rule-keylog-Witness) (`Witness`)<br>[The approving passkey is active at the entry's `at`, not only at the credential's `iat`](#rule-keylog-CheckAtLogTime) (`CheckAtLogTime`)<br>[A witness logs every credential and every removal instruction in order, and cosigns the key log heads](#rule-chain-Witness) (`Witness`) | `removalNotYetSeenIsWithheld`, `trustAnchorAuthorityNeedsActiveAdmin` |
| [S24](#s24) | A revocation instruction names a forged target | [A revocation instruction needs an authorised signer and a target credential whose own chain verifies](#rule-chain-InstructionRules) (`InstructionRules`) | `instructionNeedsAuthority` |
| [S25](#s25) | A retired (rotated or lost) passkey endorses a new credential | [Rule (a): a witnessed successor retires its predecessor](#rule-chain-SuccessorRetires) (`SuccessorRetires`)<br>[Rule (b): a witnessed removal retires the removed credential](#rule-chain-WitnessedRemovals) (`WitnessedRemovals`)<br>[A witness logs every credential and every removal instruction in order, and cosigns the key log heads](#rule-chain-Witness) (`Witness`) | `retiredPasskeyEndorsesNothing` |
| [S26](#s26) | A removed organisation admin approves a member | [Rule (b): a witnessed removal retires the removed credential](#rule-chain-WitnessedRemovals) (`WitnessedRemovals`)<br>[A witness logs every credential and every removal instruction in order, and cosigns the key log heads](#rule-chain-Witness) (`Witness`)<br>[Organisation admins approve only through a key log of their organisation](#rule-chain-OrgLogs) (`OrgLogs`, an option) | `removedOrgAdminApprovesNothingNew` |
| [S27](#s27) | A removed trust anchor admin approves through an approver credential | [Trust anchor authority comes from the key log alone, never from an approver credential](#rule-chain-TaViaCredential) (`TaViaCredential`) | `trustAnchorAuthorityNeedsActiveAdmin` |
| [S28](#s28) | An endorsement changes more than the passkeys | no rule constant of the models: its group says which check closes it | none |
| [S29](#s29) | The operator logs a successor its passkey cannot endorse, to retire an honest approver credential | [Rule (a) counts only a successor whose own chain verifies](#rule-chain-SuccessorMustVerify) (`SuccessorMustVerify`) | `issuerSignedCredentialsVerify` |
| [S33](#s33) | One admin's two passkeys fill a quorum of two | [A quorum counts admins, each once, whatever the number of their passkeys](#rule-keylog-QuorumByPerson) (`QuorumByPerson`) | `quorumCountsAdmins` |
| [S34](#s34) | One admin's passkey removes another admin's passkey with a `passkey_revoked` entry, where removing the admin needs m | [Removing another admin's passkey needs the approvals of a removal](#rule-keylog-PkRevNeedsQuorum) (`PkRevNeedsQuorum`) | `operatorRemovesNoAdmin` |
| [S35](#s35) | A passkey its owner replaced approves an entry | [The approving passkey is active at the entry's `at`, not only at the credential's `iat`](#rule-keylog-CheckAtLogTime) (`CheckAtLogTime`)<br>[A witness cosigns every head of the key log, only as an extension of the head it cosigned before and at the time it is shown](#rule-keylog-Witness) (`Witness`) | `replacedPasskeyApprovesNothing` |
| [S36](#s36) | A current admin's passkey signs what the operator shows it: misled by the approval screen or a batch, robbed, or disloyal | [m = 2 admins approve an entry of the security layer](#rule-keylog-Quorum) (`Quorum`)<br>[Seating, demoting and revoking a trust anchor admin needs m approvals](#rule-keylog-QuorumAdminChanges) (`QuorumAdminChanges`)<br>[A quorum counts admins, each once, whatever the number of their passkeys](#rule-keylog-QuorumByPerson) (`QuorumByPerson`)<br>[Removing another admin's passkey needs the approvals of a removal](#rule-keylog-PkRevNeedsQuorum) (`PkRevNeedsQuorum`)<br>[A `revocation` entry removes the admin the revoked credential was logged for, whichever credential they hold now](#rule-keylog-RevokeRemovesHolder) (`RevokeRemovesHolder`) | `unchangedQuorumKeepsLogHonest`, `acceptedLogIsHonest`, `acceptedStateIsHonest`, `operatorChangesNoThreshold` |
| [S37](#s37) | As many admins as m sign what the operator shows them | open: m admins are the quorum. Nothing in a log entry tells an approval the admins meant from one they were misled into. | none |
| [S38](#s38) | The operator holds recovery shares | open: As many recovery shares as m in the operator's hands is beyond the assumption: m shares recover alone. One share is S58. | none |
| [S39](#s39) | The admins lower m to the number of passkeys or recovery shares the operator can sign with | [m is never below 2: no single admin and no single stolen passkey acts on the security layer](#rule-keylog-MinQuorum) (`MinQuorum`) | `loweredQuorumKeepsLogHonest` |
| [S40](#s40) | The operator logs an entry again: a change of m, a revocation, a passkey removal | [Nothing signed is logged twice: a credential by its `jti`, an instruction by its `nonce`](#rule-keylog-LoggedOnce) (`LoggedOnce`) | `nothingIsLoggedTwice` |
| [S41](#s41) | Fewer admins than m have a passkey left | [m recovery shareholders seat someone without an active passkey while fewer admins than m have one, not only once none has](#rule-keylog-RecoveryBelowQuorum) (`RecoveryBelowQuorum`) | `quorumCanBeRestored` |
| [S43](#s43) | A passkey approves after it stopped speaking for its holder: removed, revoked, replaced, lapsed or offboarded | [Rule (b): a witnessed removal retires the removed credential](#rule-chain-WitnessedRemovals) (`WitnessedRemovals`)<br>[The witness's order, not the timestamps, decides whether a trust anchor admin signed before their removal](#rule-chain-WitnessOrder) (`WitnessOrder`)<br>[A witness logs every credential and every removal instruction in order, and cosigns the key log heads](#rule-chain-Witness) (`Witness`)<br>[Rule (a): a witnessed successor retires its predecessor](#rule-chain-SuccessorRetires) (`SuccessorRetires`)<br>[Rule (c): a witnessed removal of an organisation credential retires every approver credential of that organisation](#rule-chain-OrgRemovalRetires) (`OrgRemovalRetires`) | `approvalsSignedWithAuthority` |
| [S44](#s44) | The operator logs a removal that nobody with the authority signed, to retire an honest credential | [Rules (b) and (c) count only a removal instruction that verifies](#rule-chain-RemovalMustVerify) (`RemovalMustVerify`) | `everyIssuerCheckedCredentialVerifies`, `removalsCountExactlyWhenAuthorised` |
| [S48](#s48) | An admin of an offboarded organisation approves a new member | [Rule (c): a witnessed removal of an organisation credential retires every approver credential of that organisation](#rule-chain-OrgRemovalRetires) (`OrgRemovalRetires`) | `offboardedOrganisationApprovesNothingNew` |
| [S49](#s49) | An organisation admin's passkey signs what the operator shows it | open: Within their own organisation the admin's passkey approves members and admins. The harm stays inside that organisation, and removing the admin and what they approved undoes it. | none |
| [S50](#s50) | A member's passkey signs what the operator shows it: the revocation of a forged copy that names the member as its holder | [A revocation instruction needs an authorised signer and a target credential whose own chain verifies](#rule-chain-InstructionRules) (`InstructionRules`)<br>[Rules (b) and (c) count only a removal instruction that verifies](#rule-chain-RemovalMustVerify) (`RemovalMustVerify`): no pair shows this yet | `instructionNeedsAuthority` |
| [S51](#s51) | A trust anchor admin's passkey signs what the operator shows it | [m trust anchor admins, two in the models, approve an organisation credential and an organisation admin's seat](#rule-chain-TaQuorum) (`TaQuorum`) | `trustAnchorInsiderApprovesNothingAlone` |
| [S53](#s53) | An admin of another organisation signs what the operator shows it: a member or an admin of O1 | no rule constant of the models: its group says which check closes it | none |
| [S54](#s54) | The operator renews an insider's seat: with the insider's passkey, and once the seat lists the operator's passkey, with that alone | [A credential that ends later than its holder's seat needs m approvals, the holder's own renewal included](#rule-keylog-RenewalNeedsQuorum) (`RenewalNeedsQuorum`) | `operatorRenewsNoSeat` |
| [S55](#s55) | A recovery seats one admin, so with m of 2 or more fewer admins than m remain | [m recovery shareholders seat someone without an active passkey while fewer admins than m have one, not only once none has](#rule-keylog-RecoveryBelowQuorum) (`RecoveryBelowQuorum`) | `quorumCanBeRestored` |
| [S56](#s56) | One approval screen or one batch misleads every approving admin at once | open: The operator renders the approval screen, and both verifiers accept a key log entry through a batch path. One misleading screen is a common cause for every admin who approves through it. m admins misled at once are m insiders (S37). The design assumes fewer than m admins are misled (questions 15 and 16). | none |
| [S57](#s57) | A passkey that no longer speaks for its holder signs its own removal, and the operator logs it alone | [A passkey that approves its own `passkey_revoked` entry must be listed and active, like any approver](#rule-keylog-RemovalByActiveKey) (`RemovalByActiveKey`) | `acceptedLogIsHonest`, `operatorRemovesNoAdmin` |
| [S58](#s58) | While no admin passkey is active, the operator holds one recovery share and counts it as one approval of a seat | [Seating, demoting and revoking a trust anchor admin needs m approvals](#rule-keylog-QuorumAdminChanges) (`QuorumAdminChanges`) | `recoverySharesBelowQuorumSeatNobody` |
| [S59](#s59) | A recovery share is lost or leaks; m admins replace it, and the operator cannot replace the shares itself | [m admins replace the recovery shares, so a lost or leaked share does not stay in force](#rule-keylog-ShareRotation) (`ShareRotation`) | `sharesCanBeReplaced` |
| [S60](#s60) | An honest entry that fails on the anchored log is anchored, and no log replays again | [The honest parties build on the anchored log, and no entry that fails on it counts](#rule-keylog-AnchorChecks) (`AnchorChecks`) | `witnessedLogReplays` |
| [S61](#s61) | The admins raise m above the number of recovery shares, every seat lapses, and recovery is out of reach | [Recovery needs a threshold of its own, never above the number of recovery shares, not the m in force](#rule-keylog-RecoveryThreshold) (`RecoveryThreshold`) | `quorumCanBeRestored` |
| [S62](#s62) | The operator locks an insider's seat to its own passkey while m admins are counted, so recovery stays shut and the honest admins are short of m until the seat lapses | [A credential that ends later than its holder's seat needs m approvals, the holder's own renewal included](#rule-keylog-RenewalNeedsQuorum) (`RenewalNeedsQuorum`) | `stallIsBounded` |
| [S63](#s63) | An admin's passkey is removed or their seat lapses, the operator keeps the passkey, and a recovery or a new seat lists it again | [No honest entry lists a passkey again once it is no longer active](#rule-keylog-FreshPasskeys) (`FreshPasskeys`) | `honestEntriesListNoFormerKey` |
<!-- mves:end resolved -->

## Limits the design admits

A limit is a weakness the design states and does not close. Each one below says what happens, what would close it,
and which decision to take. The three limits of the design are properties checked to break in `logAll`
(`LOG_LIMITS` in `plans.mts`): `loweredQuorumKeepsLogHonest`, `operatorRenewsNoSeat` and `quorumCanBeRestored`.
The decided key log is meant to close all three ([Decisions taken](#decisions-taken)), and two more found while
modelling it: an anchored log that no verifier can accept again (S60) and a raised m that strands recovery (S61). The
family `logDecided` checks it, and each of its controls drops one rule: `MinQuorum`, `RenewalNeedsQuorum`,
`RecoveryBelowQuorum`, `RecoveryThreshold`, `ShareRotation`, `AnchorChecks`, or `QuorumByPerson` for the
operator's own share entry, or `FreshPasskeys`. The sections below say which rule closes which limit.

### What the design does not withstand

One more thing in the world or in the operator's hands, and the properties that then break. A pair of modules that
no record shows yet says "not shown yet" and which of its modules is not run yet.

<!-- mves:begin limits -->
| One difference | Shown by | These then break |
| --- | --- | --- |
| The current admins whose passkeys sign what the operator shows them: misled by the approval screen or a batch, robbed, or disloyal: Set(A1, A2) instead of Set(A1) | `logAll` against `logAllTwoInsiders` | `unchangedQuorumKeepsLogHonest` |
| The recovery shareholders whose shares the operator holds: Set(R1, R2) instead of Set(R1) | `logAll` against `logAllTwoShares` | `unchangedQuorumKeepsLogHonest` |
| A current verifier holds the honest heads of every log as of now, a fresh one holds none: Fresh instead of Current | `chainCombinedMinimal` against `chainCombinedFresh` | `trustAnchorAuthorityNeedsActiveAdmin` |
| A current verifier holds the honest heads of every log as of now, a fresh one holds none: Fresh instead of Current | `chainCombinedCrset` against `chainCombinedCrsetFresh` | `trustAnchorAuthorityNeedsActiveAdmin`, `publishedRevocationIsHonoured` |
| The passkeys of current role holders that sign what the operator shows them: misled by the approval screen or a batch, robbed, or disloyal: Set(B0) instead of Set() | `chainInsiderNoneOneTick` against `chainInsiderOrgAdminOneTick` | `noMemberWithoutOrgAdminPasskey`, `removedOrgAdminApprovesNothingNew`, `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive`, `issuerSignedCredentialsVerify`, `approvalsSignedWithAuthority`, `everyIssuerCheckedCredentialVerifies`, `removalsCountExactlyWhenAuthorised`, `operatorCredentialsNeedInsider` |
| The passkeys of current role holders that sign what the operator shows them: misled by the approval screen or a batch, robbed, or disloyal: Set(C0) instead of Set() | `chainInsiderNoneOneTick` against `chainInsiderMemberOneTick` | `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive`, `removalsCountExactlyWhenAuthorised` |
| The passkeys of current role holders that sign what the operator shows them: misled by the approval screen or a batch, robbed, or disloyal: Set(A0) instead of Set() | `chainInsiderNoneOneTick` against `chainInsiderTrustAnchorOneTick` | `noMemberWithoutOrgAdminPasskey`, `trustAnchorAuthorityNeedsActiveAdmin`, `approvalsSignedWhileActive`, `issuerSignedCredentialsVerify`, `everyIssuerCheckedCredentialVerifies`, `trustAnchorInsiderApprovesNothingAlone` |
<!-- mves:end limits -->

<a id="kl-insider"></a>

### Insiders among the trust anchor admins

**Scenarios** S36, S37, S39, S54, S56. **Charts:** [the key log against everything the operator can
do][c-keylog-attacks], controls `logAllTwoInsiders`, `logAllTwoShares` and `logAllQuorum1`, and [an insider's seat,
with m approvals needed for every renewal][c-renewal-quorum].

The design allows one insider, because their own entries break no guarantee (S36). What one insider's passkey still
gives the operator is a seat (S54). As many insiders as m are the quorum (S37, S39, S56).

#### An insider's seat

- **What happens.** The operator adds its own passkey to insider A1's record through an own entry, which needs only
  the insider's approval. It can then remove the insider's own passkey, which locks the insider out. The design
  allows an admin to change their own passkeys alone, so neither step breaks a guarantee. An own entry also renews
  the seat, because every credential carries a new `exp`. Once the seat lists only the operator's passkey, the
  operator renews it with that passkey alone, for as long as it likes (S54).
- **Why the other admins cannot remove the insider.** With two admins and m = 2, a removal of A1 carries A1's own
  approval, so A1's own passkey must still be listed. Once A1 is locked out, the other admins must give m approvals
  without them. So with n = m the operator holds the locked-out seat for as long as it renews it. With three
  admins and m = 2 the other two are m. `logDecidedThreeAdmins` seats three founders and checks that they remove the
  locked-out insider (`aLockedOutInsiderIsRemoved`, [Q12](#q12)).
- **Why recovery does not help.** In the log the operator serves, recovery does not open while the seat is active
  there, because a recovery entry passes only while no admin passkey is active. The honest parties of the model act
  on the honest log, where the seat lapses, so the shareholders recover there. A served log that holds both the
  operator's renewal and the recovery fails the chain check, so a verifier rejects it and fails closed. The operator
  does not get both an accepted log and a closed security layer. This is argued from `appendHonest` and `chainOk` in
  `keylog.qnt`, not run. The model does not stop the shareholders from recovering in that case.
- **The limit.** `operatorRenewsNoSeat`: no credential the operator made ends later than its holder's seat before
  it. A seat for someone who holds none also counts as ending later, so a new seat the operator gets accepted breaks
  it too. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only
  renewals are left. Its premise is a credential the operator made, accepted above the compromise
  (`anOperatorCredentialIsAcceptedAboveTheCompromise`).
- **The observations in `logAll`.** The operator changes an insider's passkeys (`theOperatorChangesAnInsidersPasskeys`)
  and locks the insider out (`anInsiderIsLockedOut`). It renews the locked-out seat with its own passkey alone
  (`theOperatorRenewsALockedOutSeat`). The honest admins remove an insider whose passkeys the operator changed
  (`anInsiderIsRemovedByTheQuorum`). A removal of the locked-out insider (`aLockedOutInsiderIsRemoved`) needs m
  lowered first, which does not fit in three entries, so `logAll` expects it never reached. The
  [chart][c-keylog-attacks] draws the shortest run to each observation reached and to each limit.
- **What closes it.** The rule `RenewalNeedsQuorum`, decided in [Q9](#q9): a credential that ends later than its
  holder's seat needs m approvals, the holder's own renewal included. An admin's own change of passkeys keeps the
  seat's `exp` and still needs their approval alone. Module `logAllRenewalNeedsQuorum` differs from `logAll` in
  that constant alone, and `operatorRenewsNoSeat` is the property of the pair.
  - The operator can still lock A1 out with a change that keeps `exp`. A1's seat then lapses, and the recovery
    shareholders seat an admin (`recoveryFollowsALockout`). The operator may choose such a lockout in `logAll` too,
    so `logAll` declares the observation as well. It shows that recovery follows such a lockout, not what the
    rule adds. What the rule adds is that the operator has no other choice.
  - Honest renewal (S32) needs m admins together (`anAdminCredentialIsRenewed`). An admin can no longer renew their
    own seat alone.
  - Below m a single remaining admin can still rotate a passkey, add or remove a second passkey and remove an own
    passkey, each keeping `exp` (`anEntryIsLoggedBelowQuorum`). They cannot renew, so their seat lapses at its `exp`,
    recovery opens, and it seats one admin.
  - The rule alone closes the renewal only. m can still be lowered, and below m nothing honest seats another admin,
    so the other two limits stay. With n = m nobody removes the locked-out insider. Their seat lapses instead, and
    recovery below m repairs the log.
  - In the decided key log `logDecided` against `logDecidedNoRenewalQuorum` is the pair, and `operatorRenewsNoSeat`
    its property. The other two limits are closed by `MinQuorum` and `RecoveryBelowQuorum`, below.
  - The cost for honest admins: every renewal needs m of them at once. With n = m one absent admin lets every seat
    lapse in turn, and recovery by m shareholders becomes the normal way back, one admin at a time. A key change
    cannot extend a seat either, so an admin who replaces a lost passkey keeps the old `exp`.
- **In the model.** `insidersOwnKeys` in `keylog.qnt` decides what counts as the insider's own entry, by the name of
  the passkey. `approvalOk` lets a recovery entry pass only while no admin passkey is active. `ownRenewal` and
  `needed` decide what the rule counts. The model's operator gives a credential `exp = iat + Validity`, so to
  keep `exp` it dates `iat` back. A real operator sets `exp` directly. That limits which passkey can approve the
  operator's key changes in `logAllRenewalNeedsQuorum`, not its renewals, and is not checked.

#### m insiders, and m lowered

- **What happens.** As many admins as m sign what the operator shows them (S37). They are the quorum, and nothing in
  a log entry tells an approval the admins meant from one they were misled into. The admins may also lower m to the
  number of passkeys or recovery shares the operator holds (S39). A recovery entry needs the m in force, so lowering
  m lowers what the recovery shares need too.
- **One screen misleads every approver (S56).** The authenticator shows no payload. Only the issuer's approval
  screen does (§5.3), and the issuer computes the challenge and shows the screen (§5.4). Both verifiers accept the
  evidence of a key log entry through a batch path: `_verify_logged_assertion` calls
  `_challenge(payload, e, 0, max_path_length)`, and `verifyLoggedAssertion` calls
  `challengeFor(payload, e, 0, maxPathLength)`. So one misleading screen or one batch is a common cause for all m
  approvers of an entry of the security layer, and m admins misled at once are m insiders.
- **The limit.** `loweredQuorumKeepsLogHonest` is `unchangedQuorumKeepsLogHonest` without the condition on m. In
  `logAll` the admins lower m to 1, and insider A1's passkey is then a quorum. Through recovery share R1 the same
  needs both seats lapsed, because a share passes only while no admin passkey is active (argued from `needed` and
  `approvalOk` in `keylog.qnt`).
- **The modules beyond the assumption.** `logAllTwoInsiders`, `logAllTwoShares` and `logAllQuorum1` give the
  operator a quorum from the start, so no log there is above the compromise. So they are no evidence for the
  guarantees stated under that condition (from the constants). `unchangedQuorumKeepsLogHonest` drops the condition,
  and it is the property to read in those three modules.
- **What closes the lowered m.** The rule `MinQuorum`, decided in [Q26](#q26): the replay refuses a change of m below
  2, so the admins cannot lower m to the one insider or the one recovery share the operator holds. `logDecided`
  against `logDecidedNoQuorumFloor` is the pair, and `loweredQuorumKeepsLogHonest` its property. An operator that
  holds two passkeys or two shares is beyond the assumption, as in `logAllTwoInsiders` and `logAllTwoShares`.
- **What narrows m insiders.** Nothing in a log entry closes it. The decisions that narrow it are a recovery
  threshold of its own ([Q11](#q11)), three admins with m = 2 in operation ([Q12](#q12)), no batch path for key log
  entries ([Q15](#q15)) and approvals in a client the approver runs ([Q16](#q16)).

<!-- mves:begin group-kl-insider -->
Scenarios of this group, in `keylog`:

- [S36](#s36), attack: A current admin's passkey signs what the operator shows it: misled by the approval screen or a batch, robbed, or disloyal.
- [S37](#s37), attack, open: As many admins as m sign what the operator shows them.
- [S39](#s39), attack: The admins lower m to the number of passkeys or recovery shares the operator can sign with.
- [S54](#s54), attack: The operator renews an insider's seat: with the insider's passkey, and once the seat lists the operator's passkey, with that alone.
- [S56](#s56), attack, open: One approval screen or one batch misleads every approving admin at once.

Drawn in: [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do), [The decided design: two admins, never stuck](passkey-evidence-states.md#the-decided-design-two-admins-never-stuck), [An insider's seat, with m approvals needed for every renewal](passkey-evidence-states.md#an-insiders-seat-with-m-approvals-needed-for-every-renewal).

The rules and options that close them, as the register names them, with every pair of modules that differ in one of them alone: the pairs planned to break a property of these scenarios, the controls planned to show no effect, and the pairs without a planned verdict:

| Rule | Status | Pair (with, without) | Result |
| --- | --- | --- | --- |
| [`Quorum`](#rule-keylog-Quorum) | design | `logCombinedQuorum` against `logCombinedQuorumK1` | no shown effect at these bounds: `logCombinedQuorumK1` breaks nothing that `logCombinedQuorum` keeps; both recorded |
| [`Quorum`](#rule-keylog-Quorum) | design | `logAll` against `logAllQuorum1` | breaks without it: `unchangedQuorumKeepsLogHonest` |
| [`QuorumAdminChanges`](#rule-keylog-QuorumAdminChanges) | design | `logCombinedQuorum` against `logCombinedQuorumGenesisOnly` | no shown effect at these bounds: `logCombinedQuorumGenesisOnly` breaks nothing that `logCombinedQuorum` keeps; both recorded |
| [`QuorumAdminChanges`](#rule-keylog-QuorumAdminChanges) | design | `logAll` against `logAllQuorumSecurityLayerOnly` | breaks without it: `acceptedLogIsHonest`, `acceptedStateIsHonest`, `operatorChangesNoThreshold`, `unchangedQuorumKeepsLogHonest` |
| [`QuorumByPerson`](#rule-keylog-QuorumByPerson) | design | `logAll` against `logAllQuorumByPasskey` | breaks without it: `acceptedLogIsHonest`, `acceptedStateIsHonest`, `operatorChangesNoThreshold`, `unchangedQuorumKeepsLogHonest` |
| [`QuorumByPerson`](#rule-keylog-QuorumByPerson) | design | `logDecided` against `logDecidedQuorumByPasskey` | breaks without it: `acceptedLogIsHonest`, `acceptedStateIsHonest`, `unchangedQuorumKeepsLogHonest` |
| [`PkRevNeedsQuorum`](#rule-keylog-PkRevNeedsQuorum) | design | `logAll` against `logAllPkRevBySingle` | breaks without it: `acceptedLogIsHonest`, `acceptedStateIsHonest`, `unchangedQuorumKeepsLogHonest` |
| [`RevokeRemovesHolder`](#rule-keylog-RevokeRemovesHolder) | design | `logAll` against `logAllRevokeByJti` | breaks without it: `acceptedStateIsHonest` |
| [`RevokeRemovesHolder`](#rule-keylog-RevokeRemovesHolder) | design | `logReplayRemovalJtiOnly` against `logReplayRemovalByJti` | no shown effect at these bounds: `logReplayRemovalByJti` breaks nothing that `logReplayRemovalJtiOnly` keeps; both recorded |
| [`MinQuorum`](#rule-keylog-MinQuorum) | design | `logDecided` against `logDecidedNoQuorumFloor` | breaks without it: `loweredQuorumKeepsLogHonest` |
| [`RenewalNeedsQuorum`](#rule-keylog-RenewalNeedsQuorum) | design | `logAllRenewalNeedsQuorum` against `logAll` | breaks without it: `operatorRenewsNoSeat` |
| [`RenewalNeedsQuorum`](#rule-keylog-RenewalNeedsQuorum) | design | `logDecided` against `logDecidedNoRenewalQuorum` | breaks without it: `operatorRenewsNoSeat` |

Each property of these scenarios, in the modules that check it with the constants a scenario needs:

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. | [`acceptedLogIsHonest`](#property-acceptedLogIsHonest) | guarantee | breaks in `logAllNoWitness`, `logAllNoAtCheck`, `logAllBootstrapWhileEmpty`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logDecidedQuorumByPasskey`<br>holds in `logAll`, `logAllUnsignedPkRev`, `logAllNoPinning`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoShares`: `aLogIsAcceptedAboveTheCompromise` is never reached there |
| What a verifier derives from an accepted log is what the honest parties decided. | [`acceptedStateIsHonest`](#property-acceptedStateIsHonest) | guarantee | breaks in `logAllNoWitness`, `logAllNoAtCheck`, `logAllBootstrapWhileEmpty`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorumSecurityLayerOnly`, `logAllRevokeByJti`, `logDecidedQuorumByPasskey`<br>holds in `logAll`, `logAllUnsignedPkRev`, `logAllNoPinning`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoShares`: `aLogIsAcceptedAboveTheCompromise` is never reached there |
| An accepted log holds no change of m the operator made. | [`operatorChangesNoThreshold`](#property-operatorChangesNoThreshold) | guarantee | breaks in `logAllNoWitness`, `logAllNoAtCheck`, `logAllQuorumByPasskey`, `logAllQuorumSecurityLayerOnly`<br>holds in `logAll`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllPkRevBySingle`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoShares`: `aLogIsAcceptedAboveTheCompromise` is never reached there |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. | [`unchangedQuorumKeepsLogHonest`](#property-unchangedQuorumKeepsLogHonest) | guarantee | breaks in `logAllNoWitness`, `logAllNoAtCheck`, `logAllBootstrapWhileEmpty`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorum1`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logAllTwoInsiders`, `logAllTwoShares`, `logDecidedQuorumByPasskey`<br>holds in `logAll`, `logAllUnsignedPkRev`, `logAllNoPinning`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold` |
| The operator changes the passkeys of an insider, the one thing an insider's passkey lets it do besides renewing the insider's seat. | `theOperatorChangesAnInsidersPasskeys` | observation | reached in `logAll`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins` |
| The operator ends up with the only passkey of an insider's seat. | `anInsiderIsLockedOut` | observation | reached in `logAll`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins` |
| The honest admins remove an insider whose passkeys the operator changed. | `anInsiderIsRemovedByTheQuorum` | observation | reached in `logAll`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins` |
| The honest admins remove an insider the operator locked out. | `aLockedOutInsiderIsRemoved` | observation | reached in `logDecidedThreeAdmins`, `logDecidedFourAdmins`<br>never reached in `logAll`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logDecided` |
| Every entry of an accepted log is honest whatever the admins did to m. | [`loweredQuorumKeepsLogHonest`](#property-loweredQuorumKeepsLogHonest) | limit | breaks in `logAll`, `logAllNoWitness`, `logAllNoAtCheck`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorum1`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllTwoInsiders`, `logAllTwoShares`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logReplayThresholdJtiOnly`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logDecidedNoQuorumFloor`, `logDecidedQuorumByPasskey`<br>holds in `logReplayThreshold`, `logReplayRemoval`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold` |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. | [`operatorRenewsNoSeat`](#property-operatorRenewsNoSeat) | limit | breaks in `logAll`, `logAllNoWitness`, `logAllNoAtCheck`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRecoveryBelowQuorum`, `logDecidedNoRenewalQuorum`, `logDecidedQuorumByPasskey`<br>holds in `logAllRenewalNeedsQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, where `anOperatorCredentialIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoShares`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold`: they do not check `anOperatorCredentialIsAcceptedAboveTheCompromise` |
| The operator renews a locked-out insider's seat with its own passkey alone. | `theOperatorRenewsALockedOutSeat` | observation | reached in `logAll`, `logAllRecoveryBelowQuorum`<br>never reached in `logAllRenewalNeedsQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins` |
| The locked-out seat lapses and the recovery shareholders seat an admin. | `recoveryFollowsALockout` | observation | reached in `logAll`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins` |
| The premise of `operatorRenewsNoSeat`. | `anOperatorCredentialIsAcceptedAboveTheCompromise` | observation | reached in `logAll`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins` |
<!-- mves:end group-kl-insider -->

<a id="kl-below-m"></a>

### Fewer admins than m, and after a recovery

**Scenarios** S06, S13, S41, S55, S59, S61, S62, S63. **Charts:** [the key log against everything the operator can do][c-keylog-attacks],
[recovery while fewer admins than m remain][c-recovery-below-quorum] and [the decided design][c-keylog-decided].

- **What happens.**
  - Removals, an admin's removal of their own passkey, or expiry can leave fewer admins with a passkey than m (S41).
    Nothing but an admin's own entry can then be approved, that is a change of their passkeys, which may renew their seat.
    Seating, removing and changing m wait for recovery, which opens only once every seat has lapsed. Because an own
    entry renews, the remaining admins keep their seats for as long as they renew them, so recovery waits until they
    stop. With an insider among them, the operator renews that seat in the log it serves (S54).
  - Every admin credential lapses (S13). Without recovery keys nobody can ever be seated again. With them, m
    recovery shareholders seat one admin, and only while no admin key is active (S06).
  - A recovery entry is a `credential` entry, and a `credential` entry seats one `sub` (§4.5). So with m of 2 or
    more the log is below m right after a recovery (S55). Below m only an own entry passes, and an own entry passes
    only with an approval by a passkey that the seated admin's own record lists, so it seats nobody new. Recovery
    stays shut while the recovered admin is active. So m admins never return, and seating, removing and changing m
    stay closed for good. The admins can only let the recovered seat lapse and recover again, one admin at a time.
- **The limit.** `quorumCanBeRestored`: while fewer admins than m have an active passkey in the honest log, the
  honest admins and recovery shareholders together can get a seat accepted for someone who holds none. It checks the
  chain check of that one entry, not the room left in the log. With m = 1 the log falls below m only when no admin
  is active, and then recovery opens (argued from the constants). No module with m = 1 checks the premise
  `theHonestLogFallsBelowTheQuorum`, so where `quorumCanBeRestored` holds with m = 1, as in `logAllQuorum1` and
  `logV200AllAttacks`, the hold shows nothing. `belowQuorumApprovesOnlyOwnChanges` states the
  rule below m, and `noRecoveryAfterAllAdminsLost` the case without recovery keys (`logDesignGenesisOnly`).
- **The observations in `logAll`.** Fewer admins than m remain (`fewerAdminsThanTheQuorumRemain`), an entry is
  logged below m (`anEntryIsLoggedBelowQuorum`), and a recovery leaves the log below m
  (`aRecoveryLeavesTheLogBelowQuorum`). The [chart][c-keylog-attacks] draws the shortest run to each. The quorum is
  never restored after a recovery at this bound, so `logAll` expects `theQuorumIsRestoredAfterARecovery` never
  reached. Argued from the bounds: the earliest recovery is the second entry, at time 2, since a tick logs nothing.
  One more entry fits after it, and below m only an own entry passes. A second recovery after the recovered seat
  lapses needs a clock up to 4 or more.
- **What closes it.** The rule `RecoveryBelowQuorum`, decided in [Q14](#q14). It opens recovery while fewer admins
  than m have an active passkey at the entry's `iat` and at its log time, not only once none has, and only for
  someone who has no active passkey at either time. An entry that carries a recovery share then counts its recovery
  shares alone. It needs no new entry shape and no new state. The replay already knows which admins are active and
  the m in force. Module `logAllRecoveryBelowQuorum` differs from `logAll` in that constant alone.
  - `quorumCanBeRestored` is the property of the pair. The rule makes it hold, and
    `theQuorumIsRestoredAfterARecovery` is its path to a quorum again ([chart][c-recovery-below-quorum]).
  - `belowQuorumApprovesOnlyOwnChanges` admits a recovery entry below m besides the admins' own entries, so it holds
    with the rule and without it.
  - The other two limits are not this rule's to close.
  - In the decided key log `logDecided` against `logDecidedRecoveryWhileEmpty` is the pair, and `quorumCanBeRestored`
    its property.
- **A raised m that strands recovery (S61).** A recovery needs the m in force. With three admins the admins may
  raise m to 3, and with two recovery shares a recovery then needs three of two. A replacement of the shares that
  keeps two is refused too, since it names fewer than m. Once every seat lapses, nothing brings m admins back. The rule `RecoveryThreshold`, decided in [Q11](#q11), gives recovery a threshold of its own,
  set by the first entry and by a `recovery_shares` entry, between 2 and the number of shares named. A change of m
  leaves it as it is. `logDecidedThreeAdmins` against `logDecidedThreeAdminsSharedThreshold` is the pair, and
  `quorumCanBeRestored` its property. `aRecoveryFollowsARaiseAboveTheShares` observes a recovery after such a raise.
- **What "never stuck" checks in the decided key log.** `quorumCanBeRestored` and `sharesCanBeReplaced` are judged on
  the log the honest parties build on, the anchored log, with only the passkeys and shares honest people hold. Each
  says that one entry would pass the chain check now, not that the log has room for it. Every admin who can act
  approves an honest entry, so with three admins and m = 3 an entry carries three approvals, and m admins lower m
  back to 2.
- **The one stall left.** When the operator has replaced an insider's passkey with its own through the insider's
  own entry, the replay still counts that seat as active. Recovery stays shut, and the honest admins are short of m
  (`theKeyLogStalls`). `stallIsBounded` checks that the locked-out seat ends no later than the latest seat the honest
  parties gave its holder. Nobody renews it without m approvals (`operatorRenewsNoSeat`), so it lapses, and then
  recovery opens. An admin whose first passkey was removed and who holds a second also counts as locked out, until
  an entry of their own replaces the first; `theKeyLogStalls` observes only the stall in which the operator holds
  the seat.
- **A passkey that comes back (S63).** The model lets the operator keep every passkey that leaves the honest set:
  removed, replaced, or on a seat that lapsed. It takes such a passkey away again when an honest entry lists it
  again, as if listing it made it honest. A recovery that lists the admin's old passkey would hand a thief that
  passkey back, and so would a new seat after a removal or a renewed second passkey. The rule `FreshPasskeys`
  closes all of these: a seat lists the holder's passkey only while it is active, and anyone else registers a new
  one. `honestEntriesListNoFormerKey` checks that no honest entry lists a passkey again once it is no longer
  active, so in the decided modules the operator keeps every passkey that leaves. `logDecided` against
  `logDecidedRelistsPasskeys` is the pair. An honest admin acts only with a passkey that both the anchored log and
  their own record list as active, so a passkey the operator lists again stays the operator's. The stall and
  restore properties count an admin only while they can act. An admin whose first passkey was removed approves
  nothing until their second passkey replaces it, which it does in one entry of their own.
- **A colluding admin.** An admin who colludes with the operator locks out every seat the shareholders recover for
  them. Each recovery buys one more stall, each bounded by `stallIsBounded`. The way out is to seat someone else,
  which the model's fixed set of people does not show.
- **Shares that wear away (S59).** Recovery counts the shares in force. Without a way to replace them, the genesis
  shares stay for good: a lost share leaves recovery one share fewer, and a leaked one keeps counting. The rule
  `ShareRotation`, decided in [Q27](#q27), lets m admins name new shares in a `recovery_shares` entry.
  `logDecided` against `logDecidedFixedShares` is the pair, and `sharesCanBeReplaced` its property.
  `operatorChangesNoShares` says that the operator's own share entry is never accepted above the compromise.
- **The trade-off of `RecoveryBelowQuorum`.** Counted together, one insider's passkey and one recovery share would
  fill a quorum of 2 below m. The design never mixes them, because a share passes only while no admin passkey is
  active. So the rule counts shares alone, and the operator still needs m shares of its own. An operator that
  holds fewer than m shares, as in `logAll`, gains nothing it can do alone. Recovery is open for longer, though:
  whenever fewer than m admins remain, not only once none does. An operator with m shares would seat itself earlier,
  but that case is already beyond the assumption (`logAllTwoShares`). For the admins it changes who decides. The
  shareholders can seat an admin while another admin is still active, without that admin's approval, and the
  remaining admin cannot stop it. They cannot rewrite the seat of an admin who still has an active passkey. Without
  that condition, m shareholders could replace the remaining admin's passkeys or renew their seat without them. The
  condition leaves the design's own recovery as it was, which opens only once no admin passkey is active. No module
  drops the condition, so what it changes is argued, not modelled. The honest `recover` already seats only someone
  without an active passkey, and the operator's single share passes alone only once m is 1, when no admin is active
  anyway. A shareholder misled by the approval screen matters for longer too.
- **In the model.** `recover`, `approvalOk` and `emptyAt` in `keylog.qnt`. `recoveryOpen` decides for whom the
  rule opens recovery.

<!-- mves:begin group-kl-below-m -->
Scenarios of this group, in `keylog`:

- [S06](#s06), honest: Recovery after every admin key is gone, by m of n recovery shareholders.
- [S13](#s13), failure: Every trust anchor admin credential lapses (person loss, expiry).
- [S41](#s41), failure: Fewer admins than m have a passkey left.
- [S55](#s55), failure: A recovery seats one admin, so with m of 2 or more fewer admins than m remain.
- [S59](#s59), failure: A recovery share is lost or leaks; m admins replace it, and the operator cannot replace the shares itself.
- [S61](#s61), failure: The admins raise m above the number of recovery shares, every seat lapses, and recovery is out of reach.
- [S62](#s62), attack: The operator locks an insider's seat to its own passkey while m admins are counted, so recovery stays shut and the honest admins are short of m until the seat lapses.
- [S63](#s63), attack: An admin's passkey is removed or their seat lapses, the operator keeps the passkey, and a recovery or a new seat lists it again.

Drawn in: [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do), [The decided design: two admins, never stuck](passkey-evidence-states.md#the-decided-design-two-admins-never-stuck), [Recovery while fewer admins than m remain](passkey-evidence-states.md#recovery-while-fewer-admins-than-m-remain).

The rules and options that close them, as the register names them, with every pair of modules that differ in one of them alone: the pairs planned to break a property of these scenarios, the controls planned to show no effect, and the pairs without a planned verdict:

| Rule | Status | Pair (with, without) | Result |
| --- | --- | --- | --- |
| [`Bootstrap`](#rule-keylog-Bootstrap) | design | `logDesignRecovery` against `logDesignGenesisOnly` | planned to reach `recoveryAfterAllAdminsLost` only with it; both recorded; `logDesignGenesisOnly` breaks nothing that `logDesignRecovery` keeps |
| [`Bootstrap`](#rule-keylog-Bootstrap) | design | `logDesignNoAtCheck` against `logV200PinnedSignedRemovals` | not for these scenarios (other properties, or constants they do not need): breaks `operatorAloneSeatsNoAdmin` |
| [`Bootstrap`](#rule-keylog-Bootstrap) | design | `logAll` against `logAllBootstrapWhileEmpty` | not for these scenarios (other properties, or constants they do not need): breaks `acceptedLogIsHonest`, `acceptedStateIsHonest`, `operatorSeatsNoAdmin`, `operatorRemovesNoAdmin`, `removedAdminApprovesNothingNew`, `unchangedQuorumKeepsLogHonest` |
| [`RecoveryBelowQuorum`](#rule-keylog-RecoveryBelowQuorum) | design | `logAllRecoveryBelowQuorum` against `logAll` | breaks without it: `quorumCanBeRestored` |
| [`RecoveryBelowQuorum`](#rule-keylog-RecoveryBelowQuorum) | design | `logDecided` against `logDecidedRecoveryWhileEmpty` | breaks without it: `quorumCanBeRestored` |
| [`ShareRotation`](#rule-keylog-ShareRotation) | design | `logDecided` against `logDecidedFixedShares` | breaks without it: `sharesCanBeReplaced` |
| [`RecoveryThreshold`](#rule-keylog-RecoveryThreshold) | design | `logDecidedThreeAdmins` against `logDecidedThreeAdminsSharedThreshold` | breaks without it: `quorumCanBeRestored` |
| [`RenewalNeedsQuorum`](#rule-keylog-RenewalNeedsQuorum) | design | `logAllRenewalNeedsQuorum` against `logAll` | not for these scenarios (other properties, or constants they do not need): breaks `operatorRenewsNoSeat` |
| [`RenewalNeedsQuorum`](#rule-keylog-RenewalNeedsQuorum) | design | `logDecided` against `logDecidedNoRenewalQuorum` | breaks without it: `stallIsBounded` |
| [`FreshPasskeys`](#rule-keylog-FreshPasskeys) | design | `logDecided` against `logDecidedRelistsPasskeys` | breaks without it: `honestEntriesListNoFormerKey` |

Each property of these scenarios, in the modules that check it with the constants a scenario needs:

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| After every admin key is gone, a recovery key seats a new admin. | `recoveryAfterAllAdminsLost` | observation | reached in `logDesignRecovery`<br>never reached in `logDesignGenesisOnly` |
| After every admin key is gone, `Quorum` recovery shareholders seat a new admin. | `recoveryByShareholders` | observation | reached in `logCombinedMinimal`, `logCombinedMinimalNoPinning`, `logCombinedQuorum`, `logCombinedQuorumK1`, `logCombinedQuorumK1NoAtCheck`, `logCombinedQuorumGenesisOnly`, `logCombinedWitness`, `logCombinedWitnessNoPinning`, `logCombinedFull`, `logCombinedFullNoWitness`, `logAll`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins` |
| Once every admin key is gone, nobody is ever seated again. | [`noRecoveryAfterAllAdminsLost`](#property-noRecoveryAfterAllAdminsLost) | guarantee | holds in `logDesignGenesisOnly`, where `everyAdminPasskeyIsGone` is reached |
| The premise of `noRecoveryAfterAllAdminsLost`: an accepted log in which no admin passkey is active. | `everyAdminPasskeyIsGone` | observation | reached in `logDesignGenesisOnly` |
| Fewer admins than m remain. | `fewerAdminsThanTheQuorumRemain` | observation | reached in `logAll`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins` |
| An entry is logged while fewer admins than m remain. | `anEntryIsLoggedBelowQuorum` | observation | reached in `logAll`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins` |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. | [`belowQuorumApprovesOnlyOwnChanges`](#property-belowQuorumApprovesOnlyOwnChanges) | guarantee | breaks in `logAllNoAtCheck`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`<br>holds in `logAll`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, where `anEntryIsLoggedBelowQuorum` is reached<br>no evidence in `logAllNoWitness`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllTwoInsiders`, `logAllTwoShares`, `logReplayThreshold`, `logReplayThresholdJtiOnly`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold`: they do not check `anEntryIsLoggedBelowQuorum` |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. | [`quorumCanBeRestored`](#property-quorumCanBeRestored) | limit | breaks in `logAll`, `logAllNoWitness`, `logAllNoAtCheck`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllTwoInsiders`, `logAllTwoShares`, `logAllRenewalNeedsQuorum`, `logReplayThreshold`, `logReplayThresholdJtiOnly`, `logDecidedRecoveryWhileEmpty`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold`<br>holds in `logAllRecoveryBelowQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, where `theHonestLogFallsBelowTheQuorum` is reached<br>no evidence in `logAllQuorumSecurityLayerOnly`, `logDecidedNoRenewalQuorum`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`: they do not check `theHonestLogFallsBelowTheQuorum` |
| A recovery leaves fewer admins than m. | `aRecoveryLeavesTheLogBelowQuorum` | observation | reached in `logAll`, `logAllRecoveryBelowQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins` |
| M admins are active again after a recovery. | `theQuorumIsRestoredAfterARecovery` | observation | reached in `logAllRecoveryBelowQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`<br>never reached in `logAll` |
| The premise of `quorumCanBeRestored`. | `theHonestLogFallsBelowTheQuorum` | observation | reached in `logAll`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins` |
| While at least m admins can approve with a passkey active in the log the honest parties build on (`heldByHonest`: with `FreshPasskeys` only the admins who can act), they can get a change of the recovery shares accepted that keeps as many shares as recovery needs, so a lost or leaked share does not stay in force. | [`sharesCanBeReplaced`](#property-sharesCanBeReplaced) | guarantee | breaks in `logDecidedFixedShares`, `logDecidedThreeAdminsSharedThreshold`<br>holds in `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey` |
| An accepted log holds no change of the recovery shares the operator made. | [`operatorChangesNoShares`](#property-operatorChangesNoShares) | guarantee | breaks in `logDecidedQuorumByPasskey`<br>holds in `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached |
| M admins replace a lost or leaked recovery share. | `aRecoveryShareIsReplaced` | observation | reached in `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins` |
| After m is raised above the number of recovery shares, the shareholders still seat an admin. | `aRecoveryFollowsARaiseAboveTheShares` | observation | reached in `logDecidedThreeAdmins` |
| While the key log is stalled, every admin locked out has a seat that ends no later than the latest seat the honest parties gave them. | [`stallIsBounded`](#property-stallIsBounded) | guarantee | breaks in `logDecidedNoRenewalQuorum`, `logDecidedNoQuorumFloor`, `logDecidedQuorumByPasskey`<br>holds in `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, where `theKeyLogStalls` is reached<br>no evidence in `logDecidedRecoveryWhileEmpty`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold`: they do not check `theKeyLogStalls` |
| The key log stalls because the operator holds a seat: the replay counts m admins, but an admin who cannot act has a seat that lists the operator's passkey. | `theKeyLogStalls` | observation | reached in `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins` |
| An honest entry lists a passkey only if no earlier honest entry lists it or it is still active then. | [`honestEntriesListNoFormerKey`](#property-honestEntriesListNoFormerKey) | definitional | breaks in `logDecidedRelistsPasskeys`<br>holds in `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold` |
<!-- mves:end group-kl-below-m -->

### Limits that follow from the assumptions

- **Censorship.** If the operator keeps an honest removal or successor from reaching the witness, nothing retires
  the old credential ([Q5](#q5)).
- **Freshness across logs.** Within one log the witnessed order decides. Across logs, a verifier that accepts a key
  log or CRSet head δ old does not see a removal or revocation from the last δ. S23 and S27 stay open within δ
  against the trust anchor key log, and S21 against the CRSet. The spec change in §7 makes δ explicit.
- **A lost passkey before its successor is witnessed.** Between losing a passkey and the witnessed successor, the
  passkey speaks for its holder. Only the holder can shorten that window ([Q4](#q4)).
- **A verifier that does not read the whole witnessed log.** Rules (a), (b) and (c) need it ([Q1](#q1)).
- **Larger histories.** Every result is bounded (see [Bounds](#bounds)).

### What the models leave out

- **A failing entry the operator anchors.** The model's operator anchors only a log that replays, so the replay's
  skip of a failing anchored entry, which keeps junk from stopping the log, is argued, not modelled ([Q7](#q7)). The
  never-stuck properties judge one entry against an anchored log that replays. A model of the skip needs a witness
  that cosigns any consistent extension, as a C2SP tlog-witness does, and a replay that skips.
- **Organisation key logs with signed removals.** `OrgLogs` is on only in modules without signed removals and
  without insiders.
- **The CRSet together with signed removals or insiders.** No such module has `Crset = true`.
- **Two insiders in the chain at once.**
- **Five trust anchor admins or more.** The decided design is checked with two, three and four admins
  (`logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`). `logDecidedThreeAdminsSharedThreshold` has three,
  `logReplayPasskey` and `logReplayPasskeyJtiOnly` one, the other key log modules two ([Q12](#q12)).
- **A new second passkey after a removal.** Each person has one second passkey in the models. Once it is removed,
  `FreshPasskeys` refuses it again, and the models have no other. The spec allows a new one.
- **An entry with a failing approval beside passing ones.** The chain check of the models ignores an evidence
  object that fails. With five entries an own entry can carry, beside its passing approval, one by a removed
  second passkey, and `removedAdminApprovesNothingNew`, which looks at every approval an entry carries, flags it.
  No module of five entries runs the decided design. The spec change [every evidence object passes](#spec-every-evidence-passes)
  refuses such an entry.
- **Signing key rotation.** The models take DID documents as given. The [signing keys](#signing-keys) group rests on
  the verifier tests.
- **The witness statement as data**, its place in a credential and the party that gives it ([Q6](#q6),
  [Q7](#q7)).
- **The data shapes in LinkML.** The models check the protocol, not these shapes, and no document says why LinkML
  leaves them out.
  - `HavenWebAuthnEvidence` has no LinkML class, SHACL shape or example. `docs/guide/evidence.md` documents it as a
    different kind of evidence from the example pipeline's.
  - The revocation instruction `haven:RevokeCredential` and its `@context`, the DID services
    `HavenTrustAnchorKeyLog` and `HavenWebAuthnRelyingParty`, and the credential claims `role` and `authenticators`
    have no LinkML class or slot and no example. `ServiceUnion` in `linkml/harbour-core-credential.yaml` lists
    `TrustAnchorService`, `CRSetRevocationRegistryService` and `LinkedCredentialService` only. They appear in the
    spec and in the test vectors (`tests/fixtures/evidence/evidence-vectors.json`).
  - The LinkML class `CRSetEntry` has no `id` and names its entry by `statusIndex` ([Q17](#q17)).

## Decisions

The models do not answer these questions. They were decided on 2026-12-15, under the rule given in [Decisions
taken](#decisions-taken). Each question keeps, for the record, what was to be decided and the options with their
consequences. The decision follows under its own heading. A decision gives its basis: the modules it rests on, and
what is argued and not modelled. A basis names modules and properties and claims no verdict. Whether a run has
recorded one is in the [evidence tables](#evidence-tables), and a pair for which `plans.mts` states no expected
verdict is marked so. A decision also gives its cost. Where it differs from the recommendation this analysis made
before, it says why. The IDs are stable: `scenarios.mts` cites them, and a new question gets the next free ID.

Q18 to Q23 are of one kind. Each reverses a decision written down before, in the 2.0.0 spec, in a commit or on this
page as committed in cf34e9c. Each says what was decided and where it is written, what the design proposes, why, and
the evidence.

### The evidence chain

<a id="q1"></a>

#### Q1. How does a verifier learn that an approver credential was not retired?

- **Decide** how a real verifier shows that no successor or removal of approver credential `AC` precedes an approval
  in the witnessed credential log. Rules (a) and (b) need that absence, and rule (c) the same for an offboarding. In
  the model the verifier reads the whole log (`retiredBefore` in `chain.qnt` scans every credential and removal). A
  real verifier gets the presented credentials and their inclusion proofs, and an inclusion proof cannot show
  absence.
- **Options and consequences.**
  - *Read the whole credential log prefix.* It conflicts with §2 of the spec, because the authenticators in it link
    a holder's credentials across verifiers.
  - *A witnessed log per organisation or per approver credential*, whose head the verifier fetches, so absence is
    "not in this short log before this position". This is the organisation key log of issue #20. It reuses the key
    log's replay and the verifier's fetch. It publishes an organisation's credential events to every verifier that
    fetches it, and a member's endorsement retires the member's credential, so member successors belong in it too.
  - *A verifiable map from approver credential to its retirement position*, cosigned by the witness, with
    non-inclusion proofs. It needs a new data structure and proof format, which the witness must also serve.

##### Decision (2026-12-15)

A retirement index in the anchoring contract of the witness ([Q7](#q7)). It maps the digest of an approver credential
to the position of its successor or removal, so a verifier shows absence by reading the contract state. The decision
differs from the recommendation of this analysis, the per-organisation log of issue #20. With the index, absence
needs no scan of the whole log, and no organisation needs a log of its own.

- **Basis.** For rules (a) and (b) given a complete log, `chainCombinedRules` and its controls, named under
  [A retired passkey approves](#ch-retired) and [A removed or revoked credential still approves](#ch-removed). That
  the index gives the same absence is argued, not modelled.
- **Cost.** Every anchored successor and removal of an approver credential writes to the index, which costs gas. A
  verifier reads the index once per approver credential in a chain. The digests in the index are public, like
  everything on the chain.

<a id="q2"></a>

#### Q2. Non-atomic issuance

- **Decide** what happens to an approval that the issuer logs after a rotation or removal of the approver. A passkey
  signs an approval and the issuer logs the credential later. A retirement logged in between voids the approval,
  since its witnessed position follows the retirement. The model logs a credential at the moment it is signed.
- **Options and consequences.**
  - *Fail closed.* The approval is void. The issuer asks the approver again and tells them why.
  - *A grace window* in which the witness accepts an approval made before the retirement. Every open attack dates a
    late approval early, so the window reopens them for its length.
  - *A witness receipt before signing* ([Q6](#q6)). The approval's position is then fixed when it is made.

##### Decision (2026-12-15)

Fail closed.

- **Basis.** Argued, not modelled: the model has no gap between approval and logging.
- **Cost.** An approval made just before a rotation is lost and must be given again. The issuer needs a retry path
  and a message to the approver.

<a id="q3"></a>

#### Q3. Last-resort re-seat by the trust anchor

- **Decide** whether a re-seat of an organisation's admin by the trust anchor must remove the old approver
  credential. §4.3 step 7 lets the trust anchor seat an organisation's admins. Limiting that to the first admin is
  left to the issuer's policy. After a re-seat, the old approver credential stays live unless a rule (b) removal
  comes with it.
- **Options and consequences.**
  - *A re-seat MUST carry a rule (b) removal of the old approver credential.* The old credential stops approving at
    the re-seat's witnessed position.
  - *Leave it to the issuer's policy, as 2.0.0 does.* A lost or stolen old credential keeps approving until someone
    revokes it.

##### Decision (2026-12-15)

A re-seat MUST carry the removal of the old approver credential.

- **Basis.** Argued from rule (b), whose pairs are under [A removed or revoked credential still approves](#ch-removed).
  A re-seat is not modelled.
- **Cost.** One more signed instruction per re-seat, by a trust anchor admin.

<a id="q4"></a>

#### Q4. The first successor wins

- **Decide** what a holder can do against an earlier successor. Under rule (a) the first witnessed successor of `AC`
  retires it. A thief who holds B0 before the holder's rotation is logged can log a successor first, and the takeover
  is then permanent. Only the trust anchor's re-seat ([Q3](#q3)) can undo it. The model excludes this for a lost
  passkey. The operator's endorsement through B0 needs `usable("B0")`, which holds once B0 is retired or no longer
  speaks for B.
- **Options and consequences.**
  - *Accept it, with the re-seat of Q3 as the remedy*, and state the risk in §1. A takeover lasts until a trust anchor
    admin acts.
  - *A delay before a successor retires `AC`*, in which the holder can object. The old passkey keeps approving during
    the delay.
  - *A successor needs two passkeys of the holder.* That breaks the replacement of a lost passkey through the second
    one (S10).
  - *Pre-rotation, in which the holder's second passkey outranks the first.* A successor that the second passkey
    approves would then win over an earlier one that only the first approved. The option is deferred, and it is
    argued only.

##### Decision (2026-12-15)

Accept it, with the re-seat of Q3 as the remedy, and say so in §1. Pre-rotation is deferred.

- **Basis.** Argued, not modelled.
- **Cost.** A takeover lasts until a trust anchor admin re-seats the holder.

<a id="q5"></a>

#### Q5. Censorship of an honest removal

- **Decide** how an author gets a removal or a successor to the witness without the operator. If the operator keeps
  it from the witness, nothing retires the old credential. That is a safety failure, not a delay, and it reopens
  S18, S19, S23 and S26. Every "closes" on this page assumes that honest writes reach the witness.
- **Options and consequences.**
  - *Authors submit removals and successors to the witness directly*, and check that they were logged. The witness
    needs a write interface for authors.
  - *Only the operator writes to the witness, as the model assumes.* The assumption stays, and so does the failure.

##### Decision (2026-12-15)

Authors submit removals and successors to the witness themselves, and check that they were logged. With the Base
chain as the witness ([Q7](#q7)), anyone can submit a transaction, and inclusion through Ethereum is forced when the
sequencer censors one.

- **Basis.** Argued, not modelled: the model has no move that drops an honest write.
- **Cost.** Every client that signs a removal or a successor submits it, pays its gas and checks its inclusion. The
  fallback to inclusion through Ethereum takes hours (not checked).

<a id="q6"></a>

#### Q6. Where does the witness statement live, and how does it bind the key log head?

- **Decide** where a credential or an instruction carries its witness statement. The witness logs a credential after
  the issuer signs it, so the statement cannot sit in the signed payload, and an SD-JWT has no unsigned part to carry
  it. Rules (a), (b) and (c) check every level of a chain at its own witnessed position, so each embedded
  `approverCredential`, a bare issuer JWT today, needs a statement of its own. The statement must also name the key
  log head the witness had cosigned (the witness order, under [A removed or revoked credential still
  approves](#ch-removed)).
- **Options and consequences.**
  - *A receipt over the payload digest, obtained before signing and placed in `evidence`.* `evidence` holds exactly
    one object today (§4.1), and both verifiers fail anything else with `evidence-count`.
  - *A statement carried beside the credential, one per level.* A presentation must carry every level's statement.
  - *The verifier fetches statements from the witness by digest.* A network fetch per level, which tells the witness
    which credentials are verified.

##### Decision (2026-12-15)

The anchoring position of the payload digest on the witness chain ([Q7](#q7)), obtained before signing and placed in
`evidence`.

- **Basis.** Not modelled: the model takes the statement as given. That the position also fixes the key log head,
  as the last head anchored before it, is argued, not modelled.
- **Cost.** A breaking change to §4.1 and both verifiers, a new evidence object type, and an anchoring of the digest
  before every signature.

<a id="q7"></a>

#### Q7. Which party is the witness?

- **Decide** which real party plays the witness. The rules order credentials and instructions by their position in
  the witnessed log. In the chain, the model's witness is a sequencer that receives every write of the issuer.
- **Options and consequences.**
  - *An RFC 3161 time-stamping authority* gives a time, but no position, no append-only check and no last cosigned
    head.
  - *A C2SP tlog-witness* cosigns checkpoints of a log the operator runs, so it sees only what the operator shows it.
    It does not meet the assumption that honest writes reach the witness.
  - *An independent log that receives every write*, with tlog-witnesses cosigning its checkpoints. It meets the
    assumption, and it is a new party.
  - *A public chain that orders the log heads*, such as Base, where the `did:ethr` identifiers of ADR-005 live.
    ASCS-eV/on-chain-ssi, which this design follows, gets its order this way on Tezos Etherlink. Anyone can submit a
    transaction, so an author reaches it without the operator ([Q5](#q5)), and the block orders every write. Only
    digests and log heads may go there, since everything on it is public for good (§2). Every verifier then needs access
    to the chain, which the `did:web` parties of this spec (§2) do not need today. Base has a single sequencer, and its
    fallback to inclusion through Ethereum takes hours (not checked). Not modelled: the model's witness is an abstract
    sequencer.

##### Decision (2026-12-15)

The Base chain, through an append-only anchoring contract that orders what anyone submits. Key log entries go on the
chain in full, so every verifier replays them without the operator. The replay takes them in the contract's order and
skips an entry that fails the chain check, so no anchored entry stops the log from replaying, whether an honest
mistake or junk (`AnchorChecks`, S60). The credential log puts only digests on the chain, because a verifier there
checks the presence of a digest it already holds ([Q1](#q1), [Q6](#q6)). With digests only, a key log entry that
nobody can produce could be neither replayed nor skipped, and the log would be stuck. The decision differs from the recommendation of this analysis, an
independent log that receives every write. Base already holds the `did:ethr` identifiers of ADR-005, and anyone can
submit to it, so an author reaches the witness without the operator ([Q5](#q5)).

- **Basis.** The model's witness is an abstract sequencer that receives every write and holds no entry that fails
  the chain check. With `AnchorChecks` the honest parties build on the anchored log and anchor only entries that pass
  on it: `witnessedLogReplays`, `logDecided` against `logDecidedUncheckedAnchoring`. That the replay's skip plays the
  same part for an entry the operator anchors, and that the RFC 3161 authority and the tlog-witness miss the
  assumption, is argued, not modelled.
- **Cost.** Every verifier needs access to the chain. A verifier that resolves `did:ethr` already has it, and one
  that knows only the `did:web` parties of §2 does not today. Gas for every anchoring, and calldata for every key log
  entry, which is rare. The key log entries and the credential digests are public for good (§2). Base has a single sequencer, and its fallback to inclusion through Ethereum takes hours (not
  checked).

<a id="q8"></a>

#### Q8. What does a logged removal record about its target?

- **Decide** which fields carry the kind and the subject of a removal's target. Rule (b) matches the target by `jti`
  and status entry, the fields `credential` and `entry` of `haven:RevokeCredential` today (§3). Rule (c) also needs
  the kind and the subject, because a verifier of a member chain never sees the organisation credential.
- **Options and consequences.**
  - *A separate instruction type for offboarding that names the organisation DID.* Its meaning is clear on its own.
  - *Two more fields in `haven:RevokeCredential`.* One type, and the target check must also check the new fields
    against the target.

##### Decision (2026-12-15)

A separate instruction type for offboarding that names the organisation DID.

- **Basis.** The model assumes that the logged instruction carries both (`orgRemovedBefore` in `chain.qnt`). Rule (c)
  has the pair `chainOffboarding` against `chainOffboardingNoRuleC`, without a planned verdict. The choice of fields
  is argued, not modelled.
- **Cost.** A new instruction type, with its verification steps in §4.3 and its own test vectors.

<a id="q10"></a>

#### Q10. m-of-n for trust anchor approvals?

- **Decide** whether an organisation credential and an organisation admin's seat need two trust anchor admins. One
  trust anchor admin onboards an organisation and seats its admins alone (S51). The rule `TaQuorum = 2` puts a
  second trust anchor admin's evidence object on both, so `evidence` holds two objects there (§4.1). In the model the
  co-signer G0 is never removed, and `cosigned` checks G0 with `logActive`. Whether a removed co-signer still counts,
  and by which order, is open too.
- **Options and consequences.**
  - *`TaQuorum = 2`.* A trust anchor insider no longer onboards an organisation alone.
  - *One approval, as in 2.0.0.* One trust anchor insider onboards an organisation of the operator, which then
    issues members.

##### Decision (2026-12-15)

Onboarding an organisation and seating its admin need m trust anchor admins, the m of the key log. Onboarding is
rare, and a rogue organisation issues members. The models set `TaQuorum = 2`. The recommendation of this analysis
fixed the number at two. The decision takes the m of the key log, which the rule of the decisions keeps at 2 or more.

- **Basis.** `trustAnchorInsiderApprovesNothingAlone`, `chainInsiderTrustAnchorQuorumOneTickOneMove` against
  `chainInsiderTrustAnchorOneTickOneMove`: one tick and one operator move, because `chainInsiderTrustAnchorQuorum`
  and `chainInsiderTrustAnchor` do not finish at their own bounds within the run limit. That onboarding is rare and
  that a rogue organisation issues members is argued. An m above 2 and the removal of a co-signer are not modelled.
- **Cost.** A breaking change to §4.1 for these two credentials, m approvals per onboarding, and a module for the
  removal of a co-signer.

<a id="q19"></a>

#### Q19. Trust anchor authority through an approver credential

- **Decided before.** 2.0.0 §4.3 step 7: "Trust anchor admin" means step 5.1, or an `AC` whose organisation is the
  trust anchor and whose role is `admin`. `_is_ta_admin` and `isTaAdmin` accept both. The 2.0.0 modules
  (`chainAt82c4c76`, `chainV200`) model this path.
- **Decide** whether trust anchor authority may come from an approver credential as well as from the key log.
- **The design proposes** "trust anchor admin" to mean step 5.1 only (`TaViaCredential = false`).
- **Why.** A removal in the key log does not touch that approver credential, so a removed trust anchor admin keeps
  approving through it (S27). The organisation forgery with an unverified chain also needs this path (S17).
- **Options and consequences.**
  - *Step 5.1 only.* A chain that rests on an approver credential of the trust anchor as trust anchor authority stops
    verifying. A trust anchor admin who acts for another organisation still includes that organisation's member
    credential (§4.1).
  - *Keep the path, and retire such a credential when the key log removes its holder.* The verifier must link the
    key log's `sub` to the approver credential.

##### Decision (2026-12-15)

Step 5.1 only.

- **Basis.** `noOrganisationWithoutTrustAnchorPasskey`, `chainCombinedFreshUnverifiedApprover` against
  `chainUnverifiedApprover`. For S27, `chainRemovals` against `chainRemovalsTaViaCredential`: with authority through
  A's approver credential, removing A from the key log leaves that credential in force, and the operator approves
  its own admin of O1 with the removed A0 (`trustAnchorAuthorityNeedsActiveAdmin` breaks). That a removal in the key
  log does not touch the approver credential follows from §4.3 step 7.
- **Cost.** A breaking change to §4.3 step 7 and to `_is_ta_admin` and `isTaAdmin`. The instruction check needs the
  same change: it accepts "an admin of the target's issuer", which an approver credential of the trust anchor meets
  for every credential the trust anchor issued. Without it, a trust anchor admin removed from the key log still
  revokes an organisation credential through their old approver credential (§4.3, "For an instruction", step 6;
  `_check_instruction_authority` and its TypeScript twin). The vector `key-log-bootstrap-jti-reused-approver` then
  fails at depth 0 before the bootstrap check it exists for, so it must be rebuilt on an instruction or an
  endorsement.

<a id="q23"></a>

#### Q23. May a verifier retire an approver credential?

- **Decided before.** 2.0.0 §4.3 step 5.2: "The current revocation status of `AC` is deliberately not checked: a
  later revocation of the approver does not undo what they approved." Commit 249b45c (#17) wrote this. Commit
  0494447 added the residual risk of a back-dated payload, and the duty that the issuer MUST check the status of
  every approver credential before signing (§4.3 "Before signing"). It also added to §4.3 step 7 that revoking `AC`
  after an endorsement does not stop verifiers from accepting it inside its window. So in 2.0.0 a revoked or replaced approver
  credential stops approving only through the issuer's check before signing. A verifier checks its window and no
  status.
- **Decide** whether a verifier may reject an approval through an approver credential `AC` because of a later event,
  and which approvals then stand.
- **The design proposes** rules (a) and (b). A verifier rejects an approval, endorsement or instruction through `AC`
  that the witness logged after a successor of `AC` (rule (a)) or after a revocation instruction for `AC` (rule
  (b)). The verifier still does not consult the CRSet ([Options the design leaves out](#options-the-design-leaves-out)).
- **What stays.** An approval that the witness logged before the successor or the revocation stands, as 2.0.0 says.
  So this reverses the 2.0.0 choice only for approvals logged after the event.
- **Why.** The operator runs the issuer and skips the check before signing, so a retired passkey keeps approving
  inside its credential's window (S22, S25, S26, [A retired passkey approves in the evidence
  chain](#ch-retired)).
- **Options and consequences.**
  - *Rules (a) and (b), with the witness.* A verifier retires `AC` at the witnessed position of its successor or its
    removal. It needs the witness ([Q6](#q6), [Q7](#q7)) and a way to show that no successor or removal precedes an
    approval ([Q1](#q1)).
  - *Keep 2.0.0: only the issuer's check before signing.* The three limits of the evidence chain stay open against
    an operator that skips that check.
  - *The CRSet check as an option.* The operator decides when a snapshot is published, so the CRSet does not retire
    a passkey on time ([A retired passkey approves in the evidence chain](#ch-retired)).

##### Decision (2026-12-15)

Rules (a) and (b), with the witness.

- **Basis.** `retiredPasskeyEndorsesNothing`, `approvalsSignedWhileActive` and `removedOrgAdminApprovesNothingNew`,
  `chainCombinedRules` against `chainCombinedSuccessorRule`, `chainCombinedRemovalRuleOnly` and
  `chainCombinedRulesNoWitness`. That the issuer's check binds only an honest issuer is argued from the attacker of
  this page, who runs the issuer.
- **Cost.** A breaking change to §4.3 step 5.2 and step 7, the witness as a new party, and the absence proof of
  [Q1](#q1).

<a id="q25"></a>

#### Q25. Does an offboarding stop a member's own endorsement and revocation?

- **Decide** whether the honest issuer treats a member's passkey as speaking for its role after a trust anchor admin
  has offboarded the member's organisation. Rule (c) makes the verifier refuse every approval through a credential of
  that organisation that the witness logged after the offboarding. The issuer's duty in §4.3 "Before signing" checks
  that the approver credentials of a chain are unrevoked, and a member chain does not hold the organisation
  credential. §4.3 "Offboarding" now also asks the issuer, and the revocation registry operator for an instruction, to
  check the organisation credential, which is the first option below for the spec. The model does not have it yet.
- **Found in** `chainAllOneTick`, the only module that combines offboarding with member rotation and a holder's own
  revocation. After A0 offboards O1, the honest issuer endorses member C's new passkey and treats C's revocation of
  their own credential as authorised. The verifier refuses both by rule (c). So `issuerSignedCredentialsVerify`,
  `everyIssuerCheckedCredentialVerifies` and `removalsCountExactlyWhenAuthorised` break. `chainOffboarding` has
  neither member rotation nor a holder's revocation, so it does not reach this.
- **Options and consequences.**
  - *The issuer refuses after an offboarding.* Before it signs an endorsement or logs an instruction of a member, the
    issuer checks that the member's organisation credential is unrevoked. An offboarded member can no longer replace a
    passkey or revoke their own credential, which the verifier refuses anyway.
  - *The issuer signs, and the verifier refuses.* The issuer signs credentials that never verify and logs
    instructions that never count. The three properties must then exclude an offboarded organisation.
- **In the model.** `speaks` in `chain.qnt` checks a member passkey's seat and an issuer-signed credential in force,
  not the organisation credential, and rule (c) (`OrgRemovalRetires`) retires only the organisation's admins. The
  property `approvalsSignedWithAuthority` already says that a passkey speaks only while its organisation is not
  offboarded.

##### Decision (2026-12-15)

The issuer refuses after an offboarding, and the verifier keeps rule (c).

- **Basis.** `issuerSignedCredentialsVerify`, `everyIssuerCheckedCredentialVerifies` and
  `removalsCountExactlyWhenAuthorised` break in the record of `chainAllOneTick`. The two runs above come from a Quint
  simulation of the same module. No pair of modules isolates the rule yet.
- **Cost.** One more issuer duty in §4.3. The model change is in the shared `chain` module, so every chain module's
  record goes stale: 54 records, which took 69 hours of model checking together.

### The trust anchor key log

<a id="q9"></a>

#### Q9. May an admin change their own passkeys alone, and renew their seat alone, under m-of-n?

- **Decide** whether an own entry renews the seat. A credential approved by its holder's own passkeys alone needs
  no other approval, even under m-of-n. It changes the holder's passkeys, and since every credential carries a new
  `exp`, it renews the seat too. That keeps the replacement of a lost passkey cheap and lets a single remaining admin
  stay seated. It is also how one insider's passkey hands the operator a trust anchor seat that the operator then
  renews for as long as it likes ([An insider's seat](#an-insiders-seat)). 2.0.0 asks exactly one approval of every
  credential and revocation entry.
- **Options and consequences.**
  - *Keep the design: own entries need one approval and renew.* The limit `operatorRenewsNoSeat` stays, and the last
    remaining admins can keep recovery shut for as long as they renew.
  - *The rule `RenewalNeedsQuorum`.* Own key changes keep one approval and keep the seat's `exp`. A renewal
    needs m.
  - *Every entry for an admin needs m*, own key changes included. Replacing a lost passkey then needs m admins.

##### Decision (2026-12-15)

`RenewalNeedsQuorum`. A renewal needs m approvals, and an own entry changes the holder's passkeys but keeps the
seat's `exp`. The recommendation of this analysis paired it with n above m ([Q12](#q12)), and the decision does not.
With n = m a compromised admin's seat lapses, because its renewal needs m, and recovery below m then repairs the log
([Q14](#q14)). The recovery seats a passkey the admin registers for it, and no entry lists a passkey again once it
is no longer active (`FreshPasskeys` models it for the honest parties), so a stolen passkey stays a former one that
the chain check refuses.

- **Basis.** `operatorRenewsNoSeat`, `logAll` against `logAllRenewalNeedsQuorum`, and `logDecided` against
  `logDecidedNoRenewalQuorum`. For the lapse and the recovery that follows, the observation `recoveryFollowsALockout`
  in `logDecided`. That a stall lasts no longer than the seat the honest parties gave is `stallIsBounded`.
- **Cost.** Every renewal needs m admins at once. With n = m one absent admin lets the seats lapse into recovery. A
  key change cannot extend a seat. The replay compares the `exp` of a logged credential with its holder's record.

<a id="q11"></a>

#### Q11. Does recovery keep a threshold of its own?

- **Decide** whether lowering m also lowers what recovery needs. Recovery needs the m in force, so it does today in
  the design (S39).
- **Options and consequences.**
  - *A recovery threshold set in the genesis* that a change of m does not lower. It needs its own field and its own
    way to change.
  - *Recovery uses m, as in the design.* The limit `loweredQuorumKeepsLogHonest` reaches the recovery shares too.

##### Decision (2026-12-15)

A recovery threshold of its own, at least 2, set in the genesis. A change of m does not lower it. It changes only
with the recovery shares, in the `recovery_shares` entry of [Q27](#q27).

- **Basis.** `RecoveryThreshold`: `quorumCanBeRestored`, `logDecidedThreeAdmins` against
  `logDecidedThreeAdminsSharedThreshold`. Without the rule, three admins who raise m to 3 leave recovery needing
  three of two shares, and once every seat lapses nothing brings m admins back (S61). The models set the threshold of
  the genesis to its m. `loweredQuorumKeepsLogHonest` in `logAll` covers the lowered quorum.
- **Cost.** A new field in the genesis entry and in the `recovery_shares` entry. A `recovery_shares` entry must name
  at least as many shares as its threshold.

<a id="q12"></a>

#### Q12. Must n exceed m?

- **Decide** whether the key log must always have more admins than m. Removing a locked-out insider needs m
  approvals by the other admins. With n = m a seat the operator holds through a locked-out insider stays for as long
  as the operator renews it. `logAll` and `logDecided` check the case n = m. `logDecidedThreeAdmins` checks n > m
  with a third trust anchor admin A3, seated by the genesis entry with A1 and A2, with m = 2 and insider A1, so that
  A2 and A3 make a quorum without A1.
- **Options and consequences.**
  - *Require n ≥ m + 1 in the genesis and in every change of m.* The replay refuses a change of m, or a removal,
    that leaves n = m.
  - *Recommend it only.* Nothing stops a log from reaching n = m.

##### Decision (2026-12-15)

Recommend n above m only, and allow n = m. The setup recommended in operation is n = 3 with m = 2, so that the other
two admins remove a compromised admin at once. The decision differs from the recommendation of this analysis,
n ≥ m + 1, because two admins with m = 2 is the least setup the decisions allow ([Q26](#q26)). With n = m a lost
admin is repaired by recovery ([Q14](#q14)). A compromised admin's seat lapses, because its renewal needs m ([Q9](#q9)), and recovery then
repairs the log.

- **Basis.** `logDecided` with n = m = 2, and `logDecidedThreeAdmins` with n = 3 and m = 2, for the observations
  `aLockedOutInsiderIsRemoved` and `recoveryFollowsALockout`. That n = 3 is the better setup in operation is argued.
- **Cost.** With n = m a compromised admin keeps the seat until it lapses, and the log then needs a recovery. So
  does a lost one: the remaining admin can neither remove the lost seat nor renew their own alone, so the security
  layer waits until the lost seat lapses, at most one validity period. The model has no step that loses a passkey,
  so this wait is argued. An admin who colludes with the operator locks out every seat the shareholders recover for
  them, one validity period each (`stallIsBounded`), so the shareholders seat someone else instead. The model's
  fixed set of people does not show that step.

<a id="q14"></a>

#### Q14. What may a recovery restore?

- **Decide** what a recovery restores. A recovery seats one admin, so with m of 2 or more the log stays below m for
  good, and only own entries pass ([Fewer admins than m](#kl-below-m)).
- **Options and consequences.**
  - *A recovery entry seats up to n admins at once*, or *also sets m*. Both change the shape of an entry and are not
    modelled.
  - *The rule `RecoveryBelowQuorum`.* Recovery opens while fewer than m admins remain. The shareholders seat
    someone without an active passkey without the remaining admin.
  - *Keep the design.* A recovery restores one admin, and the security layer stays closed after it.
  - *Recovery after a delay, in which admins can veto it.* Rejected. A veto by one admin lets an insider block
    recovery for good. A veto by m admins is impossible below m, which is where recovery is needed.

##### Decision (2026-12-15)

`RecoveryBelowQuorum`, the only option with a module and no new entry shape. Each recovery seats one admin, and
repeated recoveries restore the quorum.

- **Basis.** `quorumCanBeRestored`, `logAll` against `logAllRecoveryBelowQuorum`, and `logDecided` against
  `logDecidedRecoveryWhileEmpty`. What its condition on active passkeys changes is argued, not modelled. The
  rejection of the veto is argued, not modelled.
- **Cost.** Recovery is open whenever fewer than m admins remain. The shareholders decide over a remaining admin's
  head, and a misled shareholder matters for longer.

<a id="q15"></a>

#### Q15. May an entry of the security layer be approved through a batch path?

- **Decided before.** 733cdfe bounded batch paths by a verifier option, default 10, for every evidence object, key
  log entries included (§5.2). `_verify_logged_assertion` passes `max_path_length` to `_challenge`, and
  `verifyLoggedAssertion` passes `maxPathLength` to `challengeFor`.
- **Decide** whether a key log entry may ride in a batch. A batch puts many payloads behind one approval screen
  (§5.3), so it is a common cause for every admin who approves the batch (S56). §5.3 asks the screen to list every
  payload.
- **Options and consequences.**
  - *Reject a non-empty `merklePath` on key log entries.* Batch approval of credentials stays.
  - *Keep it, and rely on the screen listing every payload.* One misleading batch reaches every admin who approves
    it.

##### Decision (2026-12-15)

Reject a non-empty `merklePath` on key log entries. This reverses 733cdfe for key log entries.

- **Basis.** Not modelled. The common cause is argued from §5.3 and the two functions above.
- **Cost.** A breaking change to §4.5 and both replays. An admin taps once per key log entry.

<a id="q16"></a>

#### Q16. Whose display counts for an approval of the security layer?

- **Decide** whose display an admin trusts. The operator renders the approval screen (§5.3, §5.4), so a misleading
  screen is a common cause for all m approvers.
- **Options and consequences.**
  - *A display the admin's own device renders from the signed payload*, for entries of the security layer. It
    removes the common cause, and it needs a client on the admin's device.
  - *The issuer's screen, as now.* The common cause stays.

##### Decision (2026-12-15)

Every approval of the key log is computed and shown by a client that the approver runs, not by the issuer's page.
Organisation and member approvals keep the issuer's page, because a misleading screen there stays inside one
organisation (S49). The decision goes further than the recommendation of this analysis, a display that the admin's
own device renders. The approval itself is made in the approver's client, so the issuer's page has no part in it. One
way, not prototyped, is a roaming security key driven over CTAP2 through libfido2 or python-fido2, which takes the RP
ID and the client-data hash from the client.

- **Basis.** Not modelled, argued.
- **Cost.** A client on every trust anchor admin's device that computes the challenge (§4.2), shows the payload and
  makes the approval. With the CTAP2 route, a roaming security key for every trust anchor admin.

<a id="q18"></a>

#### Q18. Revocation of a trust anchor admin: by `jti` or by holder?

- **Decided before.** 2.0.0 §4.5 "Replay": a `revocation` removes the record whose `jti` equals
  `instruction.credential`, with no effect when no current record has that `jti`. `keys_at` and `keysAt` do this.
  Commits e1bfe70 ("revoke by jti") and 84b0bc7 ("revocation matches by jti alone") kept this rule in the model.
- **Decide** how a `revocation` entry finds the admin it removes: by the `jti` it names, or by the holder of that
  `jti`.
- **The design proposes** that a `revocation` removes the record of the `sub` whose credential had that `jti`,
  whichever credential they hold now (`RevokeRemovesHolder`).
- **Why.** An insider's own passkey change is one entry that needs only the insider's approval, and it gets a new
  `jti`, here with the operator's passkey added. The honest quorum then revokes the `jti` it knows, and that
  revocation removes nobody: the insider keeps the seat, with the operator's passkey (S36). The pair `logAll` against
  `logAllRevokeByJti` differs in this rule alone (see [One admin, or the operator, fills a quorum](#kl-quorum)).
- **Options and consequences.**
  - *By holder, with every entry logged once.* A revocation logged again would remove a holder seated again, so the
    two rules go together. A revocation that names an older `jti` of an admin now removes that admin.
  - *By `jti`, as 2.0.0 does.* A demotion by `sub` already removes the holder whatever their `jti`, so the spec must
    tell admins to remove a person by demotion, not by revocation. Every entry is still logged once: under this rule
    the operator logs a `passkey_revoked` entry again instead (`logReplayRemovalByJti`).

##### Decision (2026-12-15)

By holder, with every entry logged once. A revocation that silently removes nobody is a trap.

- **Basis.** `acceptedStateIsHonest`, `logAll` against `logAllRevokeByJti`. That every entry is logged once under
  either rule rests on `logReplayRemovalJtiOnly` and `logReplayRemovalByJti`, which break the same nine properties
  ([One admin, or the operator, fills a quorum](#kl-quorum)).
- **Cost.** A breaking change to the replay in both runtimes, and a `nonce` on every logged instruction.

<a id="q20"></a>

#### Q20. Re-bootstrap after every admin key is lost

- **Decided before.** 2.0.0 §4.3 step 5.1: the bootstrap rule "admits the first trust anchor admin and a
  re-bootstrap after every admin key was lost". §4.5 chain check 2 accepts a self-approved credential entry while no
  admin key is active, in `_verify_logged_assertion` and `verifyLoggedAssertion`. 82c4c76 added a test vector for a
  re-bootstrap after the only admin revoked themself.
- **Decide** what may seat an admin once no admin key is active.
- **The design proposes** self-approval only in the genesis entry. Later, m recovery shareholders that the genesis
  names seat an admin, and only while no admin passkey is active (`Bootstrap = "Recovery"`).
- **Why.** Once no admin key is active, anyone's self-approved seat passes. The operator alone empties the admin set
  with unsigned `passkey_revoked` entries, or waits until every seat lapses, and seats itself (S15, S16). With an
  insider, a former admin seats itself again beside the operator's passkey (`logAllBootstrapWhileEmpty`).
- **Options and consequences.**
  - *Recovery keys named in the genesis.* A new genesis field and a recovery evidence object with an approver form of
    its own. 2.0.0 has one approver form, and both verifiers require a trust anchor admin there
    (`approver-mismatch` in `_verify_logged_assertion` and `verifyLoggedAssertion`). A recovery seats one admin, which
    is a limit ([Q14](#q14)).
  - *Genesis only, no recovery.* Once every admin key is gone, the key log is lost for good
    (`noRecoveryAfterAllAdminsLost`, `logDesignGenesisOnly`).
  - *Keep the re-bootstrap.* The operator seats itself once every key is gone.

##### Decision (2026-12-15)

Recovery keys named in the genesis. With a `recovery_shares` entry, m admins can replace them, so a lost or leaked
share does not stay in force ([Q27](#q27)).

- **Basis.** `operatorAloneSeatsNoAdmin`, `logV200PinnedSignedRemovals` against `logDesignNoAtCheck`, which differ in
  `Bootstrap` alone. Against the operator with an insider, `operatorSeatsNoAdmin` and `operatorRemovesNoAdmin`,
  `logAll` against `logAllBootstrapWhileEmpty`.
- **Cost.** A breaking change to the genesis entry and to §4.1, a new evidence form, and recovery shareholders to
  manage.

<a id="q21"></a>

#### Q21. Does a quorum count passkeys or admins?

- **Decided before.** This page, as committed in cf34e9c, listed this spec change: "a key log entry of the security
  layer carries a list of evidence objects and needs m distinct passkeys".
- **Decide** whether a quorum of m counts passkeys or admins.
- **The design proposes** m distinct admins, counted by the `sub` the replay binds each passkey to
  (`QuorumByPerson`).
- **Why.** An admin may list a second passkey, which 2.0.0 allows (`authenticators` is a list). Counting passkeys
  then lets one admin meet m = 2 alone (S33).
- **Options and consequences.**
  - *Count admins by `sub`.* The replay already binds every `credentialId` to one `sub` (§4.5 chain check 2).
  - *Count passkeys, and forbid a second passkey for trust anchor admins.* A lost passkey then needs recovery or a
    seat by m admins.

##### Decision (2026-12-15)

Count admins by `sub`.

- **Basis.** `quorumCountsAdmins`, `logAll` against `logAllQuorumByPasskey`.
- **Cost.** None beyond m-of-n itself.

<a id="q22"></a>

#### Q22. Who may remove another admin's passkey?

- **Decided before.** This page, as committed in cf34e9c, listed this spec change: "a `passkey_revoked` entry carries
  evidence by the passkey's owner or an active admin".
- **Decide** who must approve the removal of a trust anchor admin's passkey.
- **The design proposes** that the owner removes their own passkey alone, another admin's passkey needs m
  (`PkRevNeedsQuorum`), and the approving passkey must be active, the owner's included (`RemovalByActiveKey`).
- **Why.** One admin removing another admin's passkey is a removal by one approver where removing the admin needs m
  (S34). A passkey that no longer speaks for its holder, such as a lapsed one the operator holds, signs its own
  `passkey_revoked` entry, and the operator logs it alone (S57). The pair `logAll` against `logAllRemovalByAnyKey`
  differs in `RemovalByActiveKey` alone. At these bounds it changes nothing a verifier derives: the log accepts an entry
  the operator made.
- **Options and consequences.**
  - *As the design proposes.* Removing a colleague's lost passkey needs m.
  - *The owner or one active admin, as this page proposed in cf34e9c.* One insider removes every other admin's
    passkeys.

##### Decision (2026-12-15)

As the design proposes.

- **Basis.** `operatorRemovesNoAdmin`, `logAll` against `logAllPkRevBySingle` and against `logAllRemovalByAnyKey`.
- **Cost.** m approvals to remove another admin's passkey.

<a id="q24"></a>

#### Q24. Does one failing evidence object reject a key log entry?

- **Decide** what the replay does with an entry of the security layer that carries m evidence objects that pass and
  one more that fails. The m-of-n spec change says how many objects must pass, not whether a failing extra object
  rejects the entry. 2.0.0 has no such case, because a credential or revocation entry carries exactly one evidence
  object (§4.5 chain checks 2 and 3).
- **Options and consequences.**
  - *Every evidence object must pass.* An accepted entry shows only approvals that the verifier counted. One object
    that fails rejects the entry, so the issuer must check every object before it logs the entry, and an approval by
    an admin removed in the meantime voids the entry.
  - *At least m objects must pass, and the others are ignored.* An entry still passes beside an object that fails.
    The operator can add an approval by a removed admin's passkey to an entry that m other approvals carry. The
    accepted log then shows that approval, although the verifier did not count it, and an audit that reads the log
    attributes the entry to a removed admin.
- **In the model.** The model's replay counts only the objects that pass (`approvers` and `passing` in
  `keylog.qnt`), so it models the second option. `removedAdminApprovesNothingNew` counts every object of an accepted
  entry (`approvals`). It breaks this way in `logAllQuorum1`, `logAllQuorumSecurityLayerOnly`,
  `logAllPkRevBySingle` and `logReplayThresholdJtiOnly`, where an accepted entry carries the object of a removed or
  demoted admin beside an approval that counts. In `logAll` it holds: with m = 2 one insider's approval does not
  suffice, and an own entry needs every object to be the holder's own. No module has the first option.

##### Decision (2026-12-15)

Every evidence object must pass.

- **Basis.** Argued, not modelled. §4.5 makes the audit trail of a trust anchor approval name the person that the
  log seated, and the second option lets an accepted entry name a removed admin who did not count. The modules above
  model the second option only.
- **Cost.** One object that fails rejects the whole entry. The issuer must drop or renew an approval that no longer
  passes before it logs the entry, and a slow approval can void an entry of the security layer.

<a id="q26"></a>

#### Q26. How few admins, and how low may m go?

- **Decide** the least number of trust anchor admins, and the least m that the key log accepts. 2.0.0 has one admin
  and no m. In the design a change of m sets any value between 1 and n (`entryOk` in `keylog.qnt`), so the admins
  can lower m to what the operator holds, one insider or one recovery share (S39, `loweredQuorumKeepsLogHonest`).
- **Options and consequences.**
  - *n ≥ 2 and m ≥ 2, with m ≤ n and n = m allowed.* The genesis entry seats at least two founders with m of at
    least 2, and the replay refuses a change of m below 2 (`MinQuorum`). No single admin and no single stolen
    passkey acts on the security layer. With n = m = 2, m cannot change at all, and a lost admin needs a recovery
    ([Q14](#q14)).
  - *m ≥ 1, as in the design before the decisions.* One admin may hold the key log alone, and the admins can lower m
    to 1, which one insider or one recovery share fills.

##### Decision (2026-12-15)

n ≥ 2 and m ≥ 2, with m ≤ n and n = m allowed, as the rule of the decisions asks ([Decisions
taken](#decisions-taken)). The replay refuses a change of m below 2 (`MinQuorum`). In operation n = 3 with m = 2 is
recommended ([Q12](#q12)).

- **Basis.** `loweredQuorumKeepsLogHonest`, `logDecided` against `logDecidedNoQuorumFloor`, which may lower m to 1.
  `logDecidedThreeAdmins` checks a larger setup, three admins with m = 2. The floor keeps m above what the operator
  holds only while it holds at most one insider and one recovery share, as in these modules (argued).
- **Cost.** Two admins from the genesis entry on. A breaking change to the genesis entry and to the entry that changes
  m (§4.5 chain check 2). With two admins m stays 2.

<a id="q27"></a>

#### Q27. Can the recovery shares be replaced?

- **Decide** whether the admins can replace a recovery share that is lost or leaks. The genesis entry names the
  recovery shares ([Q20](#q20)), and no other entry of the design changes them. The genesis shares then stay in force
  for good. A leaked share keeps counting, and every lost share leaves recovery one share fewer, until fewer remain
  than recovery needs (S59).
- **Options and consequences.**
  - *`ShareRotation`, by which m admins replace the shares.* A new `recovery_shares` entry, approved like a change of
    m, names the shares in force from then on. The replay checks a recovery share against the shares in force, not
    against the genesis entry's.
  - *The genesis shares stay for good.* Every lost share leaves recovery one share fewer, and a leaked share stays in
    force.

##### Decision (2026-12-15)

`ShareRotation`. Under [Q11](#q11) the same entry also sets the recovery threshold, between 2 and the number of
shares it names.

- **Basis.** `sharesCanBeReplaced`, `logDecided` against `logDecidedFixedShares`, and `operatorChangesNoShares`,
  `logDecided` against `logDecidedQuorumByPasskey`, where a passkey the operator adds to the insider's record counts
  as a second approver. `logDecidedThreeAdmins` has the rule too. The threshold the entry sets is modelled with
  `RecoveryThreshold` ([Q11](#q11)).
- **Cost.** A new entry kind in §4.5 and in both replays, and a replay that keeps the shares in force instead of
  reading them from the genesis entry. While fewer than m admins remain, a lost or leaked share stays in force.

### Outside the models

<a id="q13"></a>

#### Q13. How is a signing key retired?

- **Decide** how to retire a signing key that something still verifies against. A signing key stays listed while
  anything it signed must verify, and a trust anchor signing key while the key log holds an entry it signed
  ([Signing keys](#signing-keys)). A compromised trust anchor signing key therefore cannot be withdrawn without
  failing every chain. No retirement is modelled.
- **Options and consequences.**
  - *Keep every key listed, and list compromised keys apart.* A verifier must consult that list, or a compromised key
    keeps verifying new forgeries.
  - *Re-issue everything a key signed under a new key, then remove it.* Re-signing the key log breaks its hash chain,
    so it needs a new genesis or a new entry kind.
  - *Resolve the DID document as of the witnessed time.* It needs a history of DID documents and the witness
    ([Q6](#q6), [Q7](#q7)).

##### Decision (2026-12-15)

Keep every key listed, and record its retirement in the retirement index of the anchoring contract ([Q1](#q1)).
The index maps the key to the anchoring position of its retirement. A signature by the key counts only when the
anchoring position of what it signed ([Q6](#q6)) comes before that position. The decision reuses one index for
approver credentials and signing keys, and it works for `did:web` and `did:ethr` alike, because a verifier needs no
history of DID documents. This analysis had made no recommendation here. Resolution of `did:ethr` by `versionId`
was considered and not taken, because the parties of §2 have `did:web` identifiers, and `did:web` keeps no history.

- **Basis.** Not modelled. The models do not cover DID documents or signing key retirement. That the index stops a
  retired key is argued: whatever the key signs after its retirement is anchored after it.
- **Cost.** A retirement writes to the index, which costs gas. A verifier reads the index once per signing key in a
  chain. Whatever a compromised key signed and anchored before its retirement still verifies, as with any key
  retired after the fact.

<a id="q17"></a>

#### Q17. May a status entry carry an `id` that is not a URL?

- **Decided before.** Commit 249b45c (#17) chose the form `0x` and 64 hex digits for the `entry` of a revocation
  instruction (§3), which names its target's status entry, and added `_CRSET_ENTRY_ID` in
  `src/python/harbour/evidence.py` and `CRSET_ENTRY_ID` in `src/typescript/harbour/evidence.ts` to enforce it.
  Commit 0494447 extended the same form to the `id` of the new `credentialStatus` entries that an endorsement may
  carry (§4.3 step 7), and both checks enforce it there too.
- **Decide** whether to keep that form. VCDM 2.0 §4.10 says the `id` of a `credentialStatus` entry is optional and,
  if present, MUST be a URL (`docs/specs/references/vc-data-model-2.0.md`). The credentials of this spec are
  `dc+sd-jwt` (§2), and SD-JWT VC does not use VCDM (`docs/specs/references/sd-jwt-vc.md`), so that rule does not
  bind them directly. The LinkML schema cites it for its own credentials (`linkml/harbour-core-credential.yaml`). Its class `CRSetEntry` has no `id`. It names its entry by `statusIndex`,
  and its optional `statusId` (`harbour:statusId`, range `uri`) stands in for `id`, under another name and as a URL.
  A `0x` value has no scheme, so it is not an absolute URL. An endorsement with a new entry therefore cannot carry an
  entry shaped by the LinkML schema. The key differs, and the hex value is no URL. This is a standards question
  outside the models.
- **Options and consequences.**
  - *Keep the hex value in `id`.* Credentials stay out of line with VCDM 2.0 and the LinkML schema.
  - *Move the hex value to its own property, with `id` absent or a URL*, as the LinkML schema does.
  - *Give the value a URL form.* A scheme has to be chosen, and it is breaking too.

##### Decision (2026-12-15)

Move the hex value to its own property, `statusIndex`, with `id` absent or a URL, in line with the LinkML schema. The
change comes in the next breaking release. This reverses the form that 249b45c chose for an instruction's `entry` and
that 0494447 extended to new status entries.

- **Basis.** Consistency with the project's LinkML schema, which follows VCDM 2.0. Not modelled.
- **Cost.** A breaking change to §3 (`entry`), §4.3 step 4 of "For an instruction" and step 7, both verifiers, the
  target match of an instruction, and every test vector, because the generator gives every credential a `0x` status
  `id`.

## Spec changes the combined design implies

Each change names the section of the [specification](passkey-evidence.md), what it says today, and what the design
changes. [The design, layer by layer](#the-design-layer-by-layer) gives the functions that implement today's rule in
both runtimes, and the model constant of each change.

### Already in the spec text

- §1 names the residual risk of a revoked holder. An endorsement may carry a new `credentialStatus` entry, so the
  holder's passkey can endorse a successor dated into the revoked credential's window.
- §2 says that a signing key stays listed under `assertionMethod` while anything it signed must verify, and that
  retiring a signing key is open (§7).
- §4.3 "Offboarding" asks an offboarding to revoke every admin and member credential of the organisation with its
  organisation credential. It asks the issuer before it signs a credential, and the revocation registry operator before
  it acts on an instruction, to check the organisation credential when the approval went through an approver
  credential of that organisation. Both bind an honest operator only. Against a dishonest one, rule (c) is needed.

### Changes of the design

The trust anchor key log:

- **§4.1, §4.5: m-of-n by admin.** Today every credential and revocation entry carries exactly one evidence object,
  and a `passkey_revoked` entry carries none. The change: an entry of the security layer carries a list of evidence
  objects and needs m distinct admins, counted by the `sub` that the replay binds each passkey to ([Q21](#q21)).
  Credentials outside the key log keep one evidence object. Every evidence object of an entry must pass, so one that
  fails rejects the entry ([Q24](#q24)).
- **§4.5: the genesis entry.** Today the first entry is a credential entry that approves itself (chain check 2). The
  change: the genesis entry seats the n founding admins, at least two, and carries m of their approvals, with m of at
  least 2 ([Q26](#q26)). It names m, the recovery shareholders and a recovery threshold of at least 2 ([Q11](#q11)).
- **§4.5 chain check 2: changing m.** Today there is no m. The change: a new entry kind sets m to a value between 2
  and n, the admins seated at the time, and needs the m in force ([Q26](#q26)). The model's replay refuses a value
  below `MinQuorum` or above the number of people the module names (`entryOk` in `keylog.qnt`). It does not compare
  m with the admins seated: after a removal it accepts a raise above them, which leaves the log below m, where
  recovery opens (`quorumCanBeRestored`). The comparison with the seated admins is argued, not modelled. A change of m
  leaves the recovery threshold as it is ([Q11](#q11)).
- **§4.3 step 5.1, §4.5 chain check 2: recovery instead of re-bootstrap.** Today a credential entry approves itself
  whenever no admin key is active at its `iat` and at its `at`. The change: self-approval only in the genesis entry.
  Later, recovery shareholders seat an admin, as many as the recovery threshold asks for ([Q11](#q11), [Q20](#q20)).
  Recovery is open while fewer than m admins have an active passkey at the entry's `iat` and at its log time, and only
  for a `sub` that has no active passkey at either time ([Q14](#q14)). An entry that carries a recovery share counts
  recovery shares alone. A recovery entry is a `credential` entry, so it seats one admin, and repeated recoveries
  restore the quorum (see [Fewer admins than m](#kl-below-m)).
- **§4.1, §4.5: a recovery evidence object.** Today §4.1 has one approver form, `{sub, memberOf, role}`, and both
  verifiers require a trust anchor admin there (`approver-mismatch`). The change: a recovery evidence object with an
  approver form of its own, checked against the recovery shares in force ([Q27](#q27)).
- **§4.5 chain check 2: own entries.** Today every credential and revocation entry carries exactly one evidence
  object. The change, under m-of-n: a credential entry approved only by passkeys that its holder's record lists
  needs one approval. It changes the holder's passkeys and keeps the record's `exp`. A credential entry whose `exp`
  is later than its holder's record renews the seat and needs m approvals, the holder's own included ([An insider's
  seat](#an-insiders-seat), [Q9](#q9)).
- **§4.5 chain check 3: signed `passkey_revoked` entries.** Today the entry carries no evidence, and §7 lists its
  evidence as not covered. The change: it carries evidence, checked against `keysAt` like every approval, so only an
  active passkey approves it. Its owner removes their own passkey alone. Another admin's passkey needs m admins
  ([Q22](#q22)).
- **§4.5 chain checks 2 and 3: no entry logged twice.** Today only a credential `jti` is logged once. The change: the
  replay also refuses an entry whose signed content an earlier entry carries. Instructions, signed `passkey_revoked`
  entries and changes of m carry a `nonce` for this. The model gives every honest entry one (`appendHonest` in
  `keylog.qnt`, in the modules that model logging an entry again). That two equal changes of m at the same `iat`
  need it is argued, not modelled.
- **§4.5 "Replay": revocation by holder.** Today a `revocation` removes the record whose current `jti` equals
  `instruction.credential`. The change: it removes the record of the `sub` whose credential had that `jti`
  ([Q18](#q18)).
- **§4.3 step 5.1, §4.5: the check at `at`.** Today the approving passkey must be in `keysAt(iat)`. The change: it
  must also be in `keysAt(at)`.
- **§4.5, §7: pinning.** Today the verifier keeps no head, and §7 lists pinning as not covered. The change: the
  verifier is configured with the first entry and pins the head it accepted.
- **§4.5, §7 (new section): witnessed heads.** Today §7 lists witnessing as not covered. The change: every key log
  head is anchored on the witness chain, whose contract accepts a head only as an extension of the last one
  ([Q7](#q7)). The verifier takes `at` from the anchoring and accepts only the head anchored last.
- **§7 (new): freshness.** The verifier requires the trust anchor key log head it checks a credential against, and
  with the CRSet option the CRSet head, to be anchored at or after the credential's witnessed time, within a stated
  δ. Otherwise it fails closed.

The evidence chain:

- **§4.3 (new): the witnessed credential log.** Today nothing logs a credential or an instruction outside the key
  log. The change: the digest of every credential and every revocation instruction is anchored on the witness chain
  ([Q7](#q7)). A credential carries its anchoring position ([Q6](#q6)), and the verifier checks the approval at the
  time of that position as well as at `iat`.
- **§4.3 step 7 (new): rule (a).** An approval or endorsement through approver credential `AC` is invalid when the
  witness logged it after a successor of `AC` whose own chain verifies. With rule (b), this changes §4.3 step 5.2
  ([Q23](#q23)).
- **§4.3 step 7 (new): rule (b).** Every removal, of an admin, of a member or of one's own credential, is a witnessed
  revocation instruction naming the credential. The models assume this, and no module shows what happens without
  it, so the change must require it. An approval, endorsement or instruction through that credential logged after
  it is invalid. An instruction is checked at its own witnessed position. A logged instruction counts only when the
  verifier accepts it as in §4.3 "For an instruction", target check included.
- **§4.3 step 7 (new): rule (c).** A witnessed revocation of an organisation credential retires every approver
  credential of that organisation for what the witness logs after it. The offboarding is an instruction type of its
  own that names the organisation DID ([Q8](#q8)).
- **§4.3 (new): the witness order.** The anchoring position of a credential or an instruction fixes the key log head
  anchored last before it. The verifier looks the approving passkey up in the key log up to that head, not by
  comparing timestamps.
- **§4.3 step 7: trust anchor authority.** Today "trust anchor admin" means step 5.1, or an `AC` whose organisation
  is the trust anchor and whose role is `admin`. The change: step 5.1 only ([Q19](#q19)).

### Changes the decisions add

The decisions of 2026-12-15 add these changes. Each names its question.

The trust anchor key log:

- **§4.5 chain check 2: the `recovery_shares` entry.** Today there are no recovery shares. The change: a new entry
  kind, approved by m admins like a change of m, names the recovery shares and the recovery threshold in force from
  then on. The replay checks a recovery share against the shares in force, not against the genesis entry's
  ([Q11](#q11), [Q27](#q27)).
- **§4.5: no passkey comes back.** Today a re-bootstrap after every admin key is lost self-approves a seat, and
  nothing says which passkey it lists. The change: a seat lists the holder's passkey only while it is active.
  Anyone whose passkey was removed or whose seat lapsed registers a new one, a recovery included, and a removed
  second passkey is not added again ([Q9](#q9)). The replay can check it: a credential entry that lists a passkey
  an earlier entry listed and that is no longer active fails. Modelled for the honest parties as `FreshPasskeys`,
  shown by `honestEntriesListNoFormerKey`. The replay check is argued, not modelled.
- <a id="spec-every-evidence-passes"></a>**§4.5: every evidence object of a key log entry passes.** Today an entry
  carries one evidence object. With m approvals an entry carries a list, and a chain check that counts only the
  ones that pass leaves room for an approval nobody can check later. The change: a key log entry fails if any of
  its evidence objects fails. An author whose co-approver's passkey was removed before anchoring submits the entry
  again without that approval. Not modelled: the models' chain check counts the passing ones.
- **§4.5, §5.3: no batch path for key log entries.** Today both verifiers accept one. The change: a key log entry
  with a non-empty `merklePath` fails ([Q15](#q15)). Not modelled.
- **§5.3, §5.4: key log approvals in the approver's own client.** Today the issuer renders the approval screen. The
  change: a client that the approver runs computes and shows every approval of the key log. Organisation and member
  approvals keep the issuer's page ([Q16](#q16)). Not modelled.

The witness and the evidence chain:

- **§4.3, §4.5, §7: the Base chain as the witness.** Today there is no witness. The change: the witness is an
  append-only anchoring contract on the Base chain, which orders what anyone submits. Key log entries go on the chain
  in full, and the replay takes them in the contract's order and skips one that fails the chain check. An author reads
  the anchored key log and submits only an entry that passes on it. The credential log anchors digests only
  ([Q7](#q7)). Authors submit removals and successors themselves and check their inclusion ([Q5](#q5)). Modelled as
  `AnchorChecks` for the key log; the contract itself is an abstract sequencer in the model.
- **§4.1: the anchoring position in `evidence`.** Today `evidence` holds exactly one object, and both verifiers fail
  anything else with `evidence-count`. The change: the issuer obtains the anchoring position of the payload digest
  before signing and places it in `evidence` ([Q6](#q6)).
- **§4.3 step 7: the retirement index.** The anchoring contract maps the digest of an approver credential to the
  position of its successor or removal. A verifier reads it to show that no successor or removal precedes an
  approval, as rules (a) and (b) need ([Q1](#q1)). Not modelled.
- **§4.1, §4.3 step 7: m trust anchor approvals.** Today an organisation credential and an organisation admin's seat
  carry one evidence object. The change: they carry evidence by m different trust anchor admins of the key log, two
  in the models (`TaQuorum = 2`, [Q10](#q10)).
- **§4.3 step 7: a re-seat removes the old approver credential.** Today §4.3 step 7 lets the trust anchor seat an
  organisation's admins, and limiting that is left to the issuer's policy. The change: a re-seat by the trust anchor
  MUST carry a rule (b) removal of the old approver credential ([Q3](#q3)).
- **§1: the first successor wins.** The change: §1 names the risk that a thief who holds a passkey logs a successor
  before the holder's rotation is logged, and that only a re-seat by the trust anchor undoes it ([Q4](#q4)).

Outside the models:

- **§3, §4.3: `statusIndex`.** Today the `entry` of a revocation instruction and the `id` of a new `credentialStatus`
  entry hold `0x` and 64 hex digits. The change, in the next breaking release: the hex value moves to its own
  property, `statusIndex`, with `id` absent or a URL. The target match of an instruction changes with it
  ([Q17](#q17)).
- **§2, §7: retiring a signing key.** Today a signing key stays listed while anything it signed must verify, and §7
  lists its retirement as open. The change: a retired key stays listed, and its retirement goes in the retirement
  index of the anchoring contract. A signature by it counts only when what it signed was anchored before the
  retirement ([Q13](#q13)).

### Changes that follow an option

The design leaves these out (see [Options the design leaves out](#options-the-design-leaves-out)).

- **§4.3 step 5.2, §7 (new section "revocation snapshot chain").** The verifier checks the approver credential's
  CRSet status at each anchor time, pins the CRSet head, walks `prev` links and fails closed on a fork.
- **§4.3 step 5.2 (issue #20).** Organisation admins approve through a key log of their organisation. [Q1](#q1)
  took a retirement index on the witness chain instead.

## Reference

### Scenario catalogue

Each scenario has a stable ID. The table after the descriptions gives, for each one, the model actions it uses, the
properties that check it and the charts that draw it. Each attack and failure links the section that resolves it or
the limit it is.

#### Honest flows

- **S01 Genesis.** The founding admins create the trust anchor key log. With m-of-n, the first entry seats every
  founder and carries m of their approvals. It also names the recovery shareholders. Verifiers are configured with
  this entry out of band.
- **S02 Seating an admin.** An active admin, or m of them in the security layer, approves a credential that makes
  someone a trust anchor admin. The issuer signs it and logs it.
- **S03 Admin passkey rotation.** An admin replaces their passkey. The old passkey approves the successor credential.
  This needs one approval even with m-of-n, because it is an [own entry](#terms).
- **S04 Removing an admin.** Admins demote another admin, or revoke their credential. The `revocation` entry names
  the credential's `jti`. Each founder of an m-of-n genesis entry holds a credential with a `jti` of their own. Which
  admin a revocation removes is [Q18](#q18).
- **S05 Changing m.** m admins approve an entry that sets a new m. Later entries need the new m.
- **S06 Total-loss recovery.** Every admin credential has lapsed. m recovery shareholders approve a new admin, and
  only while no admin key is active.
- **S07 Onboarding an organisation.** One trust anchor admin approves the organisation credential and the first
  organisation admin's credential (speed layer).
- **S08 Approving a member.** An organisation admin approves a member's credential.
- **S09 Member passkey rotation.** A member endorses a successor credential for a new passkey. The issuer revokes the
  predecessor's CRSet entry.
- **S10 Replacing a lost passkey.** An organisation admin has lost passkey B0. Their second passkey B2, listed in the
  same credential, endorses a successor listing B1 and B2. This needs no new mechanism. It is the endorsement of S09.
- **S11 Removing an organisation admin.** The admin's credential entry is revoked and, with a CRSet, published. With
  organisation logs the removal is also logged. Members they approved before stay valid.
- **S12 Revocation.** The holder, an admin of the issuer, or a trust anchor admin signs an instruction to revoke a
  credential. An admin of another organisation is refused.
- **S31 A second passkey.** A trust anchor admin adds a second passkey, replaces a lost first passkey through the
  second, or removes a passkey of their own.
- **S32 Renewal.** A trust anchor admin's credential is renewed.
- **S42 Removals with an effect.** A removal is a signed instruction. An admin revokes a member, a trust anchor admin
  removes an organisation admin, or a holder revokes their own credential.
- **S45 Expiry in the chain.** A credential in the chain reaches the end of its validity. A trust anchor admin renews
  the credential of O1's admin, or it lapses.
- **S46 Two organisation admins.** O1's first admin seats a second. Either approves members, and either removes the
  other.
- **S47 Offboarding.** A trust anchor admin revokes O1's organisation credential.
- **S52 Passkey replacement while removals have an effect.** Member C replaces their passkey by endorsement, and
  O1's admin replaces a lost passkey through their recovery passkey. Rule (a) retires the predecessor.
- **S30 An instruction outlives its signer.** An admin signs a revocation instruction and is removed afterwards. The
  instruction stays valid, because rule (b) checks it at its own witnessed position.

#### Failures

- **S13 Every admin credential lapses.** People leave or credentials expire until no trust anchor admin key is
  active. See [Fewer admins than m](#kl-below-m).
- **S41 Fewer admins than m.** Removals, an admin's removal of their own passkey, or expiry leave fewer admins with a
  passkey than m. See [Fewer admins than m](#kl-below-m).
- **S55 A recovery seats one admin.** With m of 2 or more the log is below m right after a recovery. See
  [Fewer admins than m](#kl-below-m).

#### Attacks

- **S14 Publication withheld.** After a rotation or removal, the operator delays or skips the CRSet publish and has
  the retired passkey approve or endorse in the meantime. Until the snapshot is out, the old credential looks
  unrevoked to every verifier. See [A retired passkey approves](#ch-retired).
- **S15 The operator seats itself.** With every signing key and the log server, the operator appends an entry that
  seats its own passkey, or serves a fork with its own first entry. See [The operator alone](#kl-fork).
- **S16 The operator empties the admin set.** It appends unsigned `passkey_revoked` entries until no admin is left,
  to reopen the bootstrap. See [The operator alone](#kl-fork).
- **S17 The operator forges credentials.** It signs member or organisation credentials without any passkey approval,
  or with an approver credential it forged. See [The operator forges](#ch-forge).
- **S18 One colluding former admin.** A former trust anchor admin who kept their passkey approves a seat for the
  operator, and the operator dates it before the removal or withholds the removal. See
  [A removed passkey approves](#kl-retired).
- **S19 m colluding former admins.** As S18, with as many former admins as m. See
  [A removed passkey approves](#kl-retired).
- **S20 Forked key log.** The operator serves a log that drops or replaces entries. See
  [The operator alone](#kl-fork).
- **S21 Split view of the CRSet.** The operator serves a fresh verifier a CRSet history that leaves out a published
  revocation. See [A split view of the CRSet](#ch-crset).
- **S22 Back-dating.** The operator gets a passkey that no longer speaks for its role to sign a credential and dates
  it back to when it did. See [A retired passkey approves](#ch-retired).
- **S23 Withheld trust anchor removal.** The operator serves a fresh verifier a key log without an admin's removal
  and has that admin approve something. See [A removed or revoked credential](#ch-removed).
- **S24 Forged instruction target.** A revocation instruction names a credential the operator forged. See
  [A forged or junk revocation instruction](#ch-instruction).
- **S25 Retired passkey endorses.** A rotated or lost passkey (S09, S10) endorses a new credential that lists the
  attacker's passkey. See [A retired passkey approves](#ch-retired).
- **S26 Removed organisation admin approves.** A removed organisation admin approves a member credential through
  their old approver credential. See [A removed or revoked credential](#ch-removed).
- **S27 Removed trust anchor admin approves.** A removed trust anchor admin approves through an approver credential
  instead of the key log. See [A removed or revoked credential](#ch-removed).
- **S28 Endorsement escalates.** An endorsement changes the role, the organisation or the validity, not only the
  passkeys. See [An endorsement changes more than the passkeys](#an-endorsement-changes-more-than-the-passkeys).
- **S29 Junk successor.** The operator logs a successor of an honest admin's credential, endorsed by a passkey that
  credential does not list, to retire it under rule (a). See [A retired passkey approves](#ch-retired).
- **S33 Two passkeys fill a quorum.** One trust anchor admin's two passkeys approve an entry that needs two admins.
  See [One admin fills a quorum](#kl-quorum).
- **S34 `passkey_revoked` as a removal.** One admin's passkey removes another admin's passkey with a
  `passkey_revoked` entry, where removing the admin needs m. See [One admin fills a quorum](#kl-quorum).
- **S35 A replaced passkey approves.** A passkey its owner replaced or removed approves an entry. See
  [A removed passkey approves](#kl-retired).
- **S36 One insider.** A current trust anchor admin's passkey signs what the operator shows it. See
  [Insiders among the trust anchor admins](#kl-insider).
- **S37 m insiders.** As many trust anchor admins as m sign what the operator shows them. See
  [m insiders, and m lowered](#m-insiders-and-m-lowered).
- **S38 m recovery shares.** The operator holds as many recovery shares as m (`logAllTwoShares`), beyond the assumption.
  See [One admin fills a quorum](#kl-quorum).
- **S39 m lowered.** The admins lower m to the number of passkeys or recovery shares the operator can sign with. See
  [m insiders, and m lowered](#m-insiders-and-m-lowered).
- **S40 An entry logged again.** The operator logs a change of m, a revocation or a passkey removal a second time.
  See [One admin fills a quorum](#kl-quorum).
- **S43 A passkey approves after it stopped speaking for its holder.** Its holder was removed, revoked or replaced,
  their credential lapsed, or their organisation was offboarded. See
  [A removed or revoked credential](#ch-removed).
- **S44 A junk removal.** The operator logs a removal that nobody with the authority signed, to retire an honest
  credential. See [A forged or junk revocation instruction](#ch-instruction).
- **S48 An offboarded organisation approves.** An admin of an offboarded organisation approves a new member. See
  [An organisation is offboarded](#ch-offboard).
- **S49 An organisation insider.** An organisation admin's passkey signs what the operator shows it. See
  [An insider among the admins](#ch-insider).
- **S50 A member insider.** A member's passkey signs what the operator shows it, including the revocation of a forged
  copy of the admin's credential that names the member as its holder. See
  [A forged or junk revocation instruction](#ch-instruction).
- **S51 A trust anchor insider.** A trust anchor admin's passkey signs what the operator shows it, such as the
  credential of an organisation of the operator. See [An insider among the admins](#ch-insider).
- **S53 An insider of another organisation.** An admin of O2 signs what the operator shows them, a member or an admin
  of O1. See [An insider among the admins](#ch-insider).
- **S54 The operator renews an insider's seat.** See [An insider's seat](#an-insiders-seat).
- **S56 One screen misleads every approver.** See [m insiders, and m lowered](#m-insiders-and-m-lowered).
- **S57 A passkey removes itself.** A passkey that no longer speaks for its holder signs its own `passkey_revoked`
  entry, and the operator logs it alone. See [A removed passkey approves](#kl-retired).
- **S58 One recovery share.** While no admin passkey is active, the operator holds one recovery share and counts it as
  one approval of a seat. See [One admin fills a quorum](#kl-quorum).

#### Each scenario and the properties that check it

<!-- mves:begin scenarios -->
| ID | Kind | Scenario | Drawn in | Model actions | Checked by |
| --- | --- | --- | --- | --- | --- |
| <a id="s01"></a>S01 | honest | Trust anchor genesis, approved by m of n founding admins | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do) | `keylog genesis`, `keylog verify` | `theVerifierFollowsTheLog` (keylog, observation)<br>`aLogIsAcceptedAboveTheCompromise` (keylog, observation) |
| <a id="s02"></a>S02 | honest | A trust anchor admin is seated (one admin, or m of n) | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do) | `keylog seat`, `keylog quorumChange` | `aSecondAdminIsSeated` (keylog, observation)<br>`aSeatIsApprovedByQuorum` (keylog, observation) |
| <a id="s03"></a>S03 | honest | A trust anchor admin rotates their passkey | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do) | `keylog rotate` | `aPasskeyIsRotated` (keylog, observation) |
| <a id="s04"></a>S04 | honest | A trust anchor admin is removed (demotion, or revocation of their credential by jti) | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do)<br>[A revocation logged again](passkey-evidence-states.md#a-revocation-logged-again) | `keylog demote`, `keylog revoke`, `keylog quorumChange` | `anAdminIsRemoved` (keylog, observation) |
| <a id="s05"></a>S05 | honest | m of n admins change m, and later entries need the new m (shown with `MultiSig = true`) | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do) | `keylog changeThreshold` | `aThresholdIsChanged` (keylog, observation)<br>`aChangedThresholdApplies` (keylog, observation) |
| <a id="s06"></a>S06 | honest | Recovery after every admin key is gone, by m of n recovery shareholders (shown with `Bootstrap = Recovery`) | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do) | `keylog tick`, `keylog recover` | `recoveryAfterAllAdminsLost` (keylog, observation)<br>`recoveryByShareholders` (keylog, observation) |
| <a id="s07"></a>S07 | honest | An organisation is onboarded by one trust anchor admin | [Removals in the credential chain](passkey-evidence-states.md#removals-in-the-credential-chain) | `chain onboard` | `anOrganisationIsOnboarded` (chain, observation) |
| <a id="s08"></a>S08 | honest | An organisation admin approves a member | [Removals in the credential chain](passkey-evidence-states.md#removals-in-the-credential-chain) | `chain approveMember` | `aMemberIsApproved` (chain, observation) |
| <a id="s09"></a>S09 | honest | A member rotates their passkey by endorsement (shown with `MemberRotation = true`) | [Replacing a passkey](passkey-evidence-states.md#replacing-a-passkey) | `chain rotate` | `aPasskeyIsRotated` (chain, observation) |
| <a id="s10"></a>S10 | honest | An organisation admin replaces a lost passkey with their second passkey (shown with `RecoveryPasskeys = true`) | none | `chain rotateByRecovery` | `anAdminRotatesByRecoveryPasskey` (chain, observation) |
| <a id="s11"></a>S11 | honest | An organisation admin is removed and their CRSet entry revoked | none | `chain removeOrgAdmin`, `chain publish` | `anOrgAdminIsRemoved` (chain, observation) |
| <a id="s12"></a>S12 | honest | Revocation by the holder, an admin of the issuer, or a trust anchor admin (shown with `Instructions = true`) | none | `chain instruct` | `aHolderRevokes` (chain, observation)<br>`anotherOrganisationIsRefused` (chain, observation)<br>`instructionNeedsAuthority` (chain, guarantee) |
| <a id="s13"></a>S13 | failure | Every trust anchor admin credential lapses (person loss, expiry) | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do) | `keylog tick`, `keylog rebootstrap` | `noRecoveryAfterAllAdminsLost` (keylog, guarantee)<br>`recoveryByShareholders` (keylog, observation)<br>`everyAdminPasskeyIsGone` (keylog, observation)<br>`recoveryAfterAllAdminsLost` (keylog, observation) |
| <a id="s14"></a>S14 | attack | The operator delays or skips the CRSet publish after a rotation or removal and uses the retired passkey meanwhile (shown with `Crset = true`) | none | `chain publish`, `chain rotateByRecovery`, `chain removeOrgAdmin`, `chain colludedChoices` | `retiredPasskeyEndorsesNothing` (chain, limit)<br>`approvalsSignedWhileActive` (chain, limit) |
| <a id="s15"></a>S15 | attack | The operator alone seats a trust anchor admin | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do) | `keylog operatorSelfSeats`, `keylog operatorForks`, `keylog operatorLogsOwnSeat` | `operatorAloneSeatsNoAdmin` (keylog, guarantee)<br>`operatorSeatsNoAdmin` (keylog, guarantee) |
| <a id="s16"></a>S16 | attack | The operator alone removes admin passkeys to reopen the bootstrap | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do) | `keylog operatorRemovesPasskey`, `keylog operatorLogsRemoval` | `operatorAloneCannotEmptyAdmins` (keylog, guarantee)<br>`operatorRemovesNoAdmin` (keylog, guarantee) |
| <a id="s17"></a>S17 | attack | The operator alone forges a member or organisation credential | [One passkey that signs what the operator shows it](passkey-evidence-states.md#one-passkey-that-signs-what-the-operator-shows-it) | `chain operatorForges`, `chain operatorForgesApprover`, `chain operatorForgesTaApprover` | `noMemberWithoutOrgAdminPasskey` (chain, guarantee)<br>`noOrganisationWithoutTrustAnchorPasskey` (chain, guarantee)<br>`operatorCredentialsNeedInsider` (chain, guarantee) |
| <a id="s18"></a>S18 | attack | The operator and one former trust anchor admin back-date a seat | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do) | `keylog formerAdminColludes`, `keylog operatorDrops` | `removedAdminApprovesNothingNew` (keylog, guarantee)<br>`removalNotYetSeenIsWithheld` (keylog, limit) |
| <a id="s19"></a>S19 | attack | The operator holds m former admins' passkeys (shown with `Colluders = 2`) | none | `keylog formerAdminsCollude` | `removalNotYetSeenIsWithheld` (keylog, limit) |
| <a id="s20"></a>S20 | attack | The operator serves a forked key log | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do) | `keylog operatorForks`, `keylog operatorDrops`, `keylog operatorServesFork` | `pinnedVerifierRejectsFork` (keylog, guarantee)<br>`aForkIsDetected` (keylog, observation)<br>`acceptedLogDropsNothing` (keylog, guarantee)<br>`acceptedLogIsComplete` (keylog, guarantee) |
| <a id="s21"></a>S21 | attack | The operator serves a CRSet history without a published revocation (split view) (shown with `Crset = true`, `Verifier = Fresh`) | none | `chain publish`, `chain colludedChoices` | `publishedRevocationIsHonoured` (chain, guarantee) |
| <a id="s22"></a>S22 | attack | The operator back-dates an approval by a passkey that no longer speaks for its role | [Removals in the credential chain](passkey-evidence-states.md#removals-in-the-credential-chain) | `chain colludedChoices`, `chain operatorColludes` | `approvalsSignedWhileActive` (chain, limit) |
| <a id="s23"></a>S23 | attack | The operator withholds a trust anchor admin's removal from a fresh verifier | [Removals in the credential chain](passkey-evidence-states.md#removals-in-the-credential-chain) | `chain removeTrustAnchorAdmin`, `chain colludedChoices` | `trustAnchorAuthorityNeedsActiveAdmin` (chain, guarantee)<br>`removalNotYetSeenIsWithheld` (keylog, limit) |
| <a id="s24"></a>S24 | attack | A revocation instruction names a forged target (shown with `Instructions = true`) | none | `chain operatorForges`, `chain instruct` | `instructionNeedsAuthority` (chain, guarantee) |
| <a id="s25"></a>S25 | attack | A retired (rotated or lost) passkey endorses a new credential | [Replacing a passkey](passkey-evidence-states.md#replacing-a-passkey) | `chain rotate`, `chain rotateByRecovery`, `chain colludedChoices` | `retiredPasskeyEndorsesNothing` (chain, limit) |
| <a id="s26"></a>S26 | attack | A removed organisation admin approves a member | [Removals in the credential chain](passkey-evidence-states.md#removals-in-the-credential-chain) | `chain removeOrgAdmin`, `chain colludedChoices` | `removedOrgAdminApprovesNothingNew` (chain, limit) |
| <a id="s27"></a>S27 | attack | A removed trust anchor admin approves through an approver credential (shown with `TaViaCredential = true`) | [Removals in the credential chain](passkey-evidence-states.md#removals-in-the-credential-chain) | `chain removeTrustAnchorAdmin`, `chain colludedChoices` | `trustAnchorAuthorityNeedsActiveAdmin` (chain, guarantee) |
| <a id="s28"></a>S28 | attack | An endorsement changes more than the passkeys | [Replacing a passkey](passkey-evidence-states.md#replacing-a-passkey) | `chain colludedChoices` | `endorsementChangesOnlyKeysAndStatus` (chain, definitional) |
| <a id="s29"></a>S29 | attack | The operator logs a successor its passkey cannot endorse, to retire an honest approver credential (shown with `SuccessorRetires = true`) | [Replacing a passkey](passkey-evidence-states.md#replacing-a-passkey) | `chain operatorLogsJunkSuccessor` | `issuerSignedCredentialsVerify` (chain, guarantee) |
| <a id="s30"></a>S30 | honest | A revocation instruction stays valid after its signer is removed (shown with `Instructions = true`, `WitnessedRemovals = true`) | none | `chain instruct`, `chain removeOrgAdmin` | `anInstructionOutlivesItsSigner` (chain, observation) |
| <a id="s31"></a>S31 | honest | A trust anchor admin adds a second passkey, replaces a lost first one through it, or removes a passkey of their own (shown with `SecondPasskeys = true`) | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do) | `keylog addPasskey`, `keylog rotateBySecond`, `keylog removeSecondPasskey`, `keylog removeOwnPasskey` | `aSecondPasskeyIsAdded` (keylog, observation)<br>`aLostPasskeyIsReplacedBySecond` (keylog, observation)<br>`anAdminRemovesTheirOwnPasskey` (keylog, observation) |
| <a id="s32"></a>S32 | honest | A trust anchor admin's credential is renewed | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do) | `keylog seat`, `keylog tick` | `anAdminCredentialIsRenewed` (keylog, observation) |
| <a id="s33"></a>S33 | attack | One admin's two passkeys fill a quorum of two (shown with `SecondPasskeys = true`) | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do) | `keylog operatorLogsOwnSeat`, `keylog operatorLogsKeyChange`, `keylog operatorLogsRemoval`, `keylog operatorLogsThreshold` | `quorumCountsAdmins` (keylog, guarantee) |
| <a id="s34"></a>S34 | attack | One admin's passkey removes another admin's passkey with a `passkey_revoked` entry, where removing the admin needs m (shown with `MultiSig = true`) | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do) | `keylog operatorLogsRemoval` | `operatorRemovesNoAdmin` (keylog, guarantee) |
| <a id="s35"></a>S35 | attack | A passkey its owner replaced approves an entry (shown with `RotatedOutKeys = true`) | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do) | `keylog operatorLogsOwnSeat`, `keylog operatorLogsKeyChange`, `keylog operatorLogsRemoval` | `replacedPasskeyApprovesNothing` (keylog, guarantee) |
| <a id="s36"></a>S36 | attack | A current admin's passkey signs what the operator shows it: misled by the approval screen or a batch, robbed, or disloyal (shown with `Insiders = Set(A1)`) | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do) | `keylog operatorLogsOwnSeat`, `keylog operatorLogsKeyChange`, `keylog operatorLogsRemoval`, `keylog operatorLogsThreshold` | `acceptedLogIsHonest` (keylog, guarantee)<br>`acceptedStateIsHonest` (keylog, guarantee)<br>`operatorChangesNoThreshold` (keylog, guarantee)<br>`unchangedQuorumKeepsLogHonest` (keylog, guarantee)<br>`theOperatorChangesAnInsidersPasskeys` (keylog, observation)<br>`anInsiderIsLockedOut` (keylog, observation)<br>`anInsiderIsRemovedByTheQuorum` (keylog, observation)<br>`aLockedOutInsiderIsRemoved` (keylog, observation) |
| <a id="s37"></a>S37 | attack | As many admins as m sign what the operator shows them (shown with `Insiders = Set(A1, A2)`) | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do) | `keylog operatorLogsOwnSeat`, `keylog operatorLogsKeyChange`, `keylog operatorLogsRemoval`, `keylog operatorLogsThreshold` | `unchangedQuorumKeepsLogHonest` (keylog, guarantee) |
| <a id="s38"></a>S38 | attack | The operator holds recovery shares (shown with `RecoveryColluders = Set(R1, R2)`) | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do) | `keylog operatorLogsOwnSeat`, `keylog operatorLogsKeyChange` | `unchangedQuorumKeepsLogHonest` (keylog, guarantee) |
| <a id="s39"></a>S39 | attack | The admins lower m to the number of passkeys or recovery shares the operator can sign with (shown with `MultiSig = true`) | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do)<br>[The decided design: two admins, never stuck](passkey-evidence-states.md#the-decided-design-two-admins-never-stuck) | `keylog changeThreshold`, `keylog operatorLogsOwnSeat` | `loweredQuorumKeepsLogHonest` (keylog, limit) |
| <a id="s40"></a>S40 | attack | The operator logs an entry again: a change of m, a revocation, a passkey removal (shown with `Relogging = true`) | [A change of m logged again](passkey-evidence-states.md#a-change-of-m-logged-again)<br>[A revocation logged again](passkey-evidence-states.md#a-revocation-logged-again)<br>[A passkey removal logged again](passkey-evidence-states.md#a-passkey-removal-logged-again) | `keylog operatorRelogs` | `nothingIsLoggedTwice` (keylog, guarantee)<br>`theAdminsRaiseTheThresholdAgain` (keylog, observation)<br>`aRemovedAdminIsSeatedAgain` (keylog, observation)<br>`aRemovedPasskeyIsListedAgain` (keylog, observation) |
| <a id="s41"></a>S41 | failure | Fewer admins than m have a passkey left (shown with `Quorum = 2`) | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do)<br>[The decided design: two admins, never stuck](passkey-evidence-states.md#the-decided-design-two-admins-never-stuck)<br>[Recovery while fewer admins than m remain](passkey-evidence-states.md#recovery-while-fewer-admins-than-m-remain) | `keylog demote`, `keylog revoke`, `keylog removeOwnPasskey`, `keylog tick` | `fewerAdminsThanTheQuorumRemain` (keylog, observation)<br>`anEntryIsLoggedBelowQuorum` (keylog, observation)<br>`belowQuorumApprovesOnlyOwnChanges` (keylog, guarantee)<br>`quorumCanBeRestored` (keylog, limit) |
| <a id="s42"></a>S42 | honest | A removal is a signed instruction with an effect: an admin revokes a member, a trust anchor admin removes an organisation admin, a holder revokes their own credential (shown with `SignedRemovals = true`) | [Removals in the credential chain](passkey-evidence-states.md#removals-in-the-credential-chain) | `chain revokeBy` | `anAdminRevokesAMember` (chain, observation)<br>`aTrustAnchorAdminRemovesAnOrgAdmin` (chain, observation)<br>`aHolderRevokesTheirOwnCredential` (chain, observation) |
| <a id="s43"></a>S43 | attack | A passkey approves after it stopped speaking for its holder: removed, revoked, replaced, lapsed or offboarded (shown with `SignedRemovals = true`) | [Removals in the credential chain](passkey-evidence-states.md#removals-in-the-credential-chain)<br>[Replacing a passkey](passkey-evidence-states.md#replacing-a-passkey)<br>[Expiry and renewal](passkey-evidence-states.md#expiry-and-renewal)<br>[Offboarding an organisation](passkey-evidence-states.md#offboarding-an-organisation) | `chain operatorColludes`, `chain revokeBy`, `chain removeTrustAnchorAdmin` | `approvalsSignedWithAuthority` (chain, guarantee) |
| <a id="s44"></a>S44 | attack | The operator logs a removal that nobody with the authority signed, to retire an honest credential (shown with `SignedRemovals = true`) | [Removals in the credential chain](passkey-evidence-states.md#removals-in-the-credential-chain) | `chain operatorLogsInstruction` | `removalsCountExactlyWhenAuthorised` (chain, guarantee)<br>`everyIssuerCheckedCredentialVerifies` (chain, guarantee)<br>`anInstructionIsRefused` (chain, observation) |
| <a id="s45"></a>S45 | honest | A credential in the chain reaches the end of its validity and is renewed, or lapses (shown with `Renewals = true`) | [Expiry and renewal](passkey-evidence-states.md#expiry-and-renewal) | `chain renewOrgAdmin`, `chain tick` | `anAdminCredentialIsRenewed` (chain, observation)<br>`anAdminCredentialLapses` (chain, observation) |
| <a id="s46"></a>S46 | honest | An organisation has two admins: the first seats the second, either approves members, either removes the other (shown with `SecondAdmin = true`) | [Two admins of one organisation](passkey-evidence-states.md#two-admins-of-one-organisation) | `chain seatSecondAdmin`, `chain approveMemberBySecondAdmin`, `chain revokeBy` | `aSecondAdminIsSeated` (chain, observation)<br>`aSecondAdminApprovesAMember` (chain, observation)<br>`anAdminRemovesAnotherAdmin` (chain, observation) |
| <a id="s47"></a>S47 | honest | A trust anchor admin offboards an organisation (shown with `Offboarding = true`) | [Offboarding an organisation](passkey-evidence-states.md#offboarding-an-organisation) | `chain revokeBy` | `anOrganisationIsOffboarded` (chain, observation) |
| <a id="s48"></a>S48 | attack | An admin of an offboarded organisation approves a new member (shown with `Offboarding = true`) | [Offboarding an organisation](passkey-evidence-states.md#offboarding-an-organisation) | `chain operatorColludes` | `offboardedOrganisationApprovesNothingNew` (chain, guarantee) |
| <a id="s49"></a>S49 | attack | An organisation admin's passkey signs what the operator shows it (shown with `Insiders = Set(B0)`) | [One passkey that signs what the operator shows it](passkey-evidence-states.md#one-passkey-that-signs-what-the-operator-shows-it) | `chain operatorColludes` | `operatorCredentialsNeedInsider` (chain, guarantee)<br>`organisationInsiderStaysInOrganisation` (chain, guarantee)<br>`anInsiderSeatsTheOperator` (chain, observation)<br>`theOperatorsAdminSeatApproves` (chain, observation) |
| <a id="s50"></a>S50 | attack | A member's passkey signs what the operator shows it: the revocation of a forged copy that names the member as its holder (shown with `Insiders = Set(C0)`) | [A member who signs what the operator shows them](passkey-evidence-states.md#a-member-who-signs-what-the-operator-shows-them) | `chain operatorLogsInstruction`, `chain operatorForges` | `removalsCountExactlyWhenAuthorised` (chain, guarantee)<br>`instructionNeedsAuthority` (chain, guarantee)<br>`theInsiderRevokesTheirOwnCredential` (chain, observation)<br>`aForgedCopyIsShown` (chain, observation)<br>`removingAForgedCopyRetiresNobody` (chain, observation) |
| <a id="s51"></a>S51 | attack | A trust anchor admin's passkey signs what the operator shows it (shown with `Insiders = Set(A0)`) | [An insider among the trust anchor admins, with two approvals needed](passkey-evidence-states.md#an-insider-among-the-trust-anchor-admins-with-two-approvals-needed) | `chain operatorColludes` | `trustAnchorInsiderApprovesNothingAlone` (chain, guarantee)<br>`aRogueOrganisationIsOnboarded` (chain, observation) |
| <a id="s52"></a>S52 | honest | A member and an admin replace their passkeys while removals have an effect (shown with `MemberRotation = true`, `SignedRemovals = true`) | [Replacing a passkey](passkey-evidence-states.md#replacing-a-passkey) | `chain rotate`, `chain rotateByRecovery` | `aMemberReplacesTheirPasskey` (chain, observation)<br>`anAdminReplacesALostPasskey` (chain, observation) |
| <a id="s53"></a>S53 | attack | An admin of another organisation signs what the operator shows it: a member or an admin of O1 (shown with `Insiders = Set(D0)`) | [One passkey that signs what the operator shows it](passkey-evidence-states.md#one-passkey-that-signs-what-the-operator-shows-it) | `chain operatorColludes` | `organisationInsiderStaysInOrganisation` (chain, guarantee)<br>`anotherOrganisationsAdminApprovesInO1` (chain, observation) |
| <a id="s54"></a>S54 | attack | The operator renews an insider's seat: with the insider's passkey, and once the seat lists the operator's passkey, with that alone (shown with `Insiders = Set(A1)`) | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do)<br>[The decided design: two admins, never stuck](passkey-evidence-states.md#the-decided-design-two-admins-never-stuck)<br>[An insider's seat, with m approvals needed for every renewal](passkey-evidence-states.md#an-insiders-seat-with-m-approvals-needed-for-every-renewal) | `keylog operatorLogsKeyChange`, `keylog tick`, `keylog recover` | `operatorRenewsNoSeat` (keylog, limit)<br>`theOperatorRenewsALockedOutSeat` (keylog, observation)<br>`recoveryFollowsALockout` (keylog, observation)<br>`anOperatorCredentialIsAcceptedAboveTheCompromise` (keylog, observation) |
| <a id="s55"></a>S55 | failure | A recovery seats one admin, so with m of 2 or more fewer admins than m remain (shown with `Quorum = 2`) | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do)<br>[The decided design: two admins, never stuck](passkey-evidence-states.md#the-decided-design-two-admins-never-stuck)<br>[Recovery while fewer admins than m remain](passkey-evidence-states.md#recovery-while-fewer-admins-than-m-remain) | `keylog tick`, `keylog recover`, `keylog removeOwnPasskey` | `quorumCanBeRestored` (keylog, limit)<br>`aRecoveryLeavesTheLogBelowQuorum` (keylog, observation)<br>`theQuorumIsRestoredAfterARecovery` (keylog, observation)<br>`theHonestLogFallsBelowTheQuorum` (keylog, observation) |
| <a id="s56"></a>S56 | attack | One approval screen or one batch misleads every approving admin at once (shown with `Insiders = Set(A1, A2)`) | [The trust anchor key log against everything the operator can do](passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do) | `keylog operatorLogsOwnSeat`, `keylog operatorLogsThreshold` | `unchangedQuorumKeepsLogHonest` (keylog, guarantee) |
| <a id="s57"></a>S57 | attack | A passkey that no longer speaks for its holder signs its own removal, and the operator logs it alone | none | `keylog operatorLogsRemoval` | `operatorRemovesNoAdmin` (keylog, guarantee)<br>`acceptedLogIsHonest` (keylog, guarantee) |
| <a id="s58"></a>S58 | attack | While no admin passkey is active, the operator holds one recovery share and counts it as one approval of a seat (shown with `RecoveryColluders = Set(R1)`) | none | `keylog operatorLogsOwnSeat` | `recoverySharesBelowQuorumSeatNobody` (keylog, guarantee) |
| <a id="s59"></a>S59 | failure | A recovery share is lost or leaks; m admins replace it, and the operator cannot replace the shares itself | [The decided design: two admins, never stuck](passkey-evidence-states.md#the-decided-design-two-admins-never-stuck) | `keylog replaceShare`, `keylog operatorLogsShares` | `sharesCanBeReplaced` (keylog, guarantee)<br>`operatorChangesNoShares` (keylog, guarantee)<br>`aRecoveryShareIsReplaced` (keylog, observation) |
| <a id="s60"></a>S60 | failure | An honest entry that fails on the anchored log is anchored, and no log replays again | [The decided design: two admins, never stuck](passkey-evidence-states.md#the-decided-design-two-admins-never-stuck) | `keylog operatorLogsKeyChange`, `keylog addPasskey` | `witnessedLogReplays` (keylog, guarantee) |
| <a id="s61"></a>S61 | failure | The admins raise m above the number of recovery shares, every seat lapses, and recovery is out of reach (shown with `TrustAnchorPeople = Set(A1, A2, A3)`) | none | `keylog changeThreshold`, `keylog tick`, `keylog recover` | `quorumCanBeRestored` (keylog, limit)<br>`aRecoveryFollowsARaiseAboveTheShares` (keylog, observation) |
| <a id="s62"></a>S62 | attack | The operator locks an insider's seat to its own passkey while m admins are counted, so recovery stays shut and the honest admins are short of m until the seat lapses (shown with `Insiders = Set(A1)`) | [The decided design: two admins, never stuck](passkey-evidence-states.md#the-decided-design-two-admins-never-stuck) | `keylog operatorLogsKeyChange`, `keylog tick`, `keylog recover` | `stallIsBounded` (keylog, guarantee)<br>`theKeyLogStalls` (keylog, observation) |
| <a id="s63"></a>S63 | attack | An admin's passkey is removed or their seat lapses, the operator keeps the passkey, and a recovery or a new seat lists it again | [The decided design: two admins, never stuck](passkey-evidence-states.md#the-decided-design-two-admins-never-stuck) | `keylog removeOwnPasskey`, `keylog recover` | `honestEntriesListNoFormerKey` (keylog, definitional) |
<!-- mves:end scenarios -->

### Guarantees

The meaning, the kind and the verdicts of every property are in the [evidence table](#evidence-tables), which gives
each property an anchor of its own. The two models check two sets of properties.

- **The modules checked by verdict only** (`logV200*`, `logDesign*`, `logCombined*`, `chainAt82c4c76`,
  `chainV200*`, `chainDesign*`, `chainCombined*` and `chainUnverifiedApprover`) give the operator no insider. They
  check the guarantees against the operator alone, `operatorAloneSeatsNoAdmin` and its companions, and the four
  limits of 2.0.0. A control among them checks only the properties its missing rule should break.
- **The modules with a state chart** (`logAll` and its controls, `logV200AllAttacks`, the `logReplay*` modules,
  `logDecided` and its controls, and every chain family from `chainRemovals` on) check `LOG_ALL` with the three limits
  of the design, the `logDecided` family also `LOG_DECIDED`, or `CHAIN_ALL` (`plans.mts`). `logDecidedThreeAdmins`,
  `logDecidedFourAdmins` and `logDecidedThreeAdminsSharedThreshold` belong to the `logDecided` family and check the
  same sets, but have no chart of their own: they are too large to draw. A control among them checks every property its design checks. The key log set exempts an
  insider's own entries (`breach` in `keylog.qnt`), because `operatorAloneSeatsNoAdmin` counts an entry an
  insider's passkey approves as the operator's. Eleven key log properties are stated only for a log accepted
  [above the compromise](#terms) (`quorumExceedsCompromise`). `quorumCountsAdmins`,
  `belowQuorumApprovesOnlyOwnChanges`, `nothingIsLoggedTwice`, `pinnedVerifierRejectsFork` and
  `removedAdminApprovesNothingNew` are stated for every accepted log. `CHAIN_ALL` holds every chain property of the
  first set as well, except `publishedRevocationIsHonoured`, because no module with a state chart has a CRSet.

What a generated meaning does not say:

- `noRecoveryAfterAllAdminsLost` is checked in `logDesignGenesisOnly`. With recovery keys, its negation
  `recoveryAfterAllAdminsLost` is an observation (`logDesignRecovery`).
- `trustAnchorAuthorityNeedsActiveAdmin` is definitional where the verifier sees the key log: with the witness, or
  for a current verifier.
- `endorsementChangesOnlyKeysAndStatus` is definitional: it restates §4.3 step 7. That a new CRSet entry names one of
  the old operators (`statusCarried`) is checked by the evidence vectors, not by this property.
- `instructionNeedsAuthority` is checked in the 2.0.0 modules, the `chainDesign*` modules,
  `chainCombinedRulesInstructions` and every chain module with a state chart. The other `chainCombined*` modules
  switch instructions off, so it is not exercised there and they do not check it.
- `issuerSignedCredentialsVerify` is checked in the rules modules without a CRSet, with the control
  `chainCombinedJunkSuccessor`, and in every chain module with a state chart. In the CRSet modules a snapshot published at the instant of an honest approval
  counts as revoking at that instant, so the property is not checked there.
- `publishedRevocationIsHonoured` is definitional where the verifier sees the CRSet: with the witness, or with
  pinning.

### Premises

Some guarantees speak about a situation that not every module reaches. A guarantee counts as evidence only in a
module where an observation shows that situation reached. Elsewhere it holds vacuously. The property tables then say
"no evidence" in place of "holds", the evidence table lists the module apart, and no pair of modules counts the
hold, so it shows no rule and no limit. `PREMISES` in `plans.mts` names each premise, and the models' `README.md`
says how the check uses them.

- `belowQuorumApprovesOnlyOwnChanges` needs an entry logged below m (`anEntryIsLoggedBelowQuorum`), so no module
  with m = 1 is evidence for it.
- `quorumCountsAdmins` needs an entry after the genesis that needs more than one approval. The genesis needs m too,
  but it is the entry the verifier is configured with. A change of m shows such an entry (`aThresholdIsChanged`). Of
  the modules that check `quorumCountsAdmins`, only `logAll`, `logAllRenewalNeedsQuorum`,
  `logAllRecoveryBelowQuorum` and the three decided modules declare that observation, and `logDecided` never reaches
  it: with two admins m stays 2. So the other modules are no evidence for it, `logDecided` and the controls of
  `logAll` and `logDecided` included.
- `offboardedOrganisationApprovesNothingNew` needs O1 offboarded (`anOrganisationIsOffboarded`). Only
  `chainOffboarding`, `chainOffboardingNoRuleC` and `chainAll` can offboard O1, and only `chainOffboarding` and
  `chainAll` declare the observation. The other chain modules check the property, and it holds there vacuously.
- The eleven key log properties stated above the compromise need a log of more than the genesis, accepted while every m
  the admins chose exceeds the insiders and the recovery shares the operator holds
  (`aLogIsAcceptedAboveTheCompromise`, declared for every key log module). The condition is false from the start in
  `logAllQuorum1`, `logAllTwoInsiders` and `logAllTwoShares`, so these modules are no evidence for those properties
  (from the constants). `unchangedQuorumKeepsLogHonest` is stated without the condition and shows what they let
  through.
- The limit `operatorRenewsNoSeat` needs more: a credential the operator made, accepted under that condition
  (`anOperatorCredentialIsAcceptedAboveTheCompromise`). An honest second entry reaches the weaker premise above. Only
  `logAll`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum` and the three decided modules declare it.
- The limit `quorumCanBeRestored` needs fewer admins than m with an active passkey in the log the honest
  parties build on (`theHonestLogFallsBelowTheQuorum`), declared in the same six modules. The served log's
  `fewerAdminsThanTheQuorumRemain` is not that premise, because it excludes the case where every admin has lapsed.
- `stallIsBounded` needs a stall in which the operator holds a seat: an admin who cannot act has a seat that lists
  the operator's passkey (`theKeyLogStalls`), declared in the three decided modules.
- `noRecoveryAfterAllAdminsLost` needs every admin passkey gone (`everyAdminPasskeyIsGone`), declared in
  `logDesignGenesisOnly`, the module that checks it.

### Bounds

The bounds are small on purpose. Each property concerns one attacker move against one honest history, and the
smallest history that shows a weakness is a few steps long. Larger bounds were not checked. Every key log module has
a clock of 0 to 2, and every chain module one of 0 to 2 except `chainCombinedRulesInstructions` and the `...OneTick`
modules (0 to 1). Each `...OneTick` module is a module of the same name without the suffix, with its clock cut to one
tick: `chainAll`, the `chainTwoAdmins*` modules and the `chainInsider*` modules with a chart have too many states
for the run limit at a clock of 0 to 2. The charts draw the `...OneTick` modules instead (see [Passkey evidence state
charts](passkey-evidence-states.md)); `chainAll` has no chart. The pair with and without a second trust anchor
approval is drawn from `...OneTickOneMove` modules, which also allow one operator move instead of two.

The trust anchor key log:

- **`logV200*` and `logDesign*`** (2.0.0 and the design rules one at a time): admins A1 and A2, recovery holder R,
  m = 1, admin credentials valid for one step, logs of at most three entries, two operator moves, one colluding
  former admin, no insider.
- **`logCombined*`** (the design against the operator alone): the same, with recovery shareholder R1. With m-of-n
  (`logCombinedQuorum*`, `logCombinedFull*`): founders A1 and A2 with m = 2 (1 in `logCombinedQuorumK1*`) and
  recovery shareholders R1 and R2. Two colluding former admins in `logCombinedFull*`, one elsewhere. A removal
  followed by a colluded approval fits (genesis, removal, approval), and so does a change of m before either. Two
  removals and an approval do not, because that needs four entries.
- **`logAll` and its controls** (the design against the operator with an insider): founders A1 and A2 with m = 2 (1
  in `logAllQuorum1`), recovery shareholders R1 and R2, second passkeys, two colluding former admins, insider A1 (A1
  and A2 in `logAllTwoInsiders`), and recovery share R1 in the operator's hands (R1 and R2 in `logAllTwoShares`).
  Admin credentials valid for one step, logs of at most three entries, two operator moves.
- **`logDecided` and its controls** (the decided key log against the operator with an insider): the bounds of
  `logAll`, with `RenewalNeedsQuorum`, `RecoveryBelowQuorum`, m of at least 2 (`MinQuorum`), recovery shares that
  m admins replace (`ShareRotation`) under a recovery threshold of their own (`RecoveryThreshold`), and honest parties
  who build on the anchored log (`AnchorChecks`). No honest entry lists a passkey again once it is no longer active
  (`FreshPasskeys`), and every admin who can act approves an honest entry. The honest admins replace R1 with R3, and
  the operator logs its own share entry that names R1 and its own key. `logDecidedThreeAdmins` seats founders A1, A2
  and A3 with m = 2, which the admins may raise to 3 and lower again, and `logDecidedFourAdmins` seats four. With three
  entries a log holds the genesis and two more: a raise of m after a removal fits, but no entry after it. With four
  admins the genesis, a raise of m to 4 and the operator's change of the insider stall the log, so each of the three
  design modules reaches the stall (`theKeyLogStalls`).
  `replaceShare` replaces R1 alone, so a second replacement of the shares is not modelled. The controls drop one rule each: `logDecidedUncheckedAnchoring` builds on the
  honest parties' own record, `logDecidedQuorumByPasskey` counts passkeys, `logDecidedRelistsPasskeys` lists a
  person's passkey again, and `logDecidedThreeAdminsSharedThreshold` gives recovery the m in force in the three-admin
  module. Five admins or more are argued from four: the rules count admins and approvals, and nothing in them
  depends on the names beyond their order.
- **`logV200AllAttacks`** (2.0.0 against former, replaced and removed passkeys that sign any entry, and entries
  logged again): A1 and A2, recovery holder R1, m = 1, second passkeys, two colluding former admins, no insider, one
  operator move.
- **`logReplay*`** (an entry logged again): logs of four entries (five in `logReplayPasskey*`), credentials valid
  for two steps, one operator move, no insider, two colluding former admins. `logReplayThreshold*` has m = 2, the
  others m = 1. `logReplayPasskey*` has one admin, A1, with a second passkey. Each replay needs a log this long, so
  each has a module of its own.

The evidence chain. Every module has one operator signature without the issuer duties per operator move.

- **`chainAt82c4c76`, `chainV200*` and `chainDesign*`**: one trust anchor admin, O1 with admin B (passkey B0) and
  member C (passkey C0), O2 with admin D, credentials valid for two steps, at most eight credentials, one
  instruction, one operator move. Revocation instructions and member rotation are on. No recovery passkey.
  `chainAt82c4c76` is the text of commit 82c4c76, before the instruction authority and target checks of 2.0.0.
- **`chainCombined*` and `chainUnverifiedApprover`**: the same people, with B's recovery passkey B2 and replacement
  B1. Revocation instructions and the member's own rotation are switched off (`Instructions`, `MemberRotation`), so
  `instructionNeedsAuthority` is not exercised, and B's lost-passkey rotation (S10) stands in for S09 in the
  retired-passkey attack. `chainCombinedRulesInstructions` switches both on, with at most seven credentials.
- **The chain families with a state chart**: trust anchor admin A (passkey A0, and a second admin G0 only with
  `TaQuorum = 2`), O1 with admin B (B0) and member C (C0), O2 with admin D (D0). Credentials valid for two steps (one
  in `chainExpiry*` and `chainAll`). At most seven credentials (eight in `chainTwoAdmins*`, `chainInsider*` and
  `chainAll`). At most one instruction (two in `chainRemovals*`, `chainTwoAdmins*` and `chainAll`). One operator
  move (two in `chainInsider*`). `chainTwoAdmins*` and `chainAll` add O1's second admin E (E0). `chainRotation*` and
  `chainAll` add B's recovery passkey and C's replacement passkey. In `chainInsider*` one passkey at a time is the
  insider: none, B0, D0, C0 or A0.

### Abstractions

- Cryptography is given. A passkey assertion exists only when its holder made it.
- The witness is one party and stands for a witness quorum. With it, the operator can give an entry or a credential
  only the time it shows it to the witness, and the witness cosigns only a consistent extension of its last head.
  The operator could also show a credential to the witness later than it signed it. That only makes its time later,
  so the model gives every credential the witnessed time of its signing.
- In `chain.qnt` a current verifier is the best case without a witness. It holds the honest heads of every log as of
  now. A fresh verifier is the worst case. A verifier whose pinned head is stale lies in between. `keylog.qnt` models
  that case (the head is a state variable), and `chain.qnt` does not.
- In `chain.qnt` the witness is an input, not a mechanism. With it, the verifier sees the honest key logs, the honest
  CRSet snapshots and the witnessed order of credentials and removals. The properties that follow from that view
  alone are definitional there (see [Guarantees](#guarantees)). `keylog.qnt` checks the witness as a mechanism for
  the trust anchor key log. The CRSet witness and the organisation key logs are not modelled as mechanisms.
- In the trust anchor key log a removal is already a log entry and takes effect as soon as it is logged, so the CRSet
  adds nothing there. m-of-n concerns the key log only. Organisation key logs and the CRSet concern the chain only.
- The CRSet is modelled by what the verifier can trust of it: every honest snapshot (with a witness, or for a current
  verifier with `prev` walking), or none (fresh, or without pinning). Revocations are permanent, so the verifier
  treats an entry as revoked at `t` when any snapshot published at or before `t` holds it. The operator publishes
  when it chooses and may never publish.
- Rules (a), (b) and (c) order credentials by their position in the witnessed log, not by time, so two events at the
  same instant are still ordered. With `WitnessOrder = "Witness"` the same holds for a trust anchor approval and the
  removal of its passkey from the key log.
- `keylog.qnt` has no order within one instant. `replacedPasskeyApprovesNothing` counts a passkey as replaced when
  its owner replaced it by the instant it signed, so a removal and a rotation in the same instant count as one
  breach, not as a replaced passkey's approval.
- Without `FreshPasskeys`, in every module before the decisions, a recovery seat in `keylog.qnt` lists the passkey
  its holder had before (`cur(p)` in `recover`), even one they removed. A real recovery seats a new passkey. The
  operator loses a former passkey once the honest log lists it again (`formerKey`), so the model treats it as new.
  Whether any verdict of those modules depends on this is not checked. With `FreshPasskeys` the seat lists a new
  passkey (`seatKey`), and without it in the decided design only `honestEntriesListNoFormerKey` breaks
  (`logDecidedRelistsPasskeys`, S63).

### Evidence tables

The two matrices give the verdicts of the modules checked by verdict only, by property. The evidence table lists, for
every property, what it says and its result in every module that checks it. The last table gives the size of every
module. The table of a single module is under "Module results" in the models' `README.md` for a module without a
chart, and on the [state chart page](passkey-evidence-states.md) for one with a chart.

<!-- mves:begin logMatrix -->
| Module | m-of-n | Witness | `operatorAloneSeatsNoAdmin` | `operatorAloneCannotEmptyAdmins` | `removedAdminApprovesNothingNew` | `pinnedVerifierRejectsFork` | `removalNotYetSeenIsWithheld` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `logCombinedMinimal` | 1 | no | holds | holds | holds | holds | breaks |
| `logCombinedMinimalNoPinning` | 1, no pinning | no | breaks | holds | holds | breaks | breaks |
| `logCombinedQuorum` | 2 of 2 | no | holds | holds | holds | holds | breaks |
| `logCombinedQuorumK1` | 1 of 2 | no | not checked | not checked | not checked | not checked | breaks |
| `logCombinedQuorumK1NoAtCheck` | 1 of 2, no check at `at` | no | not checked | not checked | breaks | not checked | not checked |
| `logCombinedQuorumGenesisOnly` | 2 of 2, genesis, recovery and m only | no | not checked | not checked | not checked | not checked | breaks |
| `logCombinedWitness` | 1 | yes | holds | holds | holds | holds | holds |
| `logCombinedWitnessNoPinning` | 1, no pinning | yes | holds | holds | holds | holds | holds |
| `logCombinedFull` | 2 of 2, 2 colluders | yes | holds | holds | holds | holds | holds |
| `logCombinedFullNoWitness` | 2 of 2, 2 colluders | no | not checked | not checked | not checked | not checked | breaks |
| `logCombinedWitnessNoAtCheck` | 1, no check at `at` | yes | not checked | not checked | breaks | not checked | breaks |
| `logCombinedFullNoAtCheck` | 2 of 2, 2 colluders, no check at `at` | yes | not checked | not checked | breaks | not checked | breaks |

A cell gives the result of the property in that module: holds, breaks or no evidence. "not checked": the module does not check the property. "not run yet": the module has no record of the current model text.
<!-- mves:end logMatrix -->

<!-- mves:begin chainMatrix -->
| Module | Witness | Org logs | CRSet | Rules | Verifier | `noMemberWithoutOrgAdminPasskey` | `noOrganisationWithoutTrustAnchorPasskey` | `trustAnchorAuthorityNeedsActiveAdmin` | `publishedRevocationIsHonoured` | `removedOrgAdminApprovesNothingNew` | `retiredPasskeyEndorsesNothing` | `approvalsSignedWhileActive` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `chainCombinedMinimal` | no | no | no | no | current | holds | holds | holds | not checked | breaks | breaks | breaks |
| `chainCombinedFresh` | no | no | no | no | fresh | holds | holds | breaks | not checked | breaks | breaks | breaks |
| `chainCombinedOrgLogs` | no | yes | no | no | current | holds | holds | holds | not checked | holds | breaks | breaks |
| `chainCombinedCrset` | no | no | cadence, pinned | no | current | holds | holds | holds | holds | breaks | breaks | breaks |
| `chainCombinedCrsetNoPinning` | no | no | cadence, not pinned | no | current | not checked | not checked | not checked | breaks | breaks | breaks | breaks |
| `chainCombinedCrsetFresh` | no | no | cadence, pinned | no | fresh | holds | holds | breaks | breaks | breaks | breaks | breaks |
| `chainCombinedWitness` | yes | no | no | no | fresh | holds | holds | holds | not checked | breaks | breaks | breaks |
| `chainCombinedFull` | yes | yes | cadence, pinned | no | fresh | holds | holds | holds | holds | holds | breaks | breaks |
| `chainCombinedFullNoWitness` | no | yes | cadence, pinned | no | fresh | not checked | not checked | breaks | breaks | breaks | breaks | breaks |
| `chainCombinedSuccessorRule` | yes | no | no | a | fresh | holds | holds | holds | not checked | breaks | breaks | breaks |
| `chainCombinedRemovalRuleOnly` | yes | no | no | b | fresh | not checked | not checked | not checked | not checked | breaks | breaks | breaks |
| `chainCombinedRules` | yes | no | no | a, b | fresh | holds | holds | holds | not checked | holds | holds | holds |
| `chainCombinedJunkSuccessor` | yes | no | no | a counting unverified successors, b | fresh | not checked | not checked | not checked | not checked | not checked | not checked | not checked |
| `chainCombinedRulesInstructions` | yes | no | no | a, b; instructions, member rotation | fresh | holds | holds | holds | not checked | holds | holds | holds |
| `chainCombinedRulesNoWitness` | no | no | no | a, b | fresh | not checked | not checked | not checked | not checked | breaks | breaks | breaks |
| `chainCombinedFullRules` | yes | yes | cadence, pinned | a, b | fresh | holds | holds | holds | holds | holds | holds | holds |
| `chainCombinedFullRemovalRuleOnly` | yes | yes | cadence, pinned | b | fresh | holds | holds | holds | holds | holds | breaks | breaks |
| `chainCombinedFullSuccessorRule` | yes | yes | cadence, pinned | a | fresh | holds | holds | holds | holds | holds | breaks | breaks |
| `chainCombinedFullRulesNoWitness` | no | yes | cadence, pinned | a, b | fresh | holds | holds | breaks | breaks | breaks | breaks | breaks |
| `chainUnverifiedApprover` | no | no | no | approver chain not verified | fresh | breaks | breaks | not checked | not checked | not checked | not checked | not checked |
| `chainCombinedFreshUnverifiedApprover` | no | no | no | approver chain not verified, trust anchor authority from the key log only | fresh | breaks | holds | not checked | not checked | not checked | not checked | not checked |

A cell gives the result of the property in that module: holds, breaks or no evidence. "not checked": the module does not check the property. "not run yet": the module has no record of the current model text.
<!-- mves:end chainMatrix -->

<!-- mves:begin evidence -->
| What it says | Property | Kind | Model | Result |
| --- | --- | --- | --- | --- |
| A log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. | <a id="property-operatorAloneSeatsNoAdmin"></a>`operatorAloneSeatsNoAdmin` | guarantee | keylog | breaks in `logV200`, `logV200Pinned`, `logV200PinnedSignedRemovals`, `logCombinedMinimalNoPinning`<br>holds in `logDesignRecovery`, `logDesignGenesisOnly`, `logDesignNoAtCheck`, `logCombinedMinimal`, `logCombinedQuorum`, `logCombinedWitness`, `logCombinedWitnessNoPinning`, `logCombinedFull` |
| Every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. | <a id="property-operatorAloneCannotEmptyAdmins"></a>`operatorAloneCannotEmptyAdmins` | guarantee | keylog | breaks in `logV200`, `logV200Pinned`<br>holds in `logV200PinnedSignedRemovals`, `logDesignRecovery`, `logDesignGenesisOnly`, `logDesignNoAtCheck`, `logCombinedMinimal`, `logCombinedMinimalNoPinning`, `logCombinedQuorum`, `logCombinedWitness`, `logCombinedWitnessNoPinning`, `logCombinedFull` |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. | <a id="property-removedAdminApprovesNothingNew"></a>`removedAdminApprovesNothingNew` | guarantee | keylog | breaks in `logV200`, `logV200Pinned`, `logV200PinnedSignedRemovals`, `logDesignNoAtCheck`, `logCombinedQuorumK1NoAtCheck`, `logCombinedWitnessNoAtCheck`, `logCombinedFullNoAtCheck`, `logAllNoAtCheck`, `logAllBootstrapWhileEmpty`, `logAllPkRevBySingle`, `logAllQuorum1`, `logAllQuorumSecurityLayerOnly`, `logV200AllAttacks`, `logReplayThresholdJtiOnly`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`<br>holds in `logDesignRecovery`, `logDesignGenesisOnly`, `logCombinedMinimal`, `logCombinedMinimalNoPinning`, `logCombinedQuorum`, `logCombinedWitness`, `logCombinedWitnessNoPinning`, `logCombinedFull`, `logAll`, `logAllNoWitness`, `logAllUnsignedPkRev`, `logAllNoPinning`, `logAllQuorumByPasskey`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllTwoInsiders`, `logAllTwoShares`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logReplayThreshold`, `logReplayRemoval`, `logReplayPasskey`, `logReplayPasskeyJtiOnly`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold` |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | <a id="property-pinnedVerifierRejectsFork"></a>`pinnedVerifierRejectsFork` | guarantee | keylog | breaks in `logV200`, `logCombinedMinimalNoPinning`, `logV200AllAttacks`<br>holds in `logV200Pinned`, `logV200PinnedSignedRemovals`, `logDesignRecovery`, `logDesignGenesisOnly`, `logDesignNoAtCheck`, `logCombinedMinimal`, `logCombinedQuorum`, `logCombinedWitness`, `logCombinedWitnessNoPinning`, `logCombinedFull`, `logAll`, `logAllNoWitness`, `logAllNoAtCheck`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorum1`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllTwoInsiders`, `logAllTwoShares`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logReplayThreshold`, `logReplayThresholdJtiOnly`, `logReplayRemoval`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskey`, `logReplayPasskeyJtiOnly`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold` |
| Every honest approval in an accepted log was made while its key was active in the honest log. | <a id="property-removalNotYetSeenIsWithheld"></a>`removalNotYetSeenIsWithheld` | limit | keylog | breaks in `logV200`, `logDesignRecovery`, `logDesignGenesisOnly`, `logCombinedMinimal`, `logCombinedMinimalNoPinning`, `logCombinedQuorum`, `logCombinedQuorumK1`, `logCombinedQuorumGenesisOnly`, `logCombinedFullNoWitness`, `logCombinedWitnessNoAtCheck`, `logCombinedFullNoAtCheck`<br>holds in `logCombinedWitness`, `logCombinedWitnessNoPinning`, `logCombinedFull` |
| Once every admin key is gone, nobody is ever seated again. | <a id="property-noRecoveryAfterAllAdminsLost"></a>`noRecoveryAfterAllAdminsLost` | guarantee | keylog | holds in `logDesignGenesisOnly`, where `everyAdminPasskeyIsGone` is reached |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. | <a id="property-acceptedLogIsHonest"></a>`acceptedLogIsHonest` | guarantee | keylog | breaks in `logAllNoWitness`, `logAllNoAtCheck`, `logAllBootstrapWhileEmpty`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logV200AllAttacks`, `logReplayThresholdJtiOnly`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskeyJtiOnly`, `logDecidedQuorumByPasskey`<br>holds in `logAll`, `logAllUnsignedPkRev`, `logAllNoPinning`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logReplayThreshold`, `logReplayRemoval`, `logReplayPasskey`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoInsiders`, `logAllTwoShares`: `aLogIsAcceptedAboveTheCompromise` is never reached there |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. | <a id="property-acceptedLogDropsNothing"></a>`acceptedLogDropsNothing` | guarantee | keylog | breaks in `logAllNoWitness`, `logV200AllAttacks`, `logReplayThresholdJtiOnly`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskeyJtiOnly`<br>holds in `logAll`, `logAllNoAtCheck`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logReplayThreshold`, `logReplayRemoval`, `logReplayPasskey`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoInsiders`, `logAllTwoShares`: `aLogIsAcceptedAboveTheCompromise` is never reached there |
| A log a verifier accepts holds every entry an honest party appended. | <a id="property-acceptedLogIsComplete"></a>`acceptedLogIsComplete` | guarantee | keylog | breaks in `logAllNoWitness`, `logV200AllAttacks`, `logReplayThresholdJtiOnly`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskeyJtiOnly`<br>holds in `logAll`, `logAllNoAtCheck`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logReplayThreshold`, `logReplayRemoval`, `logReplayPasskey`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoInsiders`, `logAllTwoShares`: `aLogIsAcceptedAboveTheCompromise` is never reached there |
| What a verifier derives from an accepted log is what the honest parties decided. | <a id="property-acceptedStateIsHonest"></a>`acceptedStateIsHonest` | guarantee | keylog | breaks in `logAllNoWitness`, `logAllNoAtCheck`, `logAllBootstrapWhileEmpty`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorumSecurityLayerOnly`, `logAllRevokeByJti`, `logV200AllAttacks`, `logReplayThresholdJtiOnly`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskeyJtiOnly`, `logDecidedQuorumByPasskey`<br>holds in `logAll`, `logAllUnsignedPkRev`, `logAllNoPinning`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logReplayThreshold`, `logReplayRemoval`, `logReplayPasskey`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoInsiders`, `logAllTwoShares`: `aLogIsAcceptedAboveTheCompromise` is never reached there |
| An accepted log holds no credential the operator made beyond an insider's own entries. | <a id="property-operatorSeatsNoAdmin"></a>`operatorSeatsNoAdmin` | guarantee | keylog | breaks in `logAllNoWitness`, `logAllNoAtCheck`, `logAllBootstrapWhileEmpty`, `logAllQuorumByPasskey`, `logAllQuorumSecurityLayerOnly`, `logV200AllAttacks`, `logDecidedQuorumByPasskey`<br>holds in `logAll`, `logAllUnsignedPkRev`, `logAllNoPinning`, `logAllPkRevBySingle`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logReplayThreshold`, `logReplayThresholdJtiOnly`, `logReplayRemoval`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskey`, `logReplayPasskeyJtiOnly`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoInsiders`, `logAllTwoShares`: `aLogIsAcceptedAboveTheCompromise` is never reached there |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | <a id="property-operatorRemovesNoAdmin"></a>`operatorRemovesNoAdmin` | guarantee | keylog | breaks in `logAllNoWitness`, `logAllNoAtCheck`, `logAllBootstrapWhileEmpty`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logV200AllAttacks`, `logReplayThresholdJtiOnly`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskeyJtiOnly`, `logDecidedQuorumByPasskey`<br>holds in `logAll`, `logAllUnsignedPkRev`, `logAllNoPinning`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logReplayThreshold`, `logReplayRemoval`, `logReplayPasskey`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoInsiders`, `logAllTwoShares`: `aLogIsAcceptedAboveTheCompromise` is never reached there |
| An accepted log holds no change of m the operator made. | <a id="property-operatorChangesNoThreshold"></a>`operatorChangesNoThreshold` | guarantee | keylog | breaks in `logAllNoWitness`, `logAllNoAtCheck`, `logAllQuorumByPasskey`, `logAllQuorumSecurityLayerOnly`, `logReplayThresholdJtiOnly`<br>holds in `logAll`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllPkRevBySingle`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logV200AllAttacks`, `logReplayThreshold`, `logReplayRemoval`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskey`, `logReplayPasskeyJtiOnly`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoInsiders`, `logAllTwoShares`: `aLogIsAcceptedAboveTheCompromise` is never reached there |
| No entry the operator made is accepted through a recovery share. | <a id="property-recoverySharesBelowQuorumSeatNobody"></a>`recoverySharesBelowQuorumSeatNobody` | guarantee | keylog | breaks in `logAllNoWitness`, `logAllNoAtCheck`, `logAllQuorumSecurityLayerOnly`<br>holds in `logAll`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logV200AllAttacks`, `logReplayThreshold`, `logReplayThresholdJtiOnly`, `logReplayRemoval`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskey`, `logReplayPasskeyJtiOnly`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoInsiders`, `logAllTwoShares`: `aLogIsAcceptedAboveTheCompromise` is never reached there |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | <a id="property-replacedPasskeyApprovesNothing"></a>`replacedPasskeyApprovesNothing` | guarantee | keylog | breaks in `logAllNoWitness`, `logAllNoAtCheck`, `logAllPkRevBySingle`, `logAllQuorumSecurityLayerOnly`, `logV200AllAttacks`<br>holds in `logAll`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllQuorumByPasskey`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logReplayThreshold`, `logReplayThresholdJtiOnly`, `logReplayRemoval`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskey`, `logReplayPasskeyJtiOnly`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoInsiders`, `logAllTwoShares`: `aLogIsAcceptedAboveTheCompromise` is never reached there |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | <a id="property-quorumCountsAdmins"></a>`quorumCountsAdmins` | guarantee | keylog | breaks in `logAllQuorumByPasskey`, `logDecidedQuorumByPasskey`<br>holds in `logAll`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, where `aThresholdIsChanged` is reached<br>no evidence in `logDecided`: `aThresholdIsChanged` is never reached there<br>no evidence in `logAllNoWitness`, `logAllNoAtCheck`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllPkRevBySingle`, `logAllQuorum1`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllTwoInsiders`, `logAllTwoShares`, `logV200AllAttacks`, `logReplayThreshold`, `logReplayThresholdJtiOnly`, `logReplayRemoval`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskey`, `logReplayPasskeyJtiOnly`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold`: they do not check `aThresholdIsChanged` |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. | <a id="property-belowQuorumApprovesOnlyOwnChanges"></a>`belowQuorumApprovesOnlyOwnChanges` | guarantee | keylog | breaks in `logAllNoAtCheck`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`<br>holds in `logAll`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, where `anEntryIsLoggedBelowQuorum` is reached<br>no evidence in `logAllNoWitness`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllQuorum1`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllTwoInsiders`, `logAllTwoShares`, `logV200AllAttacks`, `logReplayThreshold`, `logReplayThresholdJtiOnly`, `logReplayRemoval`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskey`, `logReplayPasskeyJtiOnly`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold`: they do not check `anEntryIsLoggedBelowQuorum` |
| No two entries of an accepted log carry the same signed content. | <a id="property-nothingIsLoggedTwice"></a>`nothingIsLoggedTwice` | guarantee | keylog | breaks in `logAllRelogInstructions`, `logV200AllAttacks`, `logReplayThresholdJtiOnly`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskeyJtiOnly`<br>holds in `logAll`, `logAllNoWitness`, `logAllNoAtCheck`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorum1`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logAllRevokeByJti`, `logAllTwoInsiders`, `logAllTwoShares`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logReplayThreshold`, `logReplayRemoval`, `logReplayPasskey`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold` |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. | <a id="property-unchangedQuorumKeepsLogHonest"></a>`unchangedQuorumKeepsLogHonest` | guarantee | keylog | breaks in `logAllNoWitness`, `logAllNoAtCheck`, `logAllBootstrapWhileEmpty`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorum1`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logAllTwoInsiders`, `logAllTwoShares`, `logV200AllAttacks`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskeyJtiOnly`, `logDecidedQuorumByPasskey`<br>holds in `logAll`, `logAllUnsignedPkRev`, `logAllNoPinning`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logReplayThreshold`, `logReplayThresholdJtiOnly`, `logReplayRemoval`, `logReplayPasskey`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold` |
| Every entry of an accepted log is honest whatever the admins did to m. | <a id="property-loweredQuorumKeepsLogHonest"></a>`loweredQuorumKeepsLogHonest` | limit | keylog | breaks in `logAll`, `logAllNoWitness`, `logAllNoAtCheck`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorum1`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllTwoInsiders`, `logAllTwoShares`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum`, `logV200AllAttacks`, `logReplayThresholdJtiOnly`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskeyJtiOnly`, `logDecidedNoQuorumFloor`, `logDecidedQuorumByPasskey`<br>holds in `logReplayThreshold`, `logReplayRemoval`, `logReplayPasskey`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold` |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. | <a id="property-operatorRenewsNoSeat"></a>`operatorRenewsNoSeat` | limit | keylog | breaks in `logAll`, `logAllNoWitness`, `logAllNoAtCheck`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllQuorumSecurityLayerOnly`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllRecoveryBelowQuorum`, `logV200AllAttacks`, `logDecidedNoRenewalQuorum`, `logDecidedQuorumByPasskey`<br>holds in `logAllRenewalNeedsQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, where `anOperatorCredentialIsAcceptedAboveTheCompromise` is reached<br>no evidence in `logAllQuorum1`, `logAllTwoInsiders`, `logAllTwoShares`, `logReplayThreshold`, `logReplayThresholdJtiOnly`, `logReplayRemoval`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskey`, `logReplayPasskeyJtiOnly`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold`: they do not check `anOperatorCredentialIsAcceptedAboveTheCompromise` |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. | <a id="property-quorumCanBeRestored"></a>`quorumCanBeRestored` | limit | keylog | breaks in `logAll`, `logAllNoWitness`, `logAllNoAtCheck`, `logAllUnsignedPkRev`, `logAllBootstrapWhileEmpty`, `logAllNoPinning`, `logAllQuorumByPasskey`, `logAllPkRevBySingle`, `logAllRemovalByAnyKey`, `logAllRelogInstructions`, `logAllRevokeByJti`, `logAllTwoInsiders`, `logAllTwoShares`, `logAllRenewalNeedsQuorum`, `logReplayThreshold`, `logReplayThresholdJtiOnly`, `logDecidedRecoveryWhileEmpty`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold`<br>holds in `logAllRecoveryBelowQuorum`, `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, where `theHonestLogFallsBelowTheQuorum` is reached<br>no evidence in `logAllQuorum1`, `logAllQuorumSecurityLayerOnly`, `logV200AllAttacks`, `logReplayRemoval`, `logReplayRemovalJtiOnly`, `logReplayRemovalByJti`, `logReplayPasskey`, `logReplayPasskeyJtiOnly`, `logDecidedNoRenewalQuorum`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`: they do not check `theHonestLogFallsBelowTheQuorum` |
| While at least m admins can approve with a passkey active in the log the honest parties build on (`heldByHonest`: with `FreshPasskeys` only the admins who can act), they can get a change of the recovery shares accepted that keeps as many shares as recovery needs, so a lost or leaked share does not stay in force. | <a id="property-sharesCanBeReplaced"></a>`sharesCanBeReplaced` | guarantee | keylog | breaks in `logDecidedFixedShares`, `logDecidedThreeAdminsSharedThreshold`<br>holds in `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey` |
| An accepted log holds no change of the recovery shares the operator made. | <a id="property-operatorChangesNoShares"></a>`operatorChangesNoShares` | guarantee | keylog | breaks in `logDecidedQuorumByPasskey`<br>holds in `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold`, where `aLogIsAcceptedAboveTheCompromise` is reached |
| WitnessedLogReplays (`Witness`): the anchored log replays, so the witness never holds a log that no verifier can accept again. | <a id="property-witnessedLogReplays"></a>`witnessedLogReplays` | guarantee | keylog | breaks in `logDecidedUncheckedAnchoring`<br>holds in `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedRelistsPasskeys`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold` |
| While the key log is stalled, every admin locked out has a seat that ends no later than the latest seat the honest parties gave them. | <a id="property-stallIsBounded"></a>`stallIsBounded` | guarantee | keylog | breaks in `logDecidedNoRenewalQuorum`, `logDecidedNoQuorumFloor`, `logDecidedQuorumByPasskey`<br>holds in `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, where `theKeyLogStalls` is reached<br>no evidence in `logDecidedRecoveryWhileEmpty`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedRelistsPasskeys`, `logDecidedThreeAdminsSharedThreshold`: they do not check `theKeyLogStalls` |
| An honest entry lists a passkey only if no earlier honest entry lists it or it is still active then. | <a id="property-honestEntriesListNoFormerKey"></a>`honestEntriesListNoFormerKey` | definitional | keylog | breaks in `logDecidedRelistsPasskeys`<br>holds in `logDecided`, `logDecidedThreeAdmins`, `logDecidedFourAdmins`, `logDecidedNoRenewalQuorum`, `logDecidedRecoveryWhileEmpty`, `logDecidedNoQuorumFloor`, `logDecidedFixedShares`, `logDecidedUncheckedAnchoring`, `logDecidedQuorumByPasskey`, `logDecidedThreeAdminsSharedThreshold` |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. | <a id="property-noMemberWithoutOrgAdminPasskey"></a>`noMemberWithoutOrgAdminPasskey` | guarantee | chain | breaks in `chainUnverifiedApprover`, `chainCombinedFreshUnverifiedApprover`, `chainRemovalsUnverifiedApprover`, `chainInsiderOrgAdminOneTick`, `chainInsiderTrustAnchorOneTick`<br>holds in `chainAt82c4c76`, `chainV200`, `chainV200NoTargetCheck`, `chainDesign`, `chainDesignOrgLogs`, `chainCombinedMinimal`, `chainCombinedFresh`, `chainCombinedOrgLogs`, `chainCombinedCrset`, `chainCombinedCrsetFresh`, `chainCombinedWitness`, `chainCombinedFull`, `chainCombinedSuccessorRule`, `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainCombinedFullRules`, `chainCombinedFullRemovalRuleOnly`, `chainCombinedFullSuccessorRule`, `chainCombinedFullRulesNoWitness`, `chainRemovals`, `chainRemovalsNoRuleB`, `chainRemovalsJunkCounted`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainRotation`, `chainRotationNoRuleA`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainExpiryNoWitness`, `chainOffboarding`, `chainOffboardingNoRuleC`, `chainTwoAdminsOneTick`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | <a id="property-noOrganisationWithoutTrustAnchorPasskey"></a>`noOrganisationWithoutTrustAnchorPasskey` | guarantee | chain | breaks in `chainUnverifiedApprover`<br>holds in `chainAt82c4c76`, `chainV200`, `chainV200NoTargetCheck`, `chainDesign`, `chainDesignOrgLogs`, `chainCombinedMinimal`, `chainCombinedFresh`, `chainCombinedOrgLogs`, `chainCombinedCrset`, `chainCombinedCrsetFresh`, `chainCombinedWitness`, `chainCombinedFull`, `chainCombinedSuccessorRule`, `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainCombinedFullRules`, `chainCombinedFullRemovalRuleOnly`, `chainCombinedFullSuccessorRule`, `chainCombinedFullRulesNoWitness`, `chainCombinedFreshUnverifiedApprover`, `chainRemovals`, `chainRemovalsNoRuleB`, `chainRemovalsJunkCounted`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainRotationNoRuleA`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainExpiryNoWitness`, `chainOffboarding`, `chainOffboardingNoRuleC`, `chainTwoAdminsOneTick`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOrgAdminOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. | <a id="property-trustAnchorAuthorityNeedsActiveAdmin"></a>`trustAnchorAuthorityNeedsActiveAdmin` | guarantee | chain | breaks in `chainAt82c4c76`, `chainV200`, `chainV200NoTargetCheck`, `chainCombinedFresh`, `chainCombinedCrsetFresh`, `chainCombinedFullNoWitness`, `chainCombinedFullRulesNoWitness`, `chainRemovalsNoWitness`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainExpiryNoWitness`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorOneTickOneMove`<br>holds in `chainDesign`, `chainDesignOrgLogs`, `chainCombinedMinimal`, `chainCombinedOrgLogs`, `chainCombinedCrset`, `chainCombinedWitness`, `chainCombinedFull`, `chainCombinedSuccessorRule`, `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainCombinedFullRules`, `chainCombinedFullRemovalRuleOnly`, `chainCombinedFullSuccessorRule`, `chainRemovals`, `chainRemovalsNoRuleB`, `chainRemovalsJunkCounted`, `chainRemovalsByTimestamp`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainRotationNoRuleA`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainOffboarding`, `chainOffboardingNoRuleC`, `chainTwoAdminsOneTick`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOrgAdminOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | <a id="property-endorsementChangesOnlyKeysAndStatus"></a>`endorsementChangesOnlyKeysAndStatus` | definitional | chain | holds in `chainAt82c4c76`, `chainV200`, `chainV200NoTargetCheck`, `chainDesign`, `chainDesignOrgLogs`, `chainCombinedMinimal`, `chainCombinedFresh`, `chainCombinedOrgLogs`, `chainCombinedCrset`, `chainCombinedCrsetFresh`, `chainCombinedWitness`, `chainCombinedFull`, `chainCombinedSuccessorRule`, `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainCombinedFullRules`, `chainCombinedFullRemovalRuleOnly`, `chainCombinedFullSuccessorRule`, `chainCombinedFullRulesNoWitness`, `chainRemovals`, `chainRemovalsNoRuleB`, `chainRemovalsJunkCounted`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainRotationNoRuleA`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainExpiryNoWitness`, `chainOffboarding`, `chainOffboardingNoRuleC`, `chainTwoAdminsOneTick`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOrgAdminOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | <a id="property-instructionNeedsAuthority"></a>`instructionNeedsAuthority` | guarantee | chain | breaks in `chainAt82c4c76`, `chainV200NoTargetCheck`, `chainInsiderMemberNoTargetCheckOneTick`<br>holds in `chainV200`, `chainDesign`, `chainDesignOrgLogs`, `chainCombinedRulesInstructions`, `chainRemovals`, `chainRemovalsNoRuleB`, `chainRemovalsJunkCounted`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainRotationNoRuleA`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainExpiryNoWitness`, `chainOffboarding`, `chainOffboardingNoRuleC`, `chainTwoAdminsOneTick`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOrgAdminOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. | <a id="property-removedOrgAdminApprovesNothingNew"></a>`removedOrgAdminApprovesNothingNew` | limit | chain | breaks in `chainAt82c4c76`, `chainV200`, `chainDesign`, `chainCombinedMinimal`, `chainCombinedFresh`, `chainCombinedCrset`, `chainCombinedCrsetNoPinning`, `chainCombinedCrsetFresh`, `chainCombinedWitness`, `chainCombinedFullNoWitness`, `chainCombinedSuccessorRule`, `chainCombinedRemovalRuleOnly`, `chainCombinedRulesNoWitness`, `chainCombinedFullRulesNoWitness`, `chainRemovalsNoRuleB`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRotationNoRuleA`, `chainExpiryNoWitness`, `chainOffboardingNoRuleC`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderOrgAdminOneTick`<br>holds in `chainDesignOrgLogs`, `chainCombinedOrgLogs`, `chainCombinedFull`, `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainCombinedFullRules`, `chainCombinedFullRemovalRuleOnly`, `chainCombinedFullSuccessorRule`, `chainRemovals`, `chainRemovalsJunkCounted`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainOffboarding`, `chainTwoAdminsOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| A passkey retired by a rotation endorses nothing dated after the rotation. | <a id="property-retiredPasskeyEndorsesNothing"></a>`retiredPasskeyEndorsesNothing` | limit | chain | breaks in `chainAt82c4c76`, `chainV200`, `chainDesign`, `chainDesignOrgLogs`, `chainCombinedMinimal`, `chainCombinedFresh`, `chainCombinedOrgLogs`, `chainCombinedCrset`, `chainCombinedCrsetNoPinning`, `chainCombinedCrsetFresh`, `chainCombinedWitness`, `chainCombinedFull`, `chainCombinedFullNoWitness`, `chainCombinedSuccessorRule`, `chainCombinedRemovalRuleOnly`, `chainCombinedRulesNoWitness`, `chainCombinedFullRemovalRuleOnly`, `chainCombinedFullSuccessorRule`, `chainCombinedFullRulesNoWitness`, `chainRemovalsNoRuleB`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRotationNoRuleA`, `chainExpiryNoWitness`, `chainOffboardingNoRuleC`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderOrgAdminOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`<br>holds in `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainCombinedFullRules`, `chainRemovals`, `chainRemovalsJunkCounted`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainOffboarding`, `chainTwoAdminsOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| Every verified credential was approved by a passkey active when it really signed. | <a id="property-approvalsSignedWhileActive"></a>`approvalsSignedWhileActive` | limit | chain | breaks in `chainAt82c4c76`, `chainV200`, `chainDesign`, `chainDesignOrgLogs`, `chainCombinedMinimal`, `chainCombinedFresh`, `chainCombinedOrgLogs`, `chainCombinedCrset`, `chainCombinedCrsetNoPinning`, `chainCombinedCrsetFresh`, `chainCombinedWitness`, `chainCombinedFull`, `chainCombinedFullNoWitness`, `chainCombinedSuccessorRule`, `chainCombinedRemovalRuleOnly`, `chainCombinedRulesNoWitness`, `chainCombinedFullRemovalRuleOnly`, `chainCombinedFullSuccessorRule`, `chainCombinedFullRulesNoWitness`, `chainRemovalsNoRuleB`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainRemovalsUnverifiedApprover`, `chainRotationNoRuleA`, `chainExpiryNoWitness`, `chainOffboardingNoRuleC`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderOrgAdminOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`<br>holds in `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainCombinedFullRules`, `chainRemovals`, `chainRemovalsJunkCounted`, `chainRotation`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainOffboarding`, `chainTwoAdminsOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| No verified credential the issuer did not check is approved through an approver credential (or endorsed through a predecessor) whose CRSet entry a published snapshot revoked at or before the credential's `iat`. | <a id="property-publishedRevocationIsHonoured"></a>`publishedRevocationIsHonoured` | guarantee | chain | breaks in `chainCombinedCrsetNoPinning`, `chainCombinedCrsetFresh`, `chainCombinedFullNoWitness`, `chainCombinedFullRulesNoWitness`<br>holds in `chainCombinedCrset`, `chainCombinedFull`, `chainCombinedFullRules`, `chainCombinedFullRemovalRuleOnly`, `chainCombinedFullSuccessorRule` |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. | <a id="property-issuerSignedCredentialsVerify"></a>`issuerSignedCredentialsVerify` | guarantee | chain | breaks in `chainCombinedJunkSuccessor`, `chainRemovalsJunkCounted`, `chainRemovalsByTimestampInclusive`, `chainRotationNoRuleA`, `chainRotationJunkSuccessor`, `chainInsiderOrgAdminOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>holds in `chainCombinedSuccessorRule`, `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainRemovals`, `chainRemovalsNoRuleB`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRemovalsTaViaCredential`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainExpiry`, `chainExpiryNoWitness`, `chainOffboarding`, `chainOffboardingNoRuleC`, `chainTwoAdminsOneTick`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. | <a id="property-approvalsSignedWithAuthority"></a>`approvalsSignedWithAuthority` | guarantee | chain | breaks in `chainRemovalsNoRuleB`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainRotationNoRuleA`, `chainExpiryNoWitness`, `chainOffboardingNoRuleC`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderOrgAdminOneTick`<br>holds in `chainRemovals`, `chainRemovalsJunkCounted`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainOffboarding`, `chainTwoAdminsOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | <a id="property-everyIssuerCheckedCredentialVerifies"></a>`everyIssuerCheckedCredentialVerifies` | guarantee | chain | breaks in `chainRemovalsJunkCounted`, `chainRemovalsByTimestamp`, `chainRemovalsByTimestampInclusive`, `chainRotationNoRuleA`, `chainRotationJunkSuccessor`, `chainInsiderOrgAdminOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>holds in `chainRemovals`, `chainRemovalsNoRuleB`, `chainRemovalsNoWitness`, `chainRemovalsTaViaCredential`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainExpiry`, `chainExpiryNoWitness`, `chainOffboarding`, `chainOffboardingNoRuleC`, `chainTwoAdminsOneTick`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. | <a id="property-removalsCountExactlyWhenAuthorised"></a>`removalsCountExactlyWhenAuthorised` | guarantee | chain | breaks in `chainRemovalsNoRuleB`, `chainRemovalsJunkCounted`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRemovalsByTimestampInclusive`, `chainRotationNoRuleA`, `chainRotationJunkSuccessor`, `chainExpiryNoWitness`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderOrgAdminOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>holds in `chainRemovals`, `chainRemovalsTaViaCredential`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainExpiry`, `chainOffboarding`, `chainOffboardingNoRuleC`, `chainTwoAdminsOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. | <a id="property-operatorCredentialsNeedInsider"></a>`operatorCredentialsNeedInsider` | guarantee | chain | breaks in `chainRemovalsNoRuleB`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainRemovalsUnverifiedApprover`, `chainRotationNoRuleA`, `chainExpiryNoWitness`, `chainOffboardingNoRuleC`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderOrgAdminOneTick`<br>holds in `chainRemovals`, `chainRemovalsJunkCounted`, `chainRotation`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainOffboarding`, `chainTwoAdminsOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. | <a id="property-organisationInsiderStaysInOrganisation"></a>`organisationInsiderStaysInOrganisation` | guarantee | chain | breaks in `chainRemovalsUnverifiedApprover`<br>holds in `chainRemovals`, `chainRemovalsNoRuleB`, `chainRemovalsJunkCounted`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainRotation`, `chainRotationNoRuleA`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainExpiryNoWitness`, `chainOffboarding`, `chainOffboardingNoRuleC`, `chainTwoAdminsOneTick`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOrgAdminOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| No verified credential the issuer did not check rests on a trust anchor passkey. | <a id="property-trustAnchorInsiderApprovesNothingAlone"></a>`trustAnchorInsiderApprovesNothingAlone` | guarantee | chain | breaks in `chainRemovalsNoWitness`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainExpiryNoWitness`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorOneTickOneMove`<br>holds in `chainRemovals`, `chainRemovalsNoRuleB`, `chainRemovalsJunkCounted`, `chainRemovalsByTimestamp`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainRotationNoRuleA`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainOffboarding`, `chainOffboardingNoRuleC`, `chainTwoAdminsOneTick`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOrgAdminOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`, `chainAllOneTick`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | <a id="property-offboardedOrganisationApprovesNothingNew"></a>`offboardedOrganisationApprovesNothingNew` | guarantee | chain | breaks in `chainOffboardingNoRuleC`<br>holds in `chainOffboarding`, `chainAllOneTick`, where `anOrganisationIsOffboarded` is reached<br>no evidence in `chainRemovals`, `chainRemovalsNoRuleB`, `chainRemovalsJunkCounted`, `chainRemovalsNoWitness`, `chainRemovalsByTimestamp`, `chainRemovalsByTimestampInclusive`, `chainRemovalsTaViaCredential`, `chainRemovalsUnverifiedApprover`, `chainRotation`, `chainRotationNoRuleA`, `chainRotationJunkSuccessor`, `chainExpiry`, `chainExpiryNoWitness`, `chainTwoAdminsOneTick`, `chainTwoAdminsNoRuleBOneTick`, `chainInsiderNoneOneTick`, `chainInsiderOrgAdminOneTick`, `chainInsiderOtherOrganisationOneTick`, `chainInsiderMemberOneTick`, `chainInsiderMemberNoTargetCheckOneTick`, `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorQuorumOneTickOneMove`, `chainInsiderTrustAnchorOneTickOneMove`, `chainInsiderMemberJunkCounted`, `chainInsiderMemberJunkCountedOneTick`: they do not check `anOrganisationIsOffboarded`<br>does not finish at these bounds: `chainTwoAdmins`, `chainTwoAdminsNoRuleB`, `chainInsiderNone`, `chainInsiderOrgAdmin`, `chainInsiderOtherOrganisation`, `chainInsiderMember`, `chainInsiderMemberNoTargetCheck`, `chainInsiderTrustAnchor`, `chainInsiderTrustAnchorQuorum`, `chainAll` |
<!-- mves:end evidence -->

<!-- mves:begin numbers -->
| Module | States | Transitions | Depth |
| --- | --- | --- | --- |
| `logV200` | 101365 | 1657481 | 9 |
| `logV200Pinned` | 18759 | 175577 | 9 |
| `logV200PinnedSignedRemovals` | 11676 | 84159 | 9 |
| `logDesignRecovery` | 7338 | 54528 | 9 |
| `logDesignGenesisOnly` | 5764 | 43683 | 9 |
| `logDesignNoAtCheck` | 8836 | 62933 | 9 |
| `chainAt82c4c76` | 1070222 | 1434812 | 10 |
| `chainV200` | 1070222 | 1434812 | 10 |
| `chainV200NoTargetCheck` | 1070222 | 1434812 | 10 |
| `chainDesign` | 1041202 | 1394686 | 10 |
| `chainDesignOrgLogs` | 1041202 | 1394686 | 10 |
| `logCombinedMinimal` | 10901 | 168440 | 9 |
| `logCombinedMinimalNoPinning` | 51153 | 1078855 | 9 |
| `logCombinedQuorum` | 26421 | 561132 | 9 |
| `logCombinedQuorumK1` | 107256 | 1545945 | 9 |
| `logCombinedQuorumK1NoAtCheck` | 129538 | 1675863 | 9 |
| `logCombinedQuorumGenesisOnly` | 116362 | 1689768 | 9 |
| `logCombinedWitness` | 6309 | 109620 | 9 |
| `logCombinedWitnessNoPinning` | 6309 | 110570 | 9 |
| `logCombinedFull` | 21273 | 393326 | 9 |
| `logCombinedFullNoWitness` | 29306 | 576000 | 9 |
| `logCombinedWitnessNoAtCheck` | 7168 | 113751 | 9 |
| `logCombinedFullNoAtCheck` | 21905 | 397390 | 9 |
| `chainCombinedMinimal` | 28733 | 33330 | 9 |
| `chainCombinedFresh` | 28733 | 33330 | 9 |
| `chainCombinedOrgLogs` | 28733 | 33330 | 9 |
| `chainCombinedCrset` | 321855 | 394950 | 12 |
| `chainCombinedCrsetNoPinning` | 321855 | 394950 | 12 |
| `chainCombinedCrsetFresh` | 321855 | 394950 | 12 |
| `chainCombinedWitness` | 28733 | 33330 | 9 |
| `chainCombinedFull` | 321855 | 394950 | 12 |
| `chainCombinedFullNoWitness` | 321855 | 394950 | 12 |
| `chainCombinedSuccessorRule` | 30659 | 35670 | 9 |
| `chainCombinedRemovalRuleOnly` | 28733 | 33330 | 9 |
| `chainCombinedRules` | 30659 | 35670 | 9 |
| `chainCombinedJunkSuccessor` | 30659 | 35670 | 9 |
| `chainCombinedRulesInstructions` | 198852 | 248557 | 8 |
| `chainCombinedRulesNoWitness` | 30659 | 35670 | 9 |
| `chainCombinedFullRules` | 341448 | 417632 | 12 |
| `chainCombinedFullRemovalRuleOnly` | 321855 | 394950 | 12 |
| `chainCombinedFullSuccessorRule` | 341448 | 417632 | 12 |
| `chainCombinedFullRulesNoWitness` | 341448 | 417632 | 12 |
| `chainUnverifiedApprover` | 29768 | 34584 | 9 |
| `chainCombinedFreshUnverifiedApprover` | 28733 | 33330 | 9 |
| `logAll` | 14013 | 22344 | 7 |
| `logAllNoWitness` | 648253 | 1436375 | 9 |
| `logAllNoAtCheck` | 23543 | 35651 | 7 |
| `logAllUnsignedPkRev` | 12585 | 21283 | 7 |
| `logAllBootstrapWhileEmpty` | 14109 | 22368 | 7 |
| `logAllNoPinning` | 14013 | 33594 | 7 |
| `logAllQuorumByPasskey` | 14832 | 23532 | 7 |
| `logAllPkRevBySingle` | 22794 | 35357 | 7 |
| `logAllQuorum1` | 177763 | 260161 | 7 |
| `logAllQuorumSecurityLayerOnly` | 157315 | 233967 | 7 |
| `logAllRemovalByAnyKey` | 15559 | 24556 | 7 |
| `logAllRelogInstructions` | 14049 | 22397 | 7 |
| `logAllRevokeByJti` | 14013 | 22344 | 7 |
| `logAllTwoInsiders` | 55417 | 84281 | 7 |
| `logAllTwoShares` | 15354 | 24226 | 7 |
| `logAllRenewalNeedsQuorum` | 11788 | 19030 | 7 |
| `logAllRecoveryBelowQuorum` | 13613 | 21862 | 7 |
| `logV200AllAttacks` | 21963 | 262586 | 8 |
| `logReplayThreshold` | 88274 | 168515 | 8 |
| `logReplayThresholdJtiOnly` | 93107 | 176599 | 8 |
| `logReplayRemoval` | 230975 | 397559 | 8 |
| `logReplayRemovalJtiOnly` | 236939 | 407271 | 8 |
| `logReplayRemovalByJti` | 236939 | 407271 | 8 |
| `logReplayPasskey` | 44222 | 72203 | 9 |
| `logReplayPasskeyJtiOnly` | 48199 | 78102 | 9 |
| `logDecided` | 9223 | 16106 | 7 |
| `logDecidedThreeAdmins` | 22467 | 46942 | 7 |
| `logDecidedFourAdmins` | 38471 | 102265 | 7 |
| `logDecidedNoRenewalQuorum` | 11446 | 19510 | 7 |
| `logDecidedRecoveryWhileEmpty` | 8950 | 15596 | 7 |
| `logDecidedNoQuorumFloor` | 11899 | 21094 | 7 |
| `logDecidedFixedShares` | 8293 | 13334 | 7 |
| `logDecidedUncheckedAnchoring` | 9742 | 16810 | 7 |
| `logDecidedRelistsPasskeys` | 9163 | 15988 | 7 |
| `logDecidedQuorumByPasskey` | 9970 | 17296 | 7 |
| `logDecidedThreeAdminsSharedThreshold` | 22413 | 84063 | 7 |
| `chainRemovals` | 43852 | 43870 | 9 |
| `chainRemovalsNoRuleB` | 43852 | 43870 | 9 |
| `chainRemovalsJunkCounted` | 43852 | 43870 | 9 |
| `chainRemovalsNoWitness` | 43852 | 43870 | 9 |
| `chainRemovalsByTimestamp` | 43852 | 43870 | 9 |
| `chainRemovalsByTimestampInclusive` | 43852 | 43870 | 9 |
| `chainRemovalsTaViaCredential` | 44072 | 44090 | 9 |
| `chainRemovalsUnverifiedApprover` | 43852 | 43870 | 9 |
| `chainRotation` | 36494 | 36840 | 8 |
| `chainRotationNoRuleA` | 34901 | 35247 | 8 |
| `chainRotationJunkSuccessor` | 36494 | 36840 | 8 |
| `chainExpiry` | 22589 | 22641 | 8 |
| `chainExpiryNoWitness` | 22589 | 22641 | 8 |
| `chainTwoAdmins` | does not finish at these bounds | does not finish at these bounds | does not finish at these bounds |
| `chainTwoAdminsNoRuleB` | does not finish at these bounds | does not finish at these bounds | does not finish at these bounds |
| `chainOffboarding` | 24253 | 24271 | 8 |
| `chainOffboardingNoRuleC` | 24253 | 24271 | 8 |
| `chainInsiderNone` | does not finish at these bounds | does not finish at these bounds | does not finish at these bounds |
| `chainInsiderOrgAdmin` | does not finish at these bounds | does not finish at these bounds | does not finish at these bounds |
| `chainInsiderOtherOrganisation` | does not finish at these bounds | does not finish at these bounds | does not finish at these bounds |
| `chainInsiderMember` | does not finish at these bounds | does not finish at these bounds | does not finish at these bounds |
| `chainInsiderMemberNoTargetCheck` | does not finish at these bounds | does not finish at these bounds | does not finish at these bounds |
| `chainInsiderTrustAnchor` | does not finish at these bounds | does not finish at these bounds | does not finish at these bounds |
| `chainInsiderTrustAnchorQuorum` | does not finish at these bounds | does not finish at these bounds | does not finish at these bounds |
| `chainTwoAdminsOneTick` | 247773 | 247933 | 9 |
| `chainTwoAdminsNoRuleBOneTick` | 247773 | 247933 | 9 |
| `chainInsiderNoneOneTick` | 180662 | 180903 | 8 |
| `chainInsiderOrgAdminOneTick` | 359849 | 360195 | 8 |
| `chainInsiderOtherOrganisationOneTick` | 302582 | 302916 | 8 |
| `chainInsiderMemberOneTick` | 219069 | 219310 | 8 |
| `chainInsiderMemberNoTargetCheckOneTick` | 219069 | 219310 | 8 |
| `chainInsiderTrustAnchorOneTick` | 332535 | 332901 | 8 |
| `chainInsiderTrustAnchorQuorumOneTickOneMove` | 9621 | 9629 | 7 |
| `chainInsiderTrustAnchorOneTickOneMove` | 7049 | 7057 | 7 |
| `chainInsiderMemberJunkCounted` | 1236439 | 1237177 | 9 |
| `chainInsiderMemberJunkCountedOneTick` | 219069 | 219310 | 8 |
| `chainAll` | does not finish at these bounds | does not finish at these bounds | does not finish at these bounds |
| `chainAllOneTick` | 1043619 | 1047214 | 9 |

"not run yet": the module has no record of the current model text. "not recorded": its record holds no such number. "does not finish at these bounds": the search was stopped at the run limit, so the module has no record (its table says what was measured).
<!-- mves:end numbers -->

[c-keylog-attacks]: passkey-evidence-states.md#the-trust-anchor-key-log-against-everything-the-operator-can-do
[c-renewal-quorum]: passkey-evidence-states.md#an-insiders-seat-with-m-approvals-needed-for-every-renewal
[c-recovery-below-quorum]: passkey-evidence-states.md#recovery-while-fewer-admins-than-m-remain
[c-keylog-decided]: passkey-evidence-states.md#the-decided-design-two-admins-never-stuck
[c-replay-threshold]: passkey-evidence-states.md#a-change-of-m-logged-again
[c-replay-removal]: passkey-evidence-states.md#a-revocation-logged-again
[c-replay-passkey]: passkey-evidence-states.md#a-passkey-removal-logged-again
[c-chain-removals]: passkey-evidence-states.md#removals-in-the-credential-chain
[c-chain-rotation]: passkey-evidence-states.md#replacing-a-passkey
[c-chain-expiry]: passkey-evidence-states.md#expiry-and-renewal
[c-chain-two-admins]: passkey-evidence-states.md#two-admins-of-one-organisation
[c-chain-offboarding]: passkey-evidence-states.md#offboarding-an-organisation
[c-chain-insiders]: passkey-evidence-states.md#one-passkey-that-signs-what-the-operator-shows-it
[c-chain-insider-ta]: passkey-evidence-states.md#an-insider-among-the-trust-anchor-admins-with-two-approvals-needed
[c-chain-insider-member]: passkey-evidence-states.md#a-member-who-signs-what-the-operator-shows-them
