# Passkey evidence models

Two Quint models of [the passkey evidence specification](../../../../docs/specs/passkey-evidence.md), checked
exhaustively with TLC through [`@reachhaven/mves-check`](https://github.com/reachhaven/modelling-verification-embedded-systems).
The modules `logV200`, `logV200AllAttacks` and `chainV200` describe `docs/specs/passkey-evidence.md` 2.0.0 and
`src/typescript/harbour/evidence.ts` at commit 2003822. `chainAt82c4c76` describes commit 82c4c76.
`logV200Pinned` adds pinning to `logV200`, `logV200PinnedSignedRemovals` adds signed `passkey_revoked` entries to
`logV200Pinned`, and `chainV200NoTargetCheck` drops the instruction's target check from `chainV200`.
Every other module describes a proposed combined design or one of its controls, and the design has no code yet.
The `logDecided` modules describe the key log as decided on 2026-12-15: every candidate rule the review took, at
least two admins and m of at least 2, recovery shares that m admins can replace under a threshold of their own, and
honest parties who build on the witnessed log.

[The model page](../../../../docs/specs/passkey-evidence-model.md) explains the design, the scenario catalogue (S01 to
S63), the guarantees, assumptions, limits, decisions and bounds for a reader who has not seen the models. Its
[Words for results](../../../../docs/specs/passkey-evidence-model.md#words-for-results) defines the words the
generated tables use. [The state chart page](../../../../docs/specs/passkey-evidence-states.md) draws every module
with a state chart, family by family. This file is the working reference next to the code.

The models use the spec's roles and artifacts only: the operator (who holds every issuer signing key and writes the
key log, §1), the issuer, approvers and holders with passkeys, recovery shareholders, a witness, and the verifier.
The artifacts are key log entries, credentials, evidence, endorsements, revocation instructions and CRSet snapshots.

## Files

- `keylog.qnt`: the trust anchor key log (§4.5) and the approvals it decides (§4.3 step 5.1). Its rules are m-of-n
  approvals for the security layer (`Quorum`, `QuorumAdminChanges`), the quorum by admin (`QuorumByPerson`), a
  witness (`Witness`), `passkey_revoked` entries that need m (`PkRevNeedsQuorum`) and an active passkey
  (`RemovalByActiveKey`), entries logged once (`LoggedOnce`) and revocation by holder (`RevokeRemovesHolder`). Its
  world has second passkeys (`SecondPasskeys`). Its operator holds colluding former admins (`Colluders`), insiders
  (`Insiders`), recovery shares (`RecoveryColluders`) and replaced passkeys (`RotatedOutKeys`), makes them sign any
  entry (`ColludersSignAnything`) and logs entries again (`Relogging`). The candidate `RenewalNeedsQuorum` makes a
  renewal need m approvals, the holder's own included. The rule `RecoveryBelowQuorum` opens recovery, for
  someone without an active passkey, while fewer admins than m remain, and a recovery then counts recovery shares
  alone. Both were candidates and are decided. `MinQuorum` refuses a change of m below its value (2 in the decided
  design, 1 elsewhere, as 2.0.0 allows). `ShareRotation` lets m admins replace the recovery shares with a `Shares`
  entry, and a recovery then counts the shares in force, not the first entry's. `RecoveryThreshold` gives recovery a
  threshold of its own, set by the first entry and by a `Shares` entry, which names at least that many shares.
  `AnchorChecks` makes the honest parties build on the witnessed log and anchor only entries that pass on it.
  `FreshPasskeys` lists a passkey again only while it is active, so a recovery or a new seat registers a new one,
  and the operator keeps a stolen one as a former passkey. The
  `logDecided` family is the decided design with two admins, `logDecidedThreeAdmins` and `logDecidedFourAdmins` the
  same with three and four, and each
  other `logDecided...` module drops one rule.
- `chain.qnt`: evidence chains (§4.3 steps 5 to 8), endorsements and revocation instructions. Its rules are a witness
  (`Witness`), the retirement rules (a) and (b) (`SuccessorRetires`, `SuccessorMustVerify`, `WitnessedRemovals`),
  which read the complete witnessed credential log, removal instructions that count only when they verify
  (`RemovalMustVerify`), rule (c) (`OrgRemovalRetires`), the witness's order (`WitnessOrder`), the approver chain
  check (`VerifyApproverChain`) and `TaQuorum`. Its options are organisation key logs (`OrgLogs`) and
  CRSet checks (`Crset`, `CrsetPinning`). Its world has organisation admins' recovery passkeys (`RecoveryPasskeys`),
  removals as signed instructions that the witness logs (`SignedRemovals`), `SecondAdmin`, `Offboarding` and
  `Renewals`. `SignedRemovals` is a feature of the world, not a rule. No two modules differ in it alone, and the spec
  change for rule (b) must require it. Its operator has `Insiders` and `OperatorSeatsAdmins`, and the verifier's kind
  is set by `Verifier` and `LogView`.
- `rules.mts`: the register of every constant of both models, each a rule, an option, a world, an attacker
  capability, a view or a bound, with what carries each rule in the credential model.
- `plans.mts`: what each module checks and the verdicts it must give, and the chart families. A family is a design
  module and its controls, each of which differs from the design in one constant.
- `scenarios.mts`: the scenario catalogue. `check.mts` fails before any run when a scenario has no checked property
  or a checked property belongs to no scenario, and after the runs when no module with the scenario's switches
  (`needs`) shows a covering property break or be reached.
- `check.mts` checks the registers and the records and writes the generated blocks. `charts.mts` draws the state
  charts. `tlc.mts` runs TLC for the verdicts, `graph.mts` for the state graph, `spec.mts` reads the model files,
  `recorded.mts` reads the records, and `boxes.mts` holds the words the charts and the tables share.
- `results.json` and `graphs.json.gz` hold the records, `baseline.json` the results of commit cf34e9c, and
  `logV200.walks.json.gz` the walks the key log test replays.

`tests/typescript/harbour/keylog.model.test.ts` replays the walks of `logV200` kept in `logV200.walks.json.gz`
against `replayTrustAnchorKeyLog` and `keysAt`. Run it once with `MVES_UPDATE=1` after a change to `keylog.qnt`.

## Commands

- `just check-models` runs no model checker. It type-checks both models, then runs `check.mts` and `charts.mts`
  without arguments. `check.mts` checks:
  - the registers against the model text;
  - the recorded results in `results.json` against the plans and against the model text they were recorded for;
  - the records of the modules of `baseline.json` against it;
  - that every checked invariant has a premise in `PREMISES` or a reason in `NO_PREMISE` (`plans.mts`);
  - that every rule has a pair of modules differing in that rule alone where a property flips;
  - that every scenario is shown, and that the generated blocks of the docs are current.

  `charts.mts` checks that the drawings in `docs/specs/state-charts/` and the state chart page match the records. CI
  runs this check.
- `just run-models [MODULE ...]` explores the named modules, or every module, exhaustively with TLC, one after the
  other, and records the results, the docs and the state charts. It needs Java 21 or later. A full run has not been
  measured. The 108 modules with a record took 95 hours together (341,198 s, the sum of their run times, measured
  with up to four jobs at once on 10 cores and 20 GB). The other 10 do not finish at their bounds within the run
  limit of ten hours, and a module with smaller bounds stands in for each. It runs
  `MVES_UPDATE=1 corepack yarn node models/check.mts --run [MODULE ...]` and then
  `MVES_UPDATE=1 corepack yarn node models/charts.mts`.
- `check.mts --run [MODULE ...]` runs TLC on each module. A module with a state chart (`chart: true` in `plans.mts`)
  is explored with one TLC worker, and every state and transition is printed for the chart (`explore` in
  `graph.mts`). Any other module reports its verdicts only (`probe` in `tlc.mts`). It prints each result against the
  plan and the record.
- `MVES_UPDATE=1` makes `check.mts` save `results.json` and `graphs.json.gz` and rewrite the generated blocks, and
  makes `charts.mts` rewrite the drawings and the state chart page. Without it both only check.
- `MVES_STATES=<folder>` makes `check.mts --run` write, for every broken or shown property of a module with a chart,
  its shortest run with the box and the full state after each step. A development aid.
- `MVES_WORKERS=<n>` sets the TLC workers of a module without a chart (default 2). A module with a chart uses one.
- `MVES_RECORDS=<folder>` makes `check.mts --run` write each module's record to `<folder>/<module>.json` instead of
  `results.json` and `graphs.json.gz`, and leave the documents as they are. Use it for runs side by side: each run
  rewrites `results.json` from what it read at its start, so two runs that share it lose records. Give each run its
  own folder, and record the files afterwards with
  `MVES_UPDATE=1 corepack yarn node models/check.mts --merge <folder>`, one folder after the other.
- `check.mts --baseline <commit>` writes `baseline.json` from the `results.json` of that commit and does nothing
  else. The committed file was written with `corepack yarn node models/check.mts --baseline cf34e9c`. Never edit it
  by hand.
- Each run translates a reduced file, the shared module and the one instance module under check, with a 1 GB heap
  for Quint's translation and a 2 GB heap for TLC (see [Tools](#tools)). Temporary files go to the system temporary
  folder, which `TMPDIR` sets. Where `/tmp` is held in memory, set `TMPDIR` to a folder on disk.

### What makes a record stale

Each record in `results.json` carries a fingerprint (`fingerprint` in `spec.mts`). It hashes the Quint version, the
text of `tlc.mts` and `graph.mts` without comment lines and blank space, the properties the plan checks, and the
text of the shared module and of the module under check without comments and blank space. `tlc.mts` names the TLC
distribution every run uses (`TLC_DIST`), so its text covers that too, and `--run` refuses to start when Quint holds
another one. A record whose fingerprint differs is stale, and `check.mts` asks for a new run of that module. The
fingerprint needs no model checker, so the check without `--run` computes it anywhere.

### `baseline.json`

`baseline.json` holds the states and the verdicts that `quint verify` recorded at cf34e9c for the 39 modules that
existed then. For each of them that has a current record, `check.mts` fails when the states or any of those
verdicts differ, or when one of those properties is no longer checked. It does not compare transitions, because
their count depends on how the step is written (see [Tools](#tools)). A module of `baseline.json` without a current
record is a stale or missing record, as for any other module.

## Which property is checked where

The two models share their vocabulary but not a state space. A property about the key log alone (who may seat whom,
forks, collusion, m-of-n, recovery) is checked in `keylog.qnt`. A property about credentials, endorsements, the
CRSet and instructions is checked in `chain.qnt`. `chain.qnt` takes from `keylog.qnt` what a verifier of its kind
sees of the key log (`LogView = "Served"`: a current verifier sees every removal, a fresh one none unless a witness
cosigns the heads). The model page's
[Abstractions](../../../../docs/specs/passkey-evidence-model.md#abstractions) say what follows from that.

The modules checked by verdict only check the guarantees against the operator alone and the four limits of 2.0.0. A
control among them checks only the properties its missing rule should break. The modules with a state chart, and the
`logDecided` modules too large to draw, check `LOG_ALL` with `LOG_LIMITS` (the `logDecided` family also
`LOG_DECIDED`), or `CHAIN_ALL` (`plans.mts`), and a control among them checks every property its design checks. The model page's [Guarantees](../../../../docs/specs/passkey-evidence-model.md#guarantees) say which property
is which, and its [Bounds](../../../../docs/specs/passkey-evidence-model.md#bounds) give the bounds of every module.

## How the check decides evidence

A guarantee of the form "A implies B" says nothing in a module that never reaches A. `PREMISES` in `plans.mts` names,
for each such guarantee, the observation that shows A reached. The model page's
[Premises](../../../../docs/specs/passkey-evidence-model.md#premises) lists them. `check.mts` fails when no module
that checks the guarantee plans that observation as reached. Where a module does not reach the premise, the hold is
vacuous. `holdsShown` in `plans.mts` decides. The property tables and the matrices then say "no evidence" instead of
"holds". The evidence table lists the module apart, no pair of modules counts the hold, and the chart sections leave
it out of the guarantees that hold.

Every other invariant a plan checks needs no premise, and `NO_PREMISE` in `plans.mts` says why. It is a ban, whose
narrower premise is the attack it bans, or it is a limit, or its premise holds from the start. `check.mts` fails when
a checked invariant has neither a premise nor such a reason, or has both.

## Issuer and honest party duties

The guarantees hold for what the honest parties sign because they perform these duties, each an explicit part of
the honest actions: `issuerChecksApproverStatus` (§4.3 "Before signing"), `issuerAllocatesFreshEntry` and the
predecessor's revocation on an endorsement (§4.3 step 7), `issuerStampsNow`, and with a witness
`honestPartyWaitsForWitness`. The operator's actions are the same signatures without them.

## Modelling notes

- **Who owns a passkey.** `keylog.qnt` gives a passkey to the admin whose record lists it (`ownerOf`), with a
  `credentialId` that belongs to one `sub`, as 2.0.0 §4.5 chain check 2 requires (`keysBelongToOneAdmin`).
  `insidersOwnKeys`, which decides what counts as an insider's own entry, goes by the name of a passkey. No step
  lists one person's passkey for another, so the name is the owner of every passkey but the operator's. The
  operator's passkey counts as the insider's in an entry for the insider. Its approval passes only while a record
  lists it, and only the operator's own seat, a breach in itself, lists it for anyone else.
- **What the code replay covers.** `keylog.model.test.ts` replays walks of `logV200` against
  `replayTrustAnchorKeyLog` and `keysAt`: the 2.0.0 key log, which the code implements. Revocation matches by `jti`
  alone in both. The stored walks cover revocation after a dropped entry only thinly: 3 of the 1967 walks rotate a
  credential, drop an entry and then revoke by the rotated credential's `jti`. No rule of the design has code yet,
  so none is replayed: m-of-n entries and changes of m, recovery shares, the witness, signed `passkey_revoked`
  entries, the check at `at`, pinning, organisation key logs, recovery passkeys, CRSet checks in the verifier, rules
  (a), (b) and (c), the quorum by admin, `passkey_revoked` entries approved by m and by active passkeys only, every
  entry logged once, revocation by holder, signed removals in the chain, the witness's order and two trust anchor
  approvals. Each gets a replay once it is implemented.

## Tools

- **Pins.** Quint is pinned to the reachhaven fork at tag `v0.35.0-haven.4`, and `@reachhaven/mves-check` to 0.2.0
  (`src/typescript/harbour/package.json`). The fingerprint of a record includes the Quint version, so
  `just check-models` asks for a new run of a result recorded with another version.
- **Memory.** A Quint compile of a whole model file to TLA+ peaks at 5.3 GB. The tooling therefore translates a
  reduced file, the shared module and the one instance module under check, which stays under 1 GB.
- **Transition counts.** TLC counts one successor for every enabled branch of the step, so its count of transitions
  depends on how the step is written, while the states stay the same. The generated tables give TLC's count. The
  models' rules use if/else instead of `or` for this reason, as the comments in `keylog.qnt` and `chain.qnt` say.
- **States are known by a canonical text.** TLC prints a record it has just computed with its fields in the order
  they were built, and a stored record in canonical order. `graph.mts` therefore identifies a state by a canonical
  text of it (`canonical`).
- **Printing.** TLC's `ToString` keeps every string it makes for the rest of the run. The explorer prints each state
  with `PrintT` instead, and TLC runs with `-Dtlc2.value.Values.width=2147483647` so that a long state prints on one
  line (`tlc.mts`).
- **Speed.** The explorer that records a chart's graph prints every state and transition, at about 25 to 30 states
  a second.
- **Charts.** `@reachhaven/mves-check` draws its `stateChart` in Mermaid from sampled traces. It cannot overlay the
  control modules or mark the states where a guarantee breaks. `charts.mts` therefore draws the state charts from
  the exhaustive TLC graph, with Graphviz through `@viz-js/viz`.
- **No unbounded proof.** Every result holds within the bounds of its module, and only there. One attempt at an
  inductive invariant for `operatorAloneSeatsNoAdmin` in `logCombinedMinimal` reached Apalache's solver, but was
  neither proved nor refuted. Stock Quint 0.35.0 does not translate `allListsUpTo` in a module imported as an
  instance into Apalache's input. The reachhaven fork (tag `v0.35.0-haven.1`, commit 52c62621) defines
  `allListsUpTo`, `getOnlyElement`, `foldr` and `q::debug` as Quint definitions for `quint verify` with Apalache
  0.62.4. The candidate stated the variables' types (each log in `allListsUpTo(AllEntries, MaxLog)`), an honest log
  with no operator approval, a verifier head that starts with the honest first entry and is valid, and the guarantee
  for that head. The command was `quint verify --main logCombinedMinimal --inductive-invariant <candidate> --invariant
  operatorAloneSeatsNoAdmin --backend apalache`. On the fork:

  | Candidate | Outcome |
  | --- | --- |
  | as above | Parses and passes every Apalache pass. In the check of the initial state, invariants 0 to 2 hold, then "Expected a constant integer range", from `0.to(i - 1)` in `colludedBefore` (67 s). |
  | `colludedBefore` and `seenRemovalStands` over `indices()` instead | Invariants 0 to 4 hold in the initial state, then "Too many elements to enumerate: 4423680": Apalache enumerates the set of entries (66 s). |
  | a narrower entry set (163296 entries) | Out of heap (4 GB) while enumerating it (18 min). |

  The type part of the invariant is the obstacle. Apalache builds the set of entries, and the lists of up to three
  of them, explicitly. A proof needs a type invariant that Apalache keeps symbolic, such as one that constrains each
  field of each list element instead of naming a set of whole entries. That is open. Even then the proof would be
  unbounded in the number of steps only: the people, keys and clock stay those of the module. The candidate is not
  kept in the model.

## Evidence tables

The matrices, the evidence table and the size of every module are on the model page, under
[Evidence tables](../../../../docs/specs/passkey-evidence-model.md#evidence-tables), which also explains each result.
The tables of the modules with a state chart are on the
[state chart page](../../../../docs/specs/passkey-evidence-states.md). The modules without one follow.

## Module results

<!-- mves:begin logV200 -->
Module `logV200`: 101365 reachable states and 1657481 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| A log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. | `operatorAloneSeatsNoAdmin` | guarantee | breaks |
| Every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. | `operatorAloneCannotEmptyAdmins` | guarantee | breaks |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | breaks |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | breaks |
| Every honest approval in an accepted log was made while its key was active in the honest log. Breaks when the operator withholds a removal no verifier has seen, or dates a lapsed admin's approval before the lapse. | `removalNotYetSeenIsWithheld` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logV200 -->

<!-- mves:begin logV200Pinned -->
Module `logV200Pinned`: 18759 reachable states and 175577 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| A log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. | `operatorAloneSeatsNoAdmin` | guarantee | breaks |
| Every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. | `operatorAloneCannotEmptyAdmins` | guarantee | breaks |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | breaks |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logV200Pinned -->

<!-- mves:begin logV200PinnedSignedRemovals -->
Module `logV200PinnedSignedRemovals`: 11676 reachable states and 84159 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| A log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. | `operatorAloneSeatsNoAdmin` | guarantee | breaks |
| Every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. | `operatorAloneCannotEmptyAdmins` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | breaks |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logV200PinnedSignedRemovals -->

<!-- mves:begin logDesignRecovery -->
Module `logDesignRecovery`: 7338 reachable states and 54528 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| A log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. | `operatorAloneSeatsNoAdmin` | guarantee | holds |
| Every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. | `operatorAloneCannotEmptyAdmins` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| Every honest approval in an accepted log was made while its key was active in the honest log. Breaks when the operator withholds a removal no verifier has seen, or dates a lapsed admin's approval before the lapse. | `removalNotYetSeenIsWithheld` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
| After every admin key is gone, a recovery key seats a new admin. | `recoveryAfterAllAdminsLost` | observation | reached |
<!-- mves:end logDesignRecovery -->

<!-- mves:begin logDesignGenesisOnly -->
Module `logDesignGenesisOnly`: 5764 reachable states and 43683 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| A log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. | `operatorAloneSeatsNoAdmin` | guarantee | holds |
| Every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. | `operatorAloneCannotEmptyAdmins` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| Once every admin key is gone, nobody is ever seated again. | `noRecoveryAfterAllAdminsLost` | guarantee | holds |
| Every honest approval in an accepted log was made while its key was active in the honest log. Breaks when the operator withholds a removal no verifier has seen, or dates a lapsed admin's approval before the lapse. | `removalNotYetSeenIsWithheld` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
| The premise of `noRecoveryAfterAllAdminsLost`: an accepted log in which no admin passkey is active. Reached (measured). Its shortest run is not recorded, since the module has no chart; inferred: genesis and two ticks, after which the founder's credential has lapsed. | `everyAdminPasskeyIsGone` | observation | reached |
| The observation of `logDesignRecovery`, never reached here (planned): declared so that the pair of the two modules shows what `Bootstrap = "Recovery"` adds. It is the negation of `noRecoveryAfterAllAdminsLost`. | `recoveryAfterAllAdminsLost` | observation | never reached |
<!-- mves:end logDesignGenesisOnly -->

<!-- mves:begin logDesignNoAtCheck -->
Module `logDesignNoAtCheck`: 8836 reachable states and 62933 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| A log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. | `operatorAloneSeatsNoAdmin` | guarantee | holds |
| Every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. | `operatorAloneCannotEmptyAdmins` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | breaks |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logDesignNoAtCheck -->

<!-- mves:begin chainAt82c4c76 -->
Module `chainAt82c4c76`: 1070222 reachable states and 1434812 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | breaks |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | breaks |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | breaks |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | reached |
<!-- mves:end chainAt82c4c76 -->

<!-- mves:begin chainV200 -->
Module `chainV200`: 1070222 reachable states and 1434812 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | breaks |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | breaks |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | reached |
<!-- mves:end chainV200 -->

<!-- mves:begin chainV200NoTargetCheck -->
Module `chainV200NoTargetCheck`: 1070222 reachable states and 1434812 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | breaks |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | breaks |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | reached |
<!-- mves:end chainV200NoTargetCheck -->

<!-- mves:begin chainDesign -->
Module `chainDesign`: 1041202 reachable states and 1394686 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | breaks |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | reached |
<!-- mves:end chainDesign -->

<!-- mves:begin chainDesignOrgLogs -->
Module `chainDesignOrgLogs`: 1041202 reachable states and 1394686 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | reached |
<!-- mves:end chainDesignOrgLogs -->

<!-- mves:begin logCombinedMinimal -->
Module `logCombinedMinimal`: 10901 reachable states and 168440 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| A log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. | `operatorAloneSeatsNoAdmin` | guarantee | holds |
| Every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. | `operatorAloneCannotEmptyAdmins` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| Every honest approval in an accepted log was made while its key was active in the honest log. Breaks when the operator withholds a removal no verifier has seen, or dates a lapsed admin's approval before the lapse. | `removalNotYetSeenIsWithheld` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
| After every admin key is gone, `Quorum` recovery shareholders seat a new admin. | `recoveryByShareholders` | observation | reached |
| A verifier that holds a head rejects a fork the operator serves. | `aForkIsDetected` | observation | reached |
<!-- mves:end logCombinedMinimal -->

<!-- mves:begin logCombinedMinimalNoPinning -->
Module `logCombinedMinimalNoPinning`: 51153 reachable states and 1078855 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| A log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. | `operatorAloneSeatsNoAdmin` | guarantee | breaks |
| Every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. | `operatorAloneCannotEmptyAdmins` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | breaks |
| Every honest approval in an accepted log was made while its key was active in the honest log. Breaks when the operator withholds a removal no verifier has seen, or dates a lapsed admin's approval before the lapse. | `removalNotYetSeenIsWithheld` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
| After every admin key is gone, `Quorum` recovery shareholders seat a new admin. | `recoveryByShareholders` | observation | reached |
| A verifier that holds a head rejects a fork the operator serves. | `aForkIsDetected` | observation | never reached |
<!-- mves:end logCombinedMinimalNoPinning -->

<!-- mves:begin logCombinedQuorum -->
Module `logCombinedQuorum`: 26421 reachable states and 561132 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| A log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. | `operatorAloneSeatsNoAdmin` | guarantee | holds |
| Every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. | `operatorAloneCannotEmptyAdmins` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| Every honest approval in an accepted log was made while its key was active in the honest log. Breaks when the operator withholds a removal no verifier has seen, or dates a lapsed admin's approval before the lapse. | `removalNotYetSeenIsWithheld` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
| After every admin key is gone, `Quorum` recovery shareholders seat a new admin. | `recoveryByShareholders` | observation | reached |
| A verifier that holds a head rejects a fork the operator serves. | `aForkIsDetected` | observation | reached |
| M-of-n admins change m. | `aThresholdIsChanged` | observation | reached |
| An entry after a change of m is checked against the new m. | `aChangedThresholdApplies` | observation | reached |
| M-of-n admins seat an admin. | `aSeatIsApprovedByQuorum` | observation | reached |
<!-- mves:end logCombinedQuorum -->

<!-- mves:begin logCombinedQuorumK1 -->
Module `logCombinedQuorumK1`: 107256 reachable states and 1545945 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every honest approval in an accepted log was made while its key was active in the honest log. Breaks when the operator withholds a removal no verifier has seen, or dates a lapsed admin's approval before the lapse. | `removalNotYetSeenIsWithheld` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
| After every admin key is gone, `Quorum` recovery shareholders seat a new admin. | `recoveryByShareholders` | observation | reached |
| A verifier that holds a head rejects a fork the operator serves. | `aForkIsDetected` | observation | reached |
| M-of-n admins change m. | `aThresholdIsChanged` | observation | never reached |
| An entry after a change of m is checked against the new m. | `aChangedThresholdApplies` | observation | never reached |
| M-of-n admins seat an admin. | `aSeatIsApprovedByQuorum` | observation | never reached |
<!-- mves:end logCombinedQuorumK1 -->

<!-- mves:begin logCombinedQuorumK1NoAtCheck -->
Module `logCombinedQuorumK1NoAtCheck`: 129538 reachable states and 1675863 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
| After every admin key is gone, `Quorum` recovery shareholders seat a new admin. | `recoveryByShareholders` | observation | reached |
| A verifier that holds a head rejects a fork the operator serves. | `aForkIsDetected` | observation | reached |
| M-of-n admins change m. | `aThresholdIsChanged` | observation | never reached |
| An entry after a change of m is checked against the new m. | `aChangedThresholdApplies` | observation | never reached |
| M-of-n admins seat an admin. | `aSeatIsApprovedByQuorum` | observation | never reached |
<!-- mves:end logCombinedQuorumK1NoAtCheck -->

<!-- mves:begin logCombinedQuorumGenesisOnly -->
Module `logCombinedQuorumGenesisOnly`: 116362 reachable states and 1689768 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every honest approval in an accepted log was made while its key was active in the honest log. Breaks when the operator withholds a removal no verifier has seen, or dates a lapsed admin's approval before the lapse. | `removalNotYetSeenIsWithheld` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
| After every admin key is gone, `Quorum` recovery shareholders seat a new admin. | `recoveryByShareholders` | observation | reached |
| A verifier that holds a head rejects a fork the operator serves. | `aForkIsDetected` | observation | reached |
| M-of-n admins change m. | `aThresholdIsChanged` | observation | reached |
| An entry after a change of m is checked against the new m. | `aChangedThresholdApplies` | observation | reached |
| M-of-n admins seat an admin. | `aSeatIsApprovedByQuorum` | observation | reached |
<!-- mves:end logCombinedQuorumGenesisOnly -->

<!-- mves:begin logCombinedWitness -->
Module `logCombinedWitness`: 6309 reachable states and 109620 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| A log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. | `operatorAloneSeatsNoAdmin` | guarantee | holds |
| Every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. | `operatorAloneCannotEmptyAdmins` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| Every honest approval in an accepted log was made while its key was active in the honest log. Breaks when the operator withholds a removal no verifier has seen, or dates a lapsed admin's approval before the lapse. | `removalNotYetSeenIsWithheld` | limit | holds |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
| After every admin key is gone, `Quorum` recovery shareholders seat a new admin. | `recoveryByShareholders` | observation | reached |
| A verifier that holds a head rejects a fork the operator serves. | `aForkIsDetected` | observation | reached |
<!-- mves:end logCombinedWitness -->

<!-- mves:begin logCombinedWitnessNoPinning -->
Module `logCombinedWitnessNoPinning`: 6309 reachable states and 110570 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| A log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. | `operatorAloneSeatsNoAdmin` | guarantee | holds |
| Every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. | `operatorAloneCannotEmptyAdmins` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| Every honest approval in an accepted log was made while its key was active in the honest log. Breaks when the operator withholds a removal no verifier has seen, or dates a lapsed admin's approval before the lapse. | `removalNotYetSeenIsWithheld` | limit | holds |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
| After every admin key is gone, `Quorum` recovery shareholders seat a new admin. | `recoveryByShareholders` | observation | reached |
| A verifier that holds a head rejects a fork the operator serves. | `aForkIsDetected` | observation | reached |
<!-- mves:end logCombinedWitnessNoPinning -->

<!-- mves:begin logCombinedFull -->
Module `logCombinedFull`: 21273 reachable states and 393326 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| A log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. | `operatorAloneSeatsNoAdmin` | guarantee | holds |
| Every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. | `operatorAloneCannotEmptyAdmins` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| Every honest approval in an accepted log was made while its key was active in the honest log. Breaks when the operator withholds a removal no verifier has seen, or dates a lapsed admin's approval before the lapse. | `removalNotYetSeenIsWithheld` | limit | holds |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
| After every admin key is gone, `Quorum` recovery shareholders seat a new admin. | `recoveryByShareholders` | observation | reached |
| A verifier that holds a head rejects a fork the operator serves. | `aForkIsDetected` | observation | reached |
| M-of-n admins change m. | `aThresholdIsChanged` | observation | reached |
| An entry after a change of m is checked against the new m. | `aChangedThresholdApplies` | observation | reached |
| M-of-n admins seat an admin. | `aSeatIsApprovedByQuorum` | observation | reached |
<!-- mves:end logCombinedFull -->

<!-- mves:begin logCombinedFullNoWitness -->
Module `logCombinedFullNoWitness`: 29306 reachable states and 576000 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every honest approval in an accepted log was made while its key was active in the honest log. Breaks when the operator withholds a removal no verifier has seen, or dates a lapsed admin's approval before the lapse. | `removalNotYetSeenIsWithheld` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
| After every admin key is gone, `Quorum` recovery shareholders seat a new admin. | `recoveryByShareholders` | observation | reached |
| A verifier that holds a head rejects a fork the operator serves. | `aForkIsDetected` | observation | reached |
| M-of-n admins change m. | `aThresholdIsChanged` | observation | reached |
| An entry after a change of m is checked against the new m. | `aChangedThresholdApplies` | observation | reached |
| M-of-n admins seat an admin. | `aSeatIsApprovedByQuorum` | observation | reached |
<!-- mves:end logCombinedFullNoWitness -->

<!-- mves:begin logCombinedWitnessNoAtCheck -->
Module `logCombinedWitnessNoAtCheck`: 7168 reachable states and 113751 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | breaks |
| Every honest approval in an accepted log was made while its key was active in the honest log. Breaks when the operator withholds a removal no verifier has seen, or dates a lapsed admin's approval before the lapse. | `removalNotYetSeenIsWithheld` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logCombinedWitnessNoAtCheck -->

<!-- mves:begin logCombinedFullNoAtCheck -->
Module `logCombinedFullNoAtCheck`: 21905 reachable states and 397390 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | breaks |
| Every honest approval in an accepted log was made while its key was active in the honest log. Breaks when the operator withholds a removal no verifier has seen, or dates a lapsed admin's approval before the lapse. | `removalNotYetSeenIsWithheld` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logCombinedFullNoAtCheck -->

<!-- mves:begin logDecidedThreeAdmins -->
Module `logDecidedThreeAdmins`: 22467 reachable states and 46942 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | holds |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | holds |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | holds |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | holds |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | holds |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | holds |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | holds |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | holds |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | holds |
| While at least m admins can approve with a passkey active in the log the honest parties build on (`heldByHonest`: with `FreshPasskeys` only the admins who can act), they can get a change of the recovery shares accepted that keeps as many shares as recovery needs, so a lost or leaked share does not stay in force. It checks the chain check of that one entry, not the room left in the log. | `sharesCanBeReplaced` | guarantee | holds |
| An accepted log holds no change of the recovery shares the operator made. | `operatorChangesNoShares` | guarantee | holds |
| WitnessedLogReplays (`Witness`): the anchored log replays, so the witness never holds a log that no verifier can accept again. With `AnchorChecks` the honest parties check their entries on it first. The operator anchors only a log that replays (`operatorServes` needs `valid`), so the replay's skip of a failing entry is never exercised. | `witnessedLogReplays` | guarantee | holds |
| While the key log is stalled, every admin locked out has a seat that ends no later than the latest seat the honest parties gave them. So the stall ends when that seat lapses, and the operator cannot make it last longer. | `stallIsBounded` | guarantee | holds |
| An honest entry lists a passkey only if no earlier honest entry lists it or it is still active then. So a passkey that leaves the honest set never comes back, and the operator keeps it. | `honestEntriesListNoFormerKey` | definitional | holds |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
| While fewer admins than m remain, m recovery shareholders seat an admin. | `recoveryByShareholders` | observation | reached |
| M-of-n admins change m. Here the admins raise m to 3. | `aThresholdIsChanged` | observation | reached |
| An entry after a change of m is checked against the new m. | `aChangedThresholdApplies` | observation | reached |
| M-of-n admins seat an admin. | `aSeatIsApprovedByQuorum` | observation | reached |
| An admin adds a second passkey. | `aSecondPasskeyIsAdded` | observation | reached |
| An admin replaces a lost first passkey through their second. | `aLostPasskeyIsReplacedBySecond` | observation | reached |
| An admin removes a passkey of their own. | `anAdminRemovesTheirOwnPasskey` | observation | reached |
| An admin's credential is renewed, by m admins. | `anAdminCredentialIsRenewed` | observation | reached |
| The operator changes the passkeys of an insider without renewing the seat. | `theOperatorChangesAnInsidersPasskeys` | observation | reached |
| The operator ends up with the only passkey of an insider's seat. | `anInsiderIsLockedOut` | observation | reached |
| The key log stalls because the operator holds a seat: the replay counts m admins, but an admin who cannot act has a seat that lists the operator's passkey. | `theKeyLogStalls` | observation | reached |
| The honest admins remove an insider whose passkeys the operator changed. | `anInsiderIsRemovedByTheQuorum` | observation | reached |
| The honest admins remove an insider the operator locked out. With three admins the other two are m. | `aLockedOutInsiderIsRemoved` | observation | reached |
| Fewer admins than m remain. | `fewerAdminsThanTheQuorumRemain` | observation | reached |
| An entry is logged while fewer admins than m remain: an own change of passkeys that keeps `exp`, or a recovery. | `anEntryIsLoggedBelowQuorum` | observation | reached |
| The operator renews a locked-out insider's seat with its own passkey alone. Never reached: a renewal needs m. | `theOperatorRenewsALockedOutSeat` | observation | never reached |
| The locked-out seat lapses and the recovery shareholders seat an admin. | `recoveryFollowsALockout` | observation | reached |
| A recovery leaves fewer admins than m: it seats one admin. | `aRecoveryLeavesTheLogBelowQuorum` | observation | reached |
| M admins are active again after a recovery. | `theQuorumIsRestoredAfterARecovery` | observation | reached |
| The premise of `quorumCanBeRestored`. | `theHonestLogFallsBelowTheQuorum` | observation | reached |
| The premise of `operatorRenewsNoSeat`. | `anOperatorCredentialIsAcceptedAboveTheCompromise` | observation | reached |
| M admins replace a lost or leaked recovery share. | `aRecoveryShareIsReplaced` | observation | reached |
| After m is raised above the number of recovery shares, the shareholders still seat an admin. | `aRecoveryFollowsARaiseAboveTheShares` | observation | reached |
<!-- mves:end logDecidedThreeAdmins -->

<!-- mves:begin logDecidedThreeAdminsSharedThreshold -->
Module `logDecidedThreeAdminsSharedThreshold`: 22413 reachable states and 84063 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | holds |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | holds |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | holds |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | holds |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | holds |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | no evidence: `anOperatorCredentialIsAcceptedAboveTheCompromise` not in this record |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | breaks |
| While at least m admins can approve with a passkey active in the log the honest parties build on (`heldByHonest`: with `FreshPasskeys` only the admins who can act), they can get a change of the recovery shares accepted that keeps as many shares as recovery needs, so a lost or leaked share does not stay in force. It checks the chain check of that one entry, not the room left in the log. | `sharesCanBeReplaced` | guarantee | breaks |
| An accepted log holds no change of the recovery shares the operator made. | `operatorChangesNoShares` | guarantee | holds |
| WitnessedLogReplays (`Witness`): the anchored log replays, so the witness never holds a log that no verifier can accept again. With `AnchorChecks` the honest parties check their entries on it first. The operator anchors only a log that replays (`operatorServes` needs `valid`), so the replay's skip of a failing entry is never exercised. | `witnessedLogReplays` | guarantee | holds |
| While the key log is stalled, every admin locked out has a seat that ends no later than the latest seat the honest parties gave them. So the stall ends when that seat lapses, and the operator cannot make it last longer. | `stallIsBounded` | guarantee | no evidence: `theKeyLogStalls` not in this record |
| An honest entry lists a passkey only if no earlier honest entry lists it or it is still active then. So a passkey that leaves the honest set never comes back, and the operator keeps it. | `honestEntriesListNoFormerKey` | definitional | holds |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logDecidedThreeAdminsSharedThreshold -->

<!-- mves:begin logDecidedFourAdmins -->
Module `logDecidedFourAdmins`: 38471 reachable states and 102265 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | holds |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | holds |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | holds |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | holds |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | holds |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | holds |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | holds |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | holds |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | holds |
| While at least m admins can approve with a passkey active in the log the honest parties build on (`heldByHonest`: with `FreshPasskeys` only the admins who can act), they can get a change of the recovery shares accepted that keeps as many shares as recovery needs, so a lost or leaked share does not stay in force. It checks the chain check of that one entry, not the room left in the log. | `sharesCanBeReplaced` | guarantee | holds |
| An accepted log holds no change of the recovery shares the operator made. | `operatorChangesNoShares` | guarantee | holds |
| WitnessedLogReplays (`Witness`): the anchored log replays, so the witness never holds a log that no verifier can accept again. With `AnchorChecks` the honest parties check their entries on it first. The operator anchors only a log that replays (`operatorServes` needs `valid`), so the replay's skip of a failing entry is never exercised. | `witnessedLogReplays` | guarantee | holds |
| While the key log is stalled, every admin locked out has a seat that ends no later than the latest seat the honest parties gave them. So the stall ends when that seat lapses, and the operator cannot make it last longer. | `stallIsBounded` | guarantee | holds |
| An honest entry lists a passkey only if no earlier honest entry lists it or it is still active then. So a passkey that leaves the honest set never comes back, and the operator keeps it. | `honestEntriesListNoFormerKey` | definitional | holds |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
| While fewer admins than m remain, m recovery shareholders seat an admin. | `recoveryByShareholders` | observation | reached |
| M-of-n admins change m. Here the admins raise m to 3 or 4. | `aThresholdIsChanged` | observation | reached |
| An entry after a change of m is checked against the new m. | `aChangedThresholdApplies` | observation | reached |
| M-of-n admins seat an admin. | `aSeatIsApprovedByQuorum` | observation | reached |
| An admin adds a second passkey. | `aSecondPasskeyIsAdded` | observation | reached |
| An admin replaces a lost first passkey through their second. | `aLostPasskeyIsReplacedBySecond` | observation | reached |
| An admin removes a passkey of their own. | `anAdminRemovesTheirOwnPasskey` | observation | reached |
| An admin's credential is renewed, by m admins. | `anAdminCredentialIsRenewed` | observation | reached |
| The operator changes the passkeys of an insider without renewing the seat. | `theOperatorChangesAnInsidersPasskeys` | observation | reached |
| The operator ends up with the only passkey of an insider's seat. | `anInsiderIsLockedOut` | observation | reached |
| The key log stalls because the operator holds a seat: the replay counts m admins, but an admin who cannot act has a seat that lists the operator's passkey. | `theKeyLogStalls` | observation | reached |
| The honest admins remove an insider whose passkeys the operator changed. | `anInsiderIsRemovedByTheQuorum` | observation | reached |
| The honest admins remove an insider the operator locked out. With four admins the other three approve. | `aLockedOutInsiderIsRemoved` | observation | reached |
| Fewer admins than m remain. | `fewerAdminsThanTheQuorumRemain` | observation | reached |
| An entry is logged while fewer admins than m remain: an own change of passkeys that keeps `exp`, or a recovery. | `anEntryIsLoggedBelowQuorum` | observation | reached |
| The operator renews a locked-out insider's seat with its own passkey alone. Never reached: a renewal needs m. | `theOperatorRenewsALockedOutSeat` | observation | never reached |
| The locked-out seat lapses and the recovery shareholders seat an admin. | `recoveryFollowsALockout` | observation | reached |
| A recovery leaves fewer admins than m: it seats one admin. | `aRecoveryLeavesTheLogBelowQuorum` | observation | reached |
| M admins are active again after a recovery. | `theQuorumIsRestoredAfterARecovery` | observation | reached |
| The premise of `quorumCanBeRestored`. | `theHonestLogFallsBelowTheQuorum` | observation | reached |
| The premise of `operatorRenewsNoSeat`. | `anOperatorCredentialIsAcceptedAboveTheCompromise` | observation | reached |
| M admins replace a lost or leaked recovery share. | `aRecoveryShareIsReplaced` | observation | reached |
| After m is raised above the number of recovery shares, the shareholders still seat an admin. | `aRecoveryFollowsARaiseAboveTheShares` | observation | reached |
<!-- mves:end logDecidedFourAdmins -->

<!-- mves:begin chainCombinedMinimal -->
Module `chainCombinedMinimal`: 28733 reachable states and 33330 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | breaks |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | never reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminRotatesByRecoveryPasskey` | observation | reached |
| O1's admin is removed while the member they approved still verifies. | `anOrgAdminIsRemoved` | observation | reached |
<!-- mves:end chainCombinedMinimal -->

<!-- mves:begin chainCombinedFresh -->
Module `chainCombinedFresh`: 28733 reachable states and 33330 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | breaks |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | breaks |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | never reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminRotatesByRecoveryPasskey` | observation | reached |
| O1's admin is removed while the member they approved still verifies. | `anOrgAdminIsRemoved` | observation | reached |
<!-- mves:end chainCombinedFresh -->

<!-- mves:begin chainCombinedOrgLogs -->
Module `chainCombinedOrgLogs`: 28733 reachable states and 33330 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | never reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminRotatesByRecoveryPasskey` | observation | reached |
| O1's admin is removed while the member they approved still verifies. | `anOrgAdminIsRemoved` | observation | reached |
<!-- mves:end chainCombinedOrgLogs -->

<!-- mves:begin chainCombinedCrset -->
Module `chainCombinedCrset`: 321855 reachable states and 394950 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | breaks |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| No verified credential the issuer did not check is approved through an approver credential (or endorsed through a predecessor) whose CRSet entry a published snapshot revoked at or before the credential's `iat`. A revocation, once published, stops that credential's passkeys from approving anything dated after it. | `publishedRevocationIsHonoured` | guarantee | holds |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | never reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminRotatesByRecoveryPasskey` | observation | reached |
| O1's admin is removed while the member they approved still verifies. | `anOrgAdminIsRemoved` | observation | reached |
<!-- mves:end chainCombinedCrset -->

<!-- mves:begin chainCombinedCrsetNoPinning -->
Module `chainCombinedCrsetNoPinning`: 321855 reachable states and 394950 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | breaks |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| No verified credential the issuer did not check is approved through an approver credential (or endorsed through a predecessor) whose CRSet entry a published snapshot revoked at or before the credential's `iat`. A revocation, once published, stops that credential's passkeys from approving anything dated after it. | `publishedRevocationIsHonoured` | guarantee | breaks |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | never reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminRotatesByRecoveryPasskey` | observation | reached |
| O1's admin is removed while the member they approved still verifies. | `anOrgAdminIsRemoved` | observation | reached |
<!-- mves:end chainCombinedCrsetNoPinning -->

<!-- mves:begin chainCombinedCrsetFresh -->
Module `chainCombinedCrsetFresh`: 321855 reachable states and 394950 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | breaks |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | breaks |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| No verified credential the issuer did not check is approved through an approver credential (or endorsed through a predecessor) whose CRSet entry a published snapshot revoked at or before the credential's `iat`. A revocation, once published, stops that credential's passkeys from approving anything dated after it. | `publishedRevocationIsHonoured` | guarantee | breaks |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | never reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminRotatesByRecoveryPasskey` | observation | reached |
| O1's admin is removed while the member they approved still verifies. | `anOrgAdminIsRemoved` | observation | reached |
<!-- mves:end chainCombinedCrsetFresh -->

<!-- mves:begin chainCombinedWitness -->
Module `chainCombinedWitness`: 28733 reachable states and 33330 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | breaks |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | never reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminRotatesByRecoveryPasskey` | observation | reached |
| O1's admin is removed while the member they approved still verifies. | `anOrgAdminIsRemoved` | observation | reached |
<!-- mves:end chainCombinedWitness -->

<!-- mves:begin chainCombinedFull -->
Module `chainCombinedFull`: 321855 reachable states and 394950 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| No verified credential the issuer did not check is approved through an approver credential (or endorsed through a predecessor) whose CRSet entry a published snapshot revoked at or before the credential's `iat`. A revocation, once published, stops that credential's passkeys from approving anything dated after it. | `publishedRevocationIsHonoured` | guarantee | holds |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | never reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminRotatesByRecoveryPasskey` | observation | reached |
| O1's admin is removed while the member they approved still verifies. | `anOrgAdminIsRemoved` | observation | reached |
<!-- mves:end chainCombinedFull -->

<!-- mves:begin chainCombinedFullNoWitness -->
Module `chainCombinedFullNoWitness`: 321855 reachable states and 394950 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | breaks |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | breaks |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| No verified credential the issuer did not check is approved through an approver credential (or endorsed through a predecessor) whose CRSet entry a published snapshot revoked at or before the credential's `iat`. A revocation, once published, stops that credential's passkeys from approving anything dated after it. | `publishedRevocationIsHonoured` | guarantee | breaks |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | never reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminRotatesByRecoveryPasskey` | observation | reached |
| O1's admin is removed while the member they approved still verifies. | `anOrgAdminIsRemoved` | observation | reached |
<!-- mves:end chainCombinedFullNoWitness -->

<!-- mves:begin chainCombinedSuccessorRule -->
Module `chainCombinedSuccessorRule`: 30659 reachable states and 35670 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | breaks |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | holds |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | never reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminRotatesByRecoveryPasskey` | observation | reached |
| O1's admin is removed while the member they approved still verifies. | `anOrgAdminIsRemoved` | observation | reached |
<!-- mves:end chainCombinedSuccessorRule -->

<!-- mves:begin chainCombinedRules -->
Module `chainCombinedRules`: 30659 reachable states and 35670 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | holds |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | holds |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | holds |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | never reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminRotatesByRecoveryPasskey` | observation | reached |
| O1's admin is removed while the member they approved still verifies. | `anOrgAdminIsRemoved` | observation | reached |
<!-- mves:end chainCombinedRules -->

<!-- mves:begin chainCombinedRulesNoWitness -->
Module `chainCombinedRulesNoWitness`: 30659 reachable states and 35670 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | breaks |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | never reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminRotatesByRecoveryPasskey` | observation | reached |
| O1's admin is removed while the member they approved still verifies. | `anOrgAdminIsRemoved` | observation | reached |
<!-- mves:end chainCombinedRulesNoWitness -->

<!-- mves:begin chainCombinedFullRules -->
Module `chainCombinedFullRules`: 341448 reachable states and 417632 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | holds |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | holds |
| No verified credential the issuer did not check is approved through an approver credential (or endorsed through a predecessor) whose CRSet entry a published snapshot revoked at or before the credential's `iat`. A revocation, once published, stops that credential's passkeys from approving anything dated after it. | `publishedRevocationIsHonoured` | guarantee | holds |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | never reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminRotatesByRecoveryPasskey` | observation | reached |
| O1's admin is removed while the member they approved still verifies. | `anOrgAdminIsRemoved` | observation | reached |
<!-- mves:end chainCombinedFullRules -->

<!-- mves:begin chainCombinedFullRemovalRuleOnly -->
Module `chainCombinedFullRemovalRuleOnly`: 321855 reachable states and 394950 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| No verified credential the issuer did not check is approved through an approver credential (or endorsed through a predecessor) whose CRSet entry a published snapshot revoked at or before the credential's `iat`. A revocation, once published, stops that credential's passkeys from approving anything dated after it. | `publishedRevocationIsHonoured` | guarantee | holds |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | never reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminRotatesByRecoveryPasskey` | observation | reached |
| O1's admin is removed while the member they approved still verifies. | `anOrgAdminIsRemoved` | observation | reached |
<!-- mves:end chainCombinedFullRemovalRuleOnly -->

<!-- mves:begin chainCombinedFullSuccessorRule -->
Module `chainCombinedFullSuccessorRule`: 341448 reachable states and 417632 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| No verified credential the issuer did not check is approved through an approver credential (or endorsed through a predecessor) whose CRSet entry a published snapshot revoked at or before the credential's `iat`. A revocation, once published, stops that credential's passkeys from approving anything dated after it. | `publishedRevocationIsHonoured` | guarantee | holds |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | never reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminRotatesByRecoveryPasskey` | observation | reached |
| O1's admin is removed while the member they approved still verifies. | `anOrgAdminIsRemoved` | observation | reached |
<!-- mves:end chainCombinedFullSuccessorRule -->

<!-- mves:begin chainCombinedFullRulesNoWitness -->
Module `chainCombinedFullRulesNoWitness`: 341448 reachable states and 417632 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | breaks |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | breaks |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| No verified credential the issuer did not check is approved through an approver credential (or endorsed through a predecessor) whose CRSet entry a published snapshot revoked at or before the credential's `iat`. A revocation, once published, stops that credential's passkeys from approving anything dated after it. | `publishedRevocationIsHonoured` | guarantee | breaks |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | never reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminRotatesByRecoveryPasskey` | observation | reached |
| O1's admin is removed while the member they approved still verifies. | `anOrgAdminIsRemoved` | observation | reached |
<!-- mves:end chainCombinedFullRulesNoWitness -->

<!-- mves:begin chainUnverifiedApprover -->
Module `chainUnverifiedApprover`: 29768 reachable states and 34584 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | breaks |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | breaks |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | never reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminRotatesByRecoveryPasskey` | observation | reached |
| O1's admin is removed while the member they approved still verifies. | `anOrgAdminIsRemoved` | observation | reached |
<!-- mves:end chainUnverifiedApprover -->

<!-- mves:begin chainCombinedFreshUnverifiedApprover -->
Module `chainCombinedFreshUnverifiedApprover`: 28733 reachable states and 33330 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | breaks |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | never reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminRotatesByRecoveryPasskey` | observation | reached |
| O1's admin is removed while the member they approved still verifies. | `anOrgAdminIsRemoved` | observation | reached |
<!-- mves:end chainCombinedFreshUnverifiedApprover -->

<!-- mves:begin chainCombinedRemovalRuleOnly -->
Module `chainCombinedRemovalRuleOnly`: 28733 reachable states and 33330 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | breaks |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | never reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminRotatesByRecoveryPasskey` | observation | reached |
| O1's admin is removed while the member they approved still verifies. | `anOrgAdminIsRemoved` | observation | reached |
<!-- mves:end chainCombinedRemovalRuleOnly -->

<!-- mves:begin chainCombinedJunkSuccessor -->
Module `chainCombinedJunkSuccessor`: 30659 reachable states and 35670 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | breaks |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | never reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminRotatesByRecoveryPasskey` | observation | reached |
| O1's admin is removed while the member they approved still verifies. | `anOrgAdminIsRemoved` | observation | reached |
<!-- mves:end chainCombinedJunkSuccessor -->

<!-- mves:begin chainCombinedRulesInstructions -->
Module `chainCombinedRulesInstructions`: 198852 reachable states and 248557 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | holds |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | holds |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | holds |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminRotatesByRecoveryPasskey` | observation | reached |
| O1's admin is removed while the member they approved still verifies. | `anOrgAdminIsRemoved` | observation | reached |
| An instruction stays accepted after its signer's passkey is retired. | `anInstructionOutlivesItsSigner` | observation | reached |
<!-- mves:end chainCombinedRulesInstructions -->

<!-- mves:begin chainInsiderMemberJunkCounted -->
Module `chainInsiderMemberJunkCounted`: 1236439 reachable states and 1237177 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | holds |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | breaks |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | holds |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | holds |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| The insider's passkey revokes the insider's own credential. | `theInsiderRevokesTheirOwnCredential` | observation | reached |
| The insider's passkey signs a removal that shows a forged copy. | `aForgedCopyIsShown` | observation | reached |
| The insider's passkey signs the removal of a forged copy, and the real credential it copies stays in force. | `removingAForgedCopyRetiresNobody` | observation | never reached |
<!-- mves:end chainInsiderMemberJunkCounted -->

<!-- mves:begin chainInsiderMemberJunkCountedOneTick -->
Module `chainInsiderMemberJunkCountedOneTick`: 219069 reachable states and 219310 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | holds |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | breaks |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | holds |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | holds |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| The insider's passkey revokes the insider's own credential. | `theInsiderRevokesTheirOwnCredential` | observation | reached |
| The insider's passkey signs a removal that shows a forged copy. | `aForgedCopyIsShown` | observation | reached |
| The insider's passkey signs the removal of a forged copy, and the real credential it copies stays in force. | `removingAForgedCopyRetiresNobody` | observation | never reached |
<!-- mves:end chainInsiderMemberJunkCountedOneTick -->

<!-- mves:begin chainAllOneTick -->
Module `chainAllOneTick`: 1043619 reachable states and 1047214 transitions. Every property is checked in every one of these states. Its bounds are smaller than those of `chainAll`, which does not finish at these bounds: `MaxTime` is 1 instead of 2.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | holds |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | holds |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | holds |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | breaks |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | holds |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | holds |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | holds |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| An admin revokes a member of their organisation. | `anAdminRevokesAMember` | observation | reached |
| A trust anchor admin removes an organisation admin by a signed instruction. | `aTrustAnchorAdminRemovesAnOrgAdmin` | observation | reached |
| A holder revokes their own credential. | `aHolderRevokesTheirOwnCredential` | observation | reached |
| The witness logs an instruction the verifier does not accept. | `anInstructionIsRefused` | observation | reached |
| O1's admin credential is renewed. | `anAdminCredentialIsRenewed` | observation | reached |
| O1's admin credential lapses without a renewal. | `anAdminCredentialLapses` | observation | never reached |
| O1's first admin seats a second. | `aSecondAdminIsSeated` | observation | reached |
| The second admin approves a member. | `aSecondAdminApprovesAMember` | observation | reached |
| One admin of O1 removes the other. | `anAdminRemovesAnotherAdmin` | observation | reached |
| A trust anchor admin offboards O1: the premise of `offboardedOrganisationApprovesNothingNew`. | `anOrganisationIsOffboarded` | observation | reached |
| Member C's replaced passkey verifies. | `aMemberReplacesTheirPasskey` | observation | reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminReplacesALostPasskey` | observation | reached |
<!-- mves:end chainAllOneTick -->
