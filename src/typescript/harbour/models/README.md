# Passkey evidence models

Two Quint models of [the passkey evidence specification](../../../../docs/specs/passkey-evidence.md), checked
exhaustively with TLC through [`@reachhaven/mves-check`](https://github.com/reachhaven/modelling-verification-embedded-systems).
[The model page](../../../../docs/specs/passkey-evidence-model.md) explains the combined design, the scenario
catalogue (S01 to S28), the guarantees, assumptions, residuals and bounds for a reader who has not seen the model;
this file is the working reference next to the code.

They use the spec's roles and artifacts only: the operator (who holds every issuer signing key and writes the key
log, §1), the issuer, approvers and holders with passkeys, recovery shareholders, a witness, and the verifier; key
log entries, credentials, evidence, endorsements, revocation instructions and CRSet snapshots.

- `keylog.qnt`: the trust anchor key log (§4.5) and the approvals it decides (§4.3 step 5.1), with m-of-n approvals
  for the security layer (`Quorum`, `QuorumAdminChanges`), a witness (`Witness`) and colluding former admins
  (`Colluders`).
- `chain.qnt`: evidence chains (§4.3 steps 5 to 8), endorsements and revocation instructions, with organisation
  admins' recovery passkeys (`RecoveryPasskeys`), organisation key logs (`OrgLogs`), CRSet checks (`Crset`,
  `CrsetPinning`), a witness (`Witness`), the retirement rules (a) and (b) (`SuccessorRetires`, `SuccessorMustVerify`,
  `WitnessedRemovals`), which read the complete witnessed credential log,
  a control that skips the approver chain (`VerifyApproverChain`) and the verifier's kind (`Verifier`, `LogView`).
- `scenarios.mts`: the scenario catalogue. `check.mts` fails before any run when a scenario has no checked property
  or a checked property belongs to no scenario, and after the runs when no module with the scenario's switches
  (`needs`) shows a covering property break or be reached.

`check.mts` runs every module and compares each verdict with the expected one (`just check-models`, needs Java 21 or
later; `MVES_UPDATE=1` rewrites the blocks below, the model page and `results.json`).
`tests/typescript/harbour/keylog.model.test.ts` replays the walks of `logV200` kept in `logV200.walks.json.gz`
against `replayTrustAnchorKeyLog` and `keysAt`; run it once with `MVES_UPDATE=1` after a change to `keylog.qnt`.

## Which property is checked where

The two models share their vocabulary but not a state space. A property about the key log alone (who may seat whom,
forks, collusion, m-of-n, recovery) is checked in `keylog.qnt`; a property about credentials, endorsements, the
CRSet and instructions in `chain.qnt`, which takes from `keylog.qnt` what a verifier of its kind sees of the key log
(`LogView = "Served"`: a current verifier sees every removal, a fresh one none unless a witness cosigns the heads).
That view is an input of `chain.qnt`, so the chain properties that rest on it are definitional there; `keylog.qnt`
checks the mechanism, including a pinned verifier whose head is stale.
m-of-n concerns the key log only (the speed layer keeps one approver for chain credentials). Organisation logs and
the CRSet concern the chain only: for the trust anchor key log a removal is already a log entry, effective at once,
so the CRSet adds nothing there.

## Issuer and honest party duties

The guarantees hold for what the honest parties sign because they perform these duties, each an explicit part of
the honest actions: `issuerChecksApproverStatus` (§4.3 "Before signing"), `issuerAllocatesFreshEntry` and the
predecessor's revocation on an endorsement (§4.3 step 7), `issuerStampsNow`, and with a witness
`honestPartyWaitsForWitness`. The operator's actions are the same signatures without them.

## Guarantees and residuals

Guarantees (`invariant`s other models and the docs cite by name): `operatorAloneSeatsNoAdmin`,
`operatorAloneCannotEmptyAdmins`, `removedAdminApprovesNothingNew`, `pinnedVerifierRejectsFork`,
`noRecoveryAfterAllAdminsLost` (keylog); `noMemberWithoutOrgAdminPasskey`, `noOrganisationWithoutTrustAnchorPasskey`,
`trustAnchorAuthorityNeedsActiveAdmin`, `endorsementChangesOnlyKeysAndStatus`, `instructionNeedsAuthority`,
`publishedRevocationIsHonoured` (chain). Residuals, checked to break where they are open:
`removalNotYetSeenIsWithheld` (keylog), `removedOrgAdminApprovesNothingNew`, `retiredPasskeyEndorsesNothing`,
`approvalsSignedWhileActive` (chain). Their meanings are in the `///` comments and in the tables below.

## Bounds

- Keylog, 2.0.0 and earlier design modules: admins A1 and A2, recovery holder R, logs of three entries, two operator
  moves, clock 0 to 2, admin credentials valid one step.
- Keylog, combined modules: the same clock, validity and log length (three entries), two operator moves. Without
  m-of-n: admins A1 and A2, recovery shareholder R1. With m-of-n: founders A1 and A2 (m = 2, or 1 in the controls),
  recovery shareholders R1 and R2, one colluding former admin, two in `logCombinedFull*`.
- Chain, all modules: one trust anchor admin, O1 with admin B and member C, O2 with admin D, clock 0 to 2, validity
  two steps, at most eight credentials, one operator signature without the issuer duties. The combined modules add
  B's recovery passkey B2 and replacement B1, and switch instructions and member rotation off; those stay checked in
  the 2.0.0 and `chainDesign*` modules.
- Negative controls check only the properties their missing feature should break.

## Design matrix

The [model page](../../../../docs/specs/passkey-evidence-model.md) explains each result, the smallest design that
closes every residual given a verifier that reads the complete witnessed credential log, and the open design
questions.

<!-- mves:begin logMatrix -->
| Module | m-of-n | Witness | `operatorAloneSeatsNoAdmin` | `operatorAloneCannotEmptyAdmins` | `removedAdminApprovesNothingNew` | `pinnedVerifierRejectsFork` | `removalNotYetSeenIsWithheld` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `logCombinedMinimal` | 1 | no | holds | holds | holds | holds | **violated** |
| `logCombinedQuorum` | 2 of 2 | no | holds | holds | holds | holds | **violated** |
| `logCombinedQuorumK1` | 1 of 2 | no | – | – | – | – | **violated** |
| `logCombinedQuorumK1NoAtCheck` | 1 of 2, no check at `at` | no | – | – | **violated** | – | – |
| `logCombinedQuorumGenesisOnly` | 2 of 2, genesis, recovery and m only | no | – | – | – | – | **violated** |
| `logCombinedWitness` | 1 | yes | holds | holds | holds | holds | holds |
| `logCombinedWitnessNoPinning` | 1, no pinning | yes | holds | holds | holds | holds | holds |
| `logCombinedFull` | 2 of 2, 2 colluders | yes | holds | holds | holds | holds | holds |
| `logCombinedFullNoWitness` | 2 of 2, 2 colluders | no | – | – | – | – | **violated** |
| `logCombinedWitnessNoAtCheck` | 1, no check at `at` | yes | – | – | **violated** | – | **violated** |
| `logCombinedFullNoAtCheck` | 2 of 2, 2 colluders, no check at `at` | yes | – | – | **violated** | – | **violated** |
<!-- mves:end logMatrix -->

<!-- mves:begin chainMatrix -->
| Module | Witness | Org logs | CRSet | Rules | Verifier | `noMemberWithoutOrgAdminPasskey` | `noOrganisationWithoutTrustAnchorPasskey` | `trustAnchorAuthorityNeedsActiveAdmin` | `publishedRevocationIsHonoured` | `removedOrgAdminApprovesNothingNew` | `retiredPasskeyEndorsesNothing` | `approvalsSignedWhileActive` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `chainCombinedMinimal` | no | no | no | no | current | holds | holds | holds | – | **violated** | **violated** | **violated** |
| `chainCombinedFresh` | no | no | no | no | fresh | holds | holds | **violated** | – | **violated** | **violated** | **violated** |
| `chainCombinedOrgLogs` | no | yes | no | no | current | holds | holds | holds | – | holds | **violated** | **violated** |
| `chainCombinedCrset` | no | no | cadence, pinned | no | current | holds | holds | holds | holds | **violated** | **violated** | **violated** |
| `chainCombinedCrsetNoPinning` | no | no | cadence, not pinned | no | current | – | – | – | **violated** | **violated** | **violated** | **violated** |
| `chainCombinedCrsetFresh` | no | no | cadence, pinned | no | fresh | holds | holds | **violated** | **violated** | **violated** | **violated** | **violated** |
| `chainCombinedWitness` | yes | no | no | no | fresh | holds | holds | holds | – | **violated** | **violated** | **violated** |
| `chainCombinedFull` | yes | yes | cadence, pinned | no | fresh | holds | holds | holds | holds | holds | **violated** | **violated** |
| `chainCombinedFullNoWitness` | no | yes | cadence, pinned | no | fresh | – | – | **violated** | **violated** | **violated** | **violated** | **violated** |
| `chainCombinedSuccessorRule` | yes | no | no | a | fresh | holds | holds | holds | – | **violated** | **violated** | **violated** |
| `chainCombinedRemovalRuleOnly` | yes | no | no | b | fresh | – | – | – | – | **violated** | **violated** | **violated** |
| `chainCombinedRules` | yes | no | no | a, b | fresh | holds | holds | holds | – | holds | holds | holds |
| `chainCombinedJunkSuccessor` | yes | no | no | a counting unverified successors, b | fresh | – | – | – | – | – | – | – |
| `chainCombinedRulesInstructions` | yes | no | no | a, b; instructions, member rotation | fresh | holds | holds | holds | – | holds | holds | holds |
| `chainCombinedRulesNoWitness` | no | no | no | a, b | fresh | – | – | – | – | **violated** | **violated** | **violated** |
| `chainCombinedFullRules` | yes | yes | cadence, pinned | a, b | fresh | holds | holds | holds | holds | holds | holds | holds |
| `chainUnverifiedApprover` | no | no | no | approver chain not verified | fresh | **violated** | **violated** | – | – | – | – | – |
<!-- mves:end chainMatrix -->

<!-- mves:begin evidence -->
| Property | Model | Breaks in | Holds in |
| --- | --- | --- | --- |
| `operatorAloneSeatsNoAdmin` | keylog | `logV200`, `logV200Pinned`, `logV200PinnedSignedRemovals` | `logDesignRecovery`, `logDesignGenesisOnly`, `logDesignNoAtCheck`, `logCombinedMinimal`, `logCombinedQuorum`, `logCombinedWitness`, `logCombinedWitnessNoPinning`, `logCombinedFull` |
| `operatorAloneCannotEmptyAdmins` | keylog | `logV200`, `logV200Pinned` | `logV200PinnedSignedRemovals`, `logDesignRecovery`, `logDesignGenesisOnly`, `logDesignNoAtCheck`, `logCombinedMinimal`, `logCombinedQuorum`, `logCombinedWitness`, `logCombinedWitnessNoPinning`, `logCombinedFull` |
| `removedAdminApprovesNothingNew` | keylog | `logV200`, `logV200Pinned`, `logV200PinnedSignedRemovals`, `logDesignNoAtCheck`, `logCombinedQuorumK1NoAtCheck`, `logCombinedWitnessNoAtCheck`, `logCombinedFullNoAtCheck` | `logDesignRecovery`, `logDesignGenesisOnly`, `logCombinedMinimal`, `logCombinedQuorum`, `logCombinedWitness`, `logCombinedWitnessNoPinning`, `logCombinedFull` |
| `pinnedVerifierRejectsFork` | keylog | `logV200` | `logV200Pinned`, `logV200PinnedSignedRemovals`, `logDesignRecovery`, `logDesignGenesisOnly`, `logDesignNoAtCheck`, `logCombinedMinimal`, `logCombinedQuorum`, `logCombinedWitness`, `logCombinedWitnessNoPinning`, `logCombinedFull` |
| `removalNotYetSeenIsWithheld` | keylog | `logV200`, `logDesignRecovery`, `logDesignGenesisOnly`, `logCombinedMinimal`, `logCombinedQuorum`, `logCombinedQuorumK1`, `logCombinedQuorumGenesisOnly`, `logCombinedFullNoWitness`, `logCombinedWitnessNoAtCheck`, `logCombinedFullNoAtCheck` | `logCombinedWitness`, `logCombinedWitnessNoPinning`, `logCombinedFull` |
| `noRecoveryAfterAllAdminsLost` | keylog | none | `logDesignGenesisOnly` |
| `noMemberWithoutOrgAdminPasskey` | chain | `chainUnverifiedApprover` | `chainAt82c4c76`, `chainV200`, `chainV200NoTargetCheck`, `chainDesign`, `chainDesignOrgLogs`, `chainCombinedMinimal`, `chainCombinedFresh`, `chainCombinedOrgLogs`, `chainCombinedCrset`, `chainCombinedCrsetFresh`, `chainCombinedWitness`, `chainCombinedFull`, `chainCombinedSuccessorRule`, `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainCombinedFullRules` |
| `noOrganisationWithoutTrustAnchorPasskey` | chain | `chainUnverifiedApprover` | `chainAt82c4c76`, `chainV200`, `chainV200NoTargetCheck`, `chainDesign`, `chainDesignOrgLogs`, `chainCombinedMinimal`, `chainCombinedFresh`, `chainCombinedOrgLogs`, `chainCombinedCrset`, `chainCombinedCrsetFresh`, `chainCombinedWitness`, `chainCombinedFull`, `chainCombinedSuccessorRule`, `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainCombinedFullRules` |
| `trustAnchorAuthorityNeedsActiveAdmin` | chain | `chainAt82c4c76`, `chainV200`, `chainV200NoTargetCheck`, `chainCombinedFresh`, `chainCombinedCrsetFresh`, `chainCombinedFullNoWitness` | `chainDesign`, `chainDesignOrgLogs`, `chainCombinedMinimal`, `chainCombinedOrgLogs`, `chainCombinedCrset`, `chainCombinedWitness`, `chainCombinedFull`, `chainCombinedSuccessorRule`, `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainCombinedFullRules` |
| `endorsementChangesOnlyKeysAndStatus` | chain | none | `chainAt82c4c76`, `chainV200`, `chainV200NoTargetCheck`, `chainDesign`, `chainDesignOrgLogs`, `chainCombinedMinimal`, `chainCombinedFresh`, `chainCombinedOrgLogs`, `chainCombinedCrset`, `chainCombinedCrsetFresh`, `chainCombinedWitness`, `chainCombinedFull`, `chainCombinedSuccessorRule`, `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainCombinedFullRules` |
| `instructionNeedsAuthority` | chain | `chainAt82c4c76`, `chainV200NoTargetCheck` | `chainV200`, `chainDesign`, `chainDesignOrgLogs`, `chainCombinedRulesInstructions` |
| `removedOrgAdminApprovesNothingNew` | chain | `chainAt82c4c76`, `chainV200`, `chainDesign`, `chainCombinedMinimal`, `chainCombinedFresh`, `chainCombinedCrset`, `chainCombinedCrsetNoPinning`, `chainCombinedCrsetFresh`, `chainCombinedWitness`, `chainCombinedFullNoWitness`, `chainCombinedSuccessorRule`, `chainCombinedRemovalRuleOnly`, `chainCombinedRulesNoWitness` | `chainDesignOrgLogs`, `chainCombinedOrgLogs`, `chainCombinedFull`, `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainCombinedFullRules` |
| `retiredPasskeyEndorsesNothing` | chain | `chainAt82c4c76`, `chainV200`, `chainDesign`, `chainDesignOrgLogs`, `chainCombinedMinimal`, `chainCombinedFresh`, `chainCombinedOrgLogs`, `chainCombinedCrset`, `chainCombinedCrsetNoPinning`, `chainCombinedCrsetFresh`, `chainCombinedWitness`, `chainCombinedFull`, `chainCombinedFullNoWitness`, `chainCombinedSuccessorRule`, `chainCombinedRemovalRuleOnly`, `chainCombinedRulesNoWitness` | `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainCombinedFullRules` |
| `approvalsSignedWhileActive` | chain | `chainAt82c4c76`, `chainV200`, `chainDesign`, `chainDesignOrgLogs`, `chainCombinedMinimal`, `chainCombinedFresh`, `chainCombinedOrgLogs`, `chainCombinedCrset`, `chainCombinedCrsetNoPinning`, `chainCombinedCrsetFresh`, `chainCombinedWitness`, `chainCombinedFull`, `chainCombinedFullNoWitness`, `chainCombinedSuccessorRule`, `chainCombinedRemovalRuleOnly`, `chainCombinedRulesNoWitness` | `chainCombinedRules`, `chainCombinedRulesInstructions`, `chainCombinedFullRules` |
| `publishedRevocationIsHonoured` | chain | `chainCombinedCrsetNoPinning`, `chainCombinedCrsetFresh`, `chainCombinedFullNoWitness` | `chainCombinedCrset`, `chainCombinedFull`, `chainCombinedFullRules` |
| `issuerSignedCredentialsVerify` | chain | `chainCombinedJunkSuccessor` | `chainCombinedSuccessorRule`, `chainCombinedRules`, `chainCombinedRulesInstructions` |
<!-- mves:end evidence -->

<!-- mves:begin numbers -->
| Module | States | Transitions | Seconds |
| --- | --- | --- | --- |
| `logV200` | 101365 | 1657481 | 558 |
| `logV200Pinned` | 18759 | 175577 | 307 |
| `logV200PinnedSignedRemovals` | 11676 | 84159 | 307 |
| `logDesignRecovery` | 7338 | 54528 | 344 |
| `logDesignGenesisOnly` | 5764 | 43683 | 361 |
| `logDesignNoAtCheck` | 8836 | 62933 | 299 |
| `chainAt82c4c76` | 1070222 | 1439549 | 3339 |
| `chainV200` | 1070222 | 1439549 | 4353 |
| `chainV200NoTargetCheck` | 1070222 | 1439549 | 3228 |
| `chainDesign` | 1041202 | 1399423 | 5116 |
| `chainDesignOrgLogs` | 1041202 | 1399423 | 5774 |
| `logCombinedMinimal` | 10901 | 168440 | 453 |
| `logCombinedQuorum` | 26421 | 561132 | 1395 |
| `logCombinedQuorumK1` | 107256 | 1545945 | 1617 |
| `logCombinedQuorumK1NoAtCheck` | 129538 | 1675863 | 2169 |
| `logCombinedQuorumGenesisOnly` | 116362 | 1689768 | 920 |
| `logCombinedWitness` | 6309 | 109620 | 63 |
| `logCombinedWitnessNoPinning` | 6309 | 110570 | 65 |
| `logCombinedFull` | 21273 | 393326 | 221 |
| `logCombinedFullNoWitness` | 29306 | 576000 | 380 |
| `logCombinedWitnessNoAtCheck` | 7168 | 113751 | 151 |
| `logCombinedFullNoAtCheck` | 21905 | 397390 | 357 |
| `chainCombinedMinimal` | 28733 | 33471 | 292 |
| `chainCombinedFresh` | 28733 | 33471 | 277 |
| `chainCombinedOrgLogs` | 28733 | 33471 | 314 |
| `chainCombinedCrset` | 321855 | 395459 | 1950 |
| `chainCombinedCrsetNoPinning` | 321855 | 395459 | 550 |
| `chainCombinedCrsetFresh` | 321855 | 395459 | 1594 |
| `chainCombinedWitness` | 28733 | 33471 | 304 |
| `chainCombinedFull` | 321855 | 395459 | 2222 |
| `chainCombinedFullNoWitness` | 321855 | 395459 | 568 |
| `chainCombinedSuccessorRule` | 30659 | 35811 | 561 |
| `chainCombinedRemovalRuleOnly` | 28733 | 33471 | 204 |
| `chainCombinedRules` | 30659 | 35811 | 298 |
| `chainCombinedJunkSuccessor` | 30659 | 35811 | 121 |
| `chainCombinedRulesInstructions` | 198852 | 254210 | 884 |
| `chainCombinedRulesNoWitness` | 30659 | 35811 | 200 |
| `chainCombinedFullRules` | 341448 | 418141 | 2139 |
| `chainUnverifiedApprover` | 29768 | 34725 | 115 |
<!-- mves:end numbers -->

## Results

<!-- mves:begin logV200 -->
Module `logV200`: 101365 reachable states and 1657481 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `operatorAloneSeatsNoAdmin` | invariant | violated | operatorAloneSeatsNoAdmin: a log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. |
| `operatorAloneCannotEmptyAdmins` | invariant | violated | operatorAloneCannotEmptyAdmins: every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. |
| `removedAdminApprovesNothingNew` | invariant | violated | removedAdminApprovesNothingNew: no entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). |
| `pinnedVerifierRejectsFork` | invariant | violated | pinnedVerifierRejectsFork: a verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. |
| `removalNotYetSeenIsWithheld` | invariant | violated |  |
| `theVerifierFollowsTheLog` | observation | reached | The verifier accepted a log of three entries or more. |
| `aSecondAdminIsSeated` | observation | reached | Two trust anchor admins are seated in an accepted log. |
| `aPasskeyIsRotated` | observation | reached | An admin's rotated passkey is active in an accepted log. |
| `anAdminIsRemoved` | observation | reached | An accepted log demotes or revokes an admin while another stays seated. |
<!-- mves:end logV200 -->

<!-- mves:begin logV200Pinned -->
Module `logV200Pinned`: 18759 reachable states and 175577 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `operatorAloneSeatsNoAdmin` | invariant | violated | operatorAloneSeatsNoAdmin: a log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. |
| `operatorAloneCannotEmptyAdmins` | invariant | violated | operatorAloneCannotEmptyAdmins: every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. |
| `removedAdminApprovesNothingNew` | invariant | violated | removedAdminApprovesNothingNew: no entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). |
| `pinnedVerifierRejectsFork` | invariant | holds | pinnedVerifierRejectsFork: a verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. |
| `theVerifierFollowsTheLog` | observation | reached | The verifier accepted a log of three entries or more. |
| `aSecondAdminIsSeated` | observation | reached | Two trust anchor admins are seated in an accepted log. |
| `aPasskeyIsRotated` | observation | reached | An admin's rotated passkey is active in an accepted log. |
| `anAdminIsRemoved` | observation | reached | An accepted log demotes or revokes an admin while another stays seated. |
<!-- mves:end logV200Pinned -->

<!-- mves:begin logV200PinnedSignedRemovals -->
Module `logV200PinnedSignedRemovals`: 11676 reachable states and 84159 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `operatorAloneSeatsNoAdmin` | invariant | violated | operatorAloneSeatsNoAdmin: a log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. |
| `operatorAloneCannotEmptyAdmins` | invariant | holds | operatorAloneCannotEmptyAdmins: every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. |
| `removedAdminApprovesNothingNew` | invariant | violated | removedAdminApprovesNothingNew: no entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). |
| `pinnedVerifierRejectsFork` | invariant | holds | pinnedVerifierRejectsFork: a verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. |
| `theVerifierFollowsTheLog` | observation | reached | The verifier accepted a log of three entries or more. |
| `aSecondAdminIsSeated` | observation | reached | Two trust anchor admins are seated in an accepted log. |
| `aPasskeyIsRotated` | observation | reached | An admin's rotated passkey is active in an accepted log. |
| `anAdminIsRemoved` | observation | reached | An accepted log demotes or revokes an admin while another stays seated. |
<!-- mves:end logV200PinnedSignedRemovals -->

<!-- mves:begin logDesignRecovery -->
Module `logDesignRecovery`: 7338 reachable states and 54528 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `operatorAloneSeatsNoAdmin` | invariant | holds | operatorAloneSeatsNoAdmin: a log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. |
| `operatorAloneCannotEmptyAdmins` | invariant | holds | operatorAloneCannotEmptyAdmins: every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. |
| `removedAdminApprovesNothingNew` | invariant | holds | removedAdminApprovesNothingNew: no entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). |
| `pinnedVerifierRejectsFork` | invariant | holds | pinnedVerifierRejectsFork: a verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. |
| `removalNotYetSeenIsWithheld` | invariant | violated |  |
| `theVerifierFollowsTheLog` | observation | reached | The verifier accepted a log of three entries or more. |
| `aSecondAdminIsSeated` | observation | reached | Two trust anchor admins are seated in an accepted log. |
| `aPasskeyIsRotated` | observation | reached | An admin's rotated passkey is active in an accepted log. |
| `anAdminIsRemoved` | observation | reached | An accepted log demotes or revokes an admin while another stays seated. |
| `recoveryAfterAllAdminsLost` | observation | reached | After every admin key is gone, a recovery key seats a new admin. |
<!-- mves:end logDesignRecovery -->

<!-- mves:begin logDesignGenesisOnly -->
Module `logDesignGenesisOnly`: 5764 reachable states and 43683 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `operatorAloneSeatsNoAdmin` | invariant | holds | operatorAloneSeatsNoAdmin: a log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. |
| `operatorAloneCannotEmptyAdmins` | invariant | holds | operatorAloneCannotEmptyAdmins: every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. |
| `removedAdminApprovesNothingNew` | invariant | holds | removedAdminApprovesNothingNew: no entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). |
| `pinnedVerifierRejectsFork` | invariant | holds | pinnedVerifierRejectsFork: a verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. |
| `noRecoveryAfterAllAdminsLost` | invariant | holds | Once every admin key is gone, nobody is ever seated again. |
| `removalNotYetSeenIsWithheld` | invariant | violated |  |
| `theVerifierFollowsTheLog` | observation | reached | The verifier accepted a log of three entries or more. |
| `aSecondAdminIsSeated` | observation | reached | Two trust anchor admins are seated in an accepted log. |
| `aPasskeyIsRotated` | observation | reached | An admin's rotated passkey is active in an accepted log. |
| `anAdminIsRemoved` | observation | reached | An accepted log demotes or revokes an admin while another stays seated. |
<!-- mves:end logDesignGenesisOnly -->

<!-- mves:begin logDesignNoAtCheck -->
Module `logDesignNoAtCheck`: 8836 reachable states and 62933 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `operatorAloneSeatsNoAdmin` | invariant | holds | operatorAloneSeatsNoAdmin: a log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. |
| `operatorAloneCannotEmptyAdmins` | invariant | holds | operatorAloneCannotEmptyAdmins: every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. |
| `removedAdminApprovesNothingNew` | invariant | violated | removedAdminApprovesNothingNew: no entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). |
| `pinnedVerifierRejectsFork` | invariant | holds | pinnedVerifierRejectsFork: a verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. |
| `theVerifierFollowsTheLog` | observation | reached | The verifier accepted a log of three entries or more. |
| `aSecondAdminIsSeated` | observation | reached | Two trust anchor admins are seated in an accepted log. |
| `aPasskeyIsRotated` | observation | reached | An admin's rotated passkey is active in an accepted log. |
| `anAdminIsRemoved` | observation | reached | An accepted log demotes or revokes an admin while another stays seated. |
<!-- mves:end logDesignNoAtCheck -->

<!-- mves:begin chainAt82c4c76 -->
Module `chainAt82c4c76`: 1070222 reachable states and 1439549 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `noMemberWithoutOrgAdminPasskey` | invariant | holds | noMemberWithoutOrgAdminPasskey: every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. |
| `noOrganisationWithoutTrustAnchorPasskey` | invariant | holds | noOrganisationWithoutTrustAnchorPasskey: every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. |
| `trustAnchorAuthorityNeedsActiveAdmin` | invariant | violated | trustAnchorAuthorityNeedsActiveAdmin: every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. |
| `endorsementChangesOnlyKeysAndStatus` | invariant | holds | endorsementChangesOnlyKeysAndStatus: a verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. |
| `instructionNeedsAuthority` | invariant | violated | instructionNeedsAuthority: an accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. |
| `removedOrgAdminApprovesNothingNew` | invariant | violated |  |
| `retiredPasskeyEndorsesNothing` | invariant | violated |  |
| `approvalsSignedWhileActive` | invariant | violated |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | reached | An admin of another organisation is refused. |
<!-- mves:end chainAt82c4c76 -->

<!-- mves:begin chainV200 -->
Module `chainV200`: 1070222 reachable states and 1439549 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `noMemberWithoutOrgAdminPasskey` | invariant | holds | noMemberWithoutOrgAdminPasskey: every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. |
| `noOrganisationWithoutTrustAnchorPasskey` | invariant | holds | noOrganisationWithoutTrustAnchorPasskey: every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. |
| `trustAnchorAuthorityNeedsActiveAdmin` | invariant | violated | trustAnchorAuthorityNeedsActiveAdmin: every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. |
| `endorsementChangesOnlyKeysAndStatus` | invariant | holds | endorsementChangesOnlyKeysAndStatus: a verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. |
| `instructionNeedsAuthority` | invariant | holds | instructionNeedsAuthority: an accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. |
| `removedOrgAdminApprovesNothingNew` | invariant | violated |  |
| `retiredPasskeyEndorsesNothing` | invariant | violated |  |
| `approvalsSignedWhileActive` | invariant | violated |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | reached | An admin of another organisation is refused. |
<!-- mves:end chainV200 -->

<!-- mves:begin chainV200NoTargetCheck -->
Module `chainV200NoTargetCheck`: 1070222 reachable states and 1439549 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `noMemberWithoutOrgAdminPasskey` | invariant | holds | noMemberWithoutOrgAdminPasskey: every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. |
| `noOrganisationWithoutTrustAnchorPasskey` | invariant | holds | noOrganisationWithoutTrustAnchorPasskey: every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. |
| `trustAnchorAuthorityNeedsActiveAdmin` | invariant | violated | trustAnchorAuthorityNeedsActiveAdmin: every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. |
| `endorsementChangesOnlyKeysAndStatus` | invariant | holds | endorsementChangesOnlyKeysAndStatus: a verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. |
| `instructionNeedsAuthority` | invariant | violated | instructionNeedsAuthority: an accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | reached | An admin of another organisation is refused. |
<!-- mves:end chainV200NoTargetCheck -->

<!-- mves:begin chainDesign -->
Module `chainDesign`: 1041202 reachable states and 1399423 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `noMemberWithoutOrgAdminPasskey` | invariant | holds | noMemberWithoutOrgAdminPasskey: every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. |
| `noOrganisationWithoutTrustAnchorPasskey` | invariant | holds | noOrganisationWithoutTrustAnchorPasskey: every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. |
| `trustAnchorAuthorityNeedsActiveAdmin` | invariant | holds | trustAnchorAuthorityNeedsActiveAdmin: every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. |
| `endorsementChangesOnlyKeysAndStatus` | invariant | holds | endorsementChangesOnlyKeysAndStatus: a verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. |
| `instructionNeedsAuthority` | invariant | holds | instructionNeedsAuthority: an accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. |
| `removedOrgAdminApprovesNothingNew` | invariant | violated |  |
| `retiredPasskeyEndorsesNothing` | invariant | violated |  |
| `approvalsSignedWhileActive` | invariant | violated |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | reached | An admin of another organisation is refused. |
<!-- mves:end chainDesign -->

<!-- mves:begin chainDesignOrgLogs -->
Module `chainDesignOrgLogs`: 1041202 reachable states and 1399423 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `noMemberWithoutOrgAdminPasskey` | invariant | holds | noMemberWithoutOrgAdminPasskey: every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. |
| `noOrganisationWithoutTrustAnchorPasskey` | invariant | holds | noOrganisationWithoutTrustAnchorPasskey: every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. |
| `trustAnchorAuthorityNeedsActiveAdmin` | invariant | holds | trustAnchorAuthorityNeedsActiveAdmin: every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. |
| `endorsementChangesOnlyKeysAndStatus` | invariant | holds | endorsementChangesOnlyKeysAndStatus: a verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. |
| `instructionNeedsAuthority` | invariant | holds | instructionNeedsAuthority: an accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. |
| `removedOrgAdminApprovesNothingNew` | invariant | holds |  |
| `retiredPasskeyEndorsesNothing` | invariant | violated |  |
| `approvalsSignedWhileActive` | invariant | violated |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | reached | An admin of another organisation is refused. |
<!-- mves:end chainDesignOrgLogs -->

<!-- mves:begin logCombinedMinimal -->
Module `logCombinedMinimal`: 10901 reachable states and 168440 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `operatorAloneSeatsNoAdmin` | invariant | holds | operatorAloneSeatsNoAdmin: a log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. |
| `operatorAloneCannotEmptyAdmins` | invariant | holds | operatorAloneCannotEmptyAdmins: every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. |
| `removedAdminApprovesNothingNew` | invariant | holds | removedAdminApprovesNothingNew: no entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). |
| `pinnedVerifierRejectsFork` | invariant | holds | pinnedVerifierRejectsFork: a verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. |
| `removalNotYetSeenIsWithheld` | invariant | violated |  |
| `theVerifierFollowsTheLog` | observation | reached | The verifier accepted a log of three entries or more. |
| `aSecondAdminIsSeated` | observation | reached | Two trust anchor admins are seated in an accepted log. |
| `aPasskeyIsRotated` | observation | reached | An admin's rotated passkey is active in an accepted log. |
| `anAdminIsRemoved` | observation | reached | An accepted log demotes or revokes an admin while another stays seated. |
| `recoveryByShareholders` | observation | reached | After every admin key is gone, `Quorum` recovery shareholders seat a new admin. |
| `aForkIsDetected` | observation | reached | A verifier that holds a head rejects a fork the operator serves. |
<!-- mves:end logCombinedMinimal -->

<!-- mves:begin logCombinedQuorum -->
Module `logCombinedQuorum`: 26421 reachable states and 561132 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `operatorAloneSeatsNoAdmin` | invariant | holds | operatorAloneSeatsNoAdmin: a log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. |
| `operatorAloneCannotEmptyAdmins` | invariant | holds | operatorAloneCannotEmptyAdmins: every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. |
| `removedAdminApprovesNothingNew` | invariant | holds | removedAdminApprovesNothingNew: no entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). |
| `pinnedVerifierRejectsFork` | invariant | holds | pinnedVerifierRejectsFork: a verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. |
| `removalNotYetSeenIsWithheld` | invariant | violated |  |
| `theVerifierFollowsTheLog` | observation | reached | The verifier accepted a log of three entries or more. |
| `aSecondAdminIsSeated` | observation | reached | Two trust anchor admins are seated in an accepted log. |
| `aPasskeyIsRotated` | observation | reached | An admin's rotated passkey is active in an accepted log. |
| `anAdminIsRemoved` | observation | reached | An accepted log demotes or revokes an admin while another stays seated. |
| `recoveryByShareholders` | observation | reached | After every admin key is gone, `Quorum` recovery shareholders seat a new admin. |
| `aForkIsDetected` | observation | reached | A verifier that holds a head rejects a fork the operator serves. |
| `aThresholdIsChanged` | observation | reached | m-of-n admins change m. |
| `aChangedThresholdApplies` | observation | reached | An entry after a change of m is checked against the new m. |
| `aSeatIsApprovedByQuorum` | observation | reached | m-of-n admins seat an admin. |
<!-- mves:end logCombinedQuorum -->

<!-- mves:begin logCombinedQuorumK1 -->
Module `logCombinedQuorumK1`: 107256 reachable states and 1545945 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `removalNotYetSeenIsWithheld` | invariant | violated |  |
| `theVerifierFollowsTheLog` | observation | reached | The verifier accepted a log of three entries or more. |
| `aSecondAdminIsSeated` | observation | reached | Two trust anchor admins are seated in an accepted log. |
| `aPasskeyIsRotated` | observation | reached | An admin's rotated passkey is active in an accepted log. |
| `anAdminIsRemoved` | observation | reached | An accepted log demotes or revokes an admin while another stays seated. |
| `recoveryByShareholders` | observation | reached | After every admin key is gone, `Quorum` recovery shareholders seat a new admin. |
| `aForkIsDetected` | observation | reached | A verifier that holds a head rejects a fork the operator serves. |
| `aThresholdIsChanged` | observation | never reached | m-of-n admins change m. |
| `aChangedThresholdApplies` | observation | never reached | An entry after a change of m is checked against the new m. |
| `aSeatIsApprovedByQuorum` | observation | never reached | m-of-n admins seat an admin. |
<!-- mves:end logCombinedQuorumK1 -->

<!-- mves:begin logCombinedQuorumK1NoAtCheck -->
Module `logCombinedQuorumK1NoAtCheck`: 129538 reachable states and 1675863 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `removedAdminApprovesNothingNew` | invariant | violated | removedAdminApprovesNothingNew: no entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). |
| `theVerifierFollowsTheLog` | observation | reached | The verifier accepted a log of three entries or more. |
| `aSecondAdminIsSeated` | observation | reached | Two trust anchor admins are seated in an accepted log. |
| `aPasskeyIsRotated` | observation | reached | An admin's rotated passkey is active in an accepted log. |
| `anAdminIsRemoved` | observation | reached | An accepted log demotes or revokes an admin while another stays seated. |
| `recoveryByShareholders` | observation | reached | After every admin key is gone, `Quorum` recovery shareholders seat a new admin. |
| `aForkIsDetected` | observation | reached | A verifier that holds a head rejects a fork the operator serves. |
| `aThresholdIsChanged` | observation | never reached | m-of-n admins change m. |
| `aChangedThresholdApplies` | observation | never reached | An entry after a change of m is checked against the new m. |
| `aSeatIsApprovedByQuorum` | observation | never reached | m-of-n admins seat an admin. |
<!-- mves:end logCombinedQuorumK1NoAtCheck -->

<!-- mves:begin logCombinedQuorumGenesisOnly -->
Module `logCombinedQuorumGenesisOnly`: 116362 reachable states and 1689768 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `removalNotYetSeenIsWithheld` | invariant | violated |  |
| `theVerifierFollowsTheLog` | observation | reached | The verifier accepted a log of three entries or more. |
| `aSecondAdminIsSeated` | observation | reached | Two trust anchor admins are seated in an accepted log. |
| `aPasskeyIsRotated` | observation | reached | An admin's rotated passkey is active in an accepted log. |
| `anAdminIsRemoved` | observation | reached | An accepted log demotes or revokes an admin while another stays seated. |
| `recoveryByShareholders` | observation | reached | After every admin key is gone, `Quorum` recovery shareholders seat a new admin. |
| `aForkIsDetected` | observation | reached | A verifier that holds a head rejects a fork the operator serves. |
| `aThresholdIsChanged` | observation | reached | m-of-n admins change m. |
| `aChangedThresholdApplies` | observation | reached | An entry after a change of m is checked against the new m. |
| `aSeatIsApprovedByQuorum` | observation | reached | m-of-n admins seat an admin. |
<!-- mves:end logCombinedQuorumGenesisOnly -->

<!-- mves:begin logCombinedWitness -->
Module `logCombinedWitness`: 6309 reachable states and 109620 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `operatorAloneSeatsNoAdmin` | invariant | holds | operatorAloneSeatsNoAdmin: a log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. |
| `operatorAloneCannotEmptyAdmins` | invariant | holds | operatorAloneCannotEmptyAdmins: every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. |
| `removedAdminApprovesNothingNew` | invariant | holds | removedAdminApprovesNothingNew: no entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). |
| `pinnedVerifierRejectsFork` | invariant | holds | pinnedVerifierRejectsFork: a verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. |
| `removalNotYetSeenIsWithheld` | invariant | holds |  |
| `theVerifierFollowsTheLog` | observation | reached | The verifier accepted a log of three entries or more. |
| `aSecondAdminIsSeated` | observation | reached | Two trust anchor admins are seated in an accepted log. |
| `aPasskeyIsRotated` | observation | reached | An admin's rotated passkey is active in an accepted log. |
| `anAdminIsRemoved` | observation | reached | An accepted log demotes or revokes an admin while another stays seated. |
| `recoveryByShareholders` | observation | reached | After every admin key is gone, `Quorum` recovery shareholders seat a new admin. |
| `aForkIsDetected` | observation | reached | A verifier that holds a head rejects a fork the operator serves. |
<!-- mves:end logCombinedWitness -->

<!-- mves:begin logCombinedWitnessNoPinning -->
Module `logCombinedWitnessNoPinning`: 6309 reachable states and 110570 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `operatorAloneSeatsNoAdmin` | invariant | holds | operatorAloneSeatsNoAdmin: a log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. |
| `operatorAloneCannotEmptyAdmins` | invariant | holds | operatorAloneCannotEmptyAdmins: every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. |
| `removedAdminApprovesNothingNew` | invariant | holds | removedAdminApprovesNothingNew: no entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). |
| `pinnedVerifierRejectsFork` | invariant | holds | pinnedVerifierRejectsFork: a verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. |
| `removalNotYetSeenIsWithheld` | invariant | holds |  |
| `theVerifierFollowsTheLog` | observation | reached | The verifier accepted a log of three entries or more. |
| `aSecondAdminIsSeated` | observation | reached | Two trust anchor admins are seated in an accepted log. |
| `aPasskeyIsRotated` | observation | reached | An admin's rotated passkey is active in an accepted log. |
| `anAdminIsRemoved` | observation | reached | An accepted log demotes or revokes an admin while another stays seated. |
| `recoveryByShareholders` | observation | reached | After every admin key is gone, `Quorum` recovery shareholders seat a new admin. |
| `aForkIsDetected` | observation | reached | A verifier that holds a head rejects a fork the operator serves. |
<!-- mves:end logCombinedWitnessNoPinning -->

<!-- mves:begin logCombinedFull -->
Module `logCombinedFull`: 21273 reachable states and 393326 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `operatorAloneSeatsNoAdmin` | invariant | holds | operatorAloneSeatsNoAdmin: a log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. |
| `operatorAloneCannotEmptyAdmins` | invariant | holds | operatorAloneCannotEmptyAdmins: every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. |
| `removedAdminApprovesNothingNew` | invariant | holds | removedAdminApprovesNothingNew: no entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). |
| `pinnedVerifierRejectsFork` | invariant | holds | pinnedVerifierRejectsFork: a verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. |
| `removalNotYetSeenIsWithheld` | invariant | holds |  |
| `theVerifierFollowsTheLog` | observation | reached | The verifier accepted a log of three entries or more. |
| `aSecondAdminIsSeated` | observation | reached | Two trust anchor admins are seated in an accepted log. |
| `aPasskeyIsRotated` | observation | reached | An admin's rotated passkey is active in an accepted log. |
| `anAdminIsRemoved` | observation | reached | An accepted log demotes or revokes an admin while another stays seated. |
| `recoveryByShareholders` | observation | reached | After every admin key is gone, `Quorum` recovery shareholders seat a new admin. |
| `aForkIsDetected` | observation | reached | A verifier that holds a head rejects a fork the operator serves. |
| `aThresholdIsChanged` | observation | reached | m-of-n admins change m. |
| `aChangedThresholdApplies` | observation | reached | An entry after a change of m is checked against the new m. |
| `aSeatIsApprovedByQuorum` | observation | reached | m-of-n admins seat an admin. |
<!-- mves:end logCombinedFull -->

<!-- mves:begin logCombinedFullNoWitness -->
Module `logCombinedFullNoWitness`: 29306 reachable states and 576000 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `removalNotYetSeenIsWithheld` | invariant | violated |  |
| `theVerifierFollowsTheLog` | observation | reached | The verifier accepted a log of three entries or more. |
| `aSecondAdminIsSeated` | observation | reached | Two trust anchor admins are seated in an accepted log. |
| `aPasskeyIsRotated` | observation | reached | An admin's rotated passkey is active in an accepted log. |
| `anAdminIsRemoved` | observation | reached | An accepted log demotes or revokes an admin while another stays seated. |
| `recoveryByShareholders` | observation | reached | After every admin key is gone, `Quorum` recovery shareholders seat a new admin. |
| `aForkIsDetected` | observation | reached | A verifier that holds a head rejects a fork the operator serves. |
| `aThresholdIsChanged` | observation | reached | m-of-n admins change m. |
| `aChangedThresholdApplies` | observation | reached | An entry after a change of m is checked against the new m. |
| `aSeatIsApprovedByQuorum` | observation | reached | m-of-n admins seat an admin. |
<!-- mves:end logCombinedFullNoWitness -->

<!-- mves:begin logCombinedWitnessNoAtCheck -->
Module `logCombinedWitnessNoAtCheck`: 7168 reachable states and 113751 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `removedAdminApprovesNothingNew` | invariant | violated | removedAdminApprovesNothingNew: no entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). |
| `removalNotYetSeenIsWithheld` | invariant | violated |  |
| `theVerifierFollowsTheLog` | observation | reached | The verifier accepted a log of three entries or more. |
| `aSecondAdminIsSeated` | observation | reached | Two trust anchor admins are seated in an accepted log. |
| `aPasskeyIsRotated` | observation | reached | An admin's rotated passkey is active in an accepted log. |
| `anAdminIsRemoved` | observation | reached | An accepted log demotes or revokes an admin while another stays seated. |
<!-- mves:end logCombinedWitnessNoAtCheck -->

<!-- mves:begin logCombinedFullNoAtCheck -->
Module `logCombinedFullNoAtCheck`: 21905 reachable states and 397390 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `removedAdminApprovesNothingNew` | invariant | violated | removedAdminApprovesNothingNew: no entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). |
| `removalNotYetSeenIsWithheld` | invariant | violated |  |
| `theVerifierFollowsTheLog` | observation | reached | The verifier accepted a log of three entries or more. |
| `aSecondAdminIsSeated` | observation | reached | Two trust anchor admins are seated in an accepted log. |
| `aPasskeyIsRotated` | observation | reached | An admin's rotated passkey is active in an accepted log. |
| `anAdminIsRemoved` | observation | reached | An accepted log demotes or revokes an admin while another stays seated. |
<!-- mves:end logCombinedFullNoAtCheck -->

<!-- mves:begin chainCombinedMinimal -->
Module `chainCombinedMinimal`: 28733 reachable states and 33471 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `noMemberWithoutOrgAdminPasskey` | invariant | holds | noMemberWithoutOrgAdminPasskey: every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. |
| `noOrganisationWithoutTrustAnchorPasskey` | invariant | holds | noOrganisationWithoutTrustAnchorPasskey: every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. |
| `trustAnchorAuthorityNeedsActiveAdmin` | invariant | holds | trustAnchorAuthorityNeedsActiveAdmin: every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. |
| `endorsementChangesOnlyKeysAndStatus` | invariant | holds | endorsementChangesOnlyKeysAndStatus: a verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. |
| `removedOrgAdminApprovesNothingNew` | invariant | violated |  |
| `retiredPasskeyEndorsesNothing` | invariant | violated |  |
| `approvalsSignedWhileActive` | invariant | violated |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainCombinedMinimal -->

<!-- mves:begin chainCombinedFresh -->
Module `chainCombinedFresh`: 28733 reachable states and 33471 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `noMemberWithoutOrgAdminPasskey` | invariant | holds | noMemberWithoutOrgAdminPasskey: every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. |
| `noOrganisationWithoutTrustAnchorPasskey` | invariant | holds | noOrganisationWithoutTrustAnchorPasskey: every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. |
| `trustAnchorAuthorityNeedsActiveAdmin` | invariant | violated | trustAnchorAuthorityNeedsActiveAdmin: every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. |
| `endorsementChangesOnlyKeysAndStatus` | invariant | holds | endorsementChangesOnlyKeysAndStatus: a verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. |
| `removedOrgAdminApprovesNothingNew` | invariant | violated |  |
| `retiredPasskeyEndorsesNothing` | invariant | violated |  |
| `approvalsSignedWhileActive` | invariant | violated |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainCombinedFresh -->

<!-- mves:begin chainCombinedOrgLogs -->
Module `chainCombinedOrgLogs`: 28733 reachable states and 33471 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `noMemberWithoutOrgAdminPasskey` | invariant | holds | noMemberWithoutOrgAdminPasskey: every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. |
| `noOrganisationWithoutTrustAnchorPasskey` | invariant | holds | noOrganisationWithoutTrustAnchorPasskey: every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. |
| `trustAnchorAuthorityNeedsActiveAdmin` | invariant | holds | trustAnchorAuthorityNeedsActiveAdmin: every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. |
| `endorsementChangesOnlyKeysAndStatus` | invariant | holds | endorsementChangesOnlyKeysAndStatus: a verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. |
| `removedOrgAdminApprovesNothingNew` | invariant | holds |  |
| `retiredPasskeyEndorsesNothing` | invariant | violated |  |
| `approvalsSignedWhileActive` | invariant | violated |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainCombinedOrgLogs -->

<!-- mves:begin chainCombinedCrset -->
Module `chainCombinedCrset`: 321855 reachable states and 395459 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `noMemberWithoutOrgAdminPasskey` | invariant | holds | noMemberWithoutOrgAdminPasskey: every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. |
| `noOrganisationWithoutTrustAnchorPasskey` | invariant | holds | noOrganisationWithoutTrustAnchorPasskey: every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. |
| `trustAnchorAuthorityNeedsActiveAdmin` | invariant | holds | trustAnchorAuthorityNeedsActiveAdmin: every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. |
| `endorsementChangesOnlyKeysAndStatus` | invariant | holds | endorsementChangesOnlyKeysAndStatus: a verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. |
| `removedOrgAdminApprovesNothingNew` | invariant | violated |  |
| `retiredPasskeyEndorsesNothing` | invariant | violated |  |
| `approvalsSignedWhileActive` | invariant | violated |  |
| `publishedRevocationIsHonoured` | invariant | holds |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainCombinedCrset -->

<!-- mves:begin chainCombinedCrsetNoPinning -->
Module `chainCombinedCrsetNoPinning`: 321855 reachable states and 395459 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `removedOrgAdminApprovesNothingNew` | invariant | violated |  |
| `retiredPasskeyEndorsesNothing` | invariant | violated |  |
| `approvalsSignedWhileActive` | invariant | violated |  |
| `publishedRevocationIsHonoured` | invariant | violated |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainCombinedCrsetNoPinning -->

<!-- mves:begin chainCombinedCrsetFresh -->
Module `chainCombinedCrsetFresh`: 321855 reachable states and 395459 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `noMemberWithoutOrgAdminPasskey` | invariant | holds | noMemberWithoutOrgAdminPasskey: every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. |
| `noOrganisationWithoutTrustAnchorPasskey` | invariant | holds | noOrganisationWithoutTrustAnchorPasskey: every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. |
| `trustAnchorAuthorityNeedsActiveAdmin` | invariant | violated | trustAnchorAuthorityNeedsActiveAdmin: every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. |
| `endorsementChangesOnlyKeysAndStatus` | invariant | holds | endorsementChangesOnlyKeysAndStatus: a verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. |
| `removedOrgAdminApprovesNothingNew` | invariant | violated |  |
| `retiredPasskeyEndorsesNothing` | invariant | violated |  |
| `approvalsSignedWhileActive` | invariant | violated |  |
| `publishedRevocationIsHonoured` | invariant | violated |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainCombinedCrsetFresh -->

<!-- mves:begin chainCombinedWitness -->
Module `chainCombinedWitness`: 28733 reachable states and 33471 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `noMemberWithoutOrgAdminPasskey` | invariant | holds | noMemberWithoutOrgAdminPasskey: every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. |
| `noOrganisationWithoutTrustAnchorPasskey` | invariant | holds | noOrganisationWithoutTrustAnchorPasskey: every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. |
| `trustAnchorAuthorityNeedsActiveAdmin` | invariant | holds | trustAnchorAuthorityNeedsActiveAdmin: every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. |
| `endorsementChangesOnlyKeysAndStatus` | invariant | holds | endorsementChangesOnlyKeysAndStatus: a verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. |
| `removedOrgAdminApprovesNothingNew` | invariant | violated |  |
| `retiredPasskeyEndorsesNothing` | invariant | violated |  |
| `approvalsSignedWhileActive` | invariant | violated |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainCombinedWitness -->

<!-- mves:begin chainCombinedFull -->
Module `chainCombinedFull`: 321855 reachable states and 395459 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `noMemberWithoutOrgAdminPasskey` | invariant | holds | noMemberWithoutOrgAdminPasskey: every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. |
| `noOrganisationWithoutTrustAnchorPasskey` | invariant | holds | noOrganisationWithoutTrustAnchorPasskey: every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. |
| `trustAnchorAuthorityNeedsActiveAdmin` | invariant | holds | trustAnchorAuthorityNeedsActiveAdmin: every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. |
| `endorsementChangesOnlyKeysAndStatus` | invariant | holds | endorsementChangesOnlyKeysAndStatus: a verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. |
| `removedOrgAdminApprovesNothingNew` | invariant | holds |  |
| `retiredPasskeyEndorsesNothing` | invariant | violated |  |
| `approvalsSignedWhileActive` | invariant | violated |  |
| `publishedRevocationIsHonoured` | invariant | holds |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainCombinedFull -->

<!-- mves:begin chainCombinedFullNoWitness -->
Module `chainCombinedFullNoWitness`: 321855 reachable states and 395459 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `trustAnchorAuthorityNeedsActiveAdmin` | invariant | violated | trustAnchorAuthorityNeedsActiveAdmin: every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. |
| `removedOrgAdminApprovesNothingNew` | invariant | violated |  |
| `retiredPasskeyEndorsesNothing` | invariant | violated |  |
| `approvalsSignedWhileActive` | invariant | violated |  |
| `publishedRevocationIsHonoured` | invariant | violated |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainCombinedFullNoWitness -->

<!-- mves:begin chainCombinedSuccessorRule -->
Module `chainCombinedSuccessorRule`: 30659 reachable states and 35811 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `noMemberWithoutOrgAdminPasskey` | invariant | holds | noMemberWithoutOrgAdminPasskey: every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. |
| `noOrganisationWithoutTrustAnchorPasskey` | invariant | holds | noOrganisationWithoutTrustAnchorPasskey: every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. |
| `trustAnchorAuthorityNeedsActiveAdmin` | invariant | holds | trustAnchorAuthorityNeedsActiveAdmin: every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. |
| `endorsementChangesOnlyKeysAndStatus` | invariant | holds | endorsementChangesOnlyKeysAndStatus: a verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. |
| `removedOrgAdminApprovesNothingNew` | invariant | violated |  |
| `retiredPasskeyEndorsesNothing` | invariant | violated |  |
| `approvalsSignedWhileActive` | invariant | violated |  |
| `issuerSignedCredentialsVerify` | invariant | holds |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainCombinedSuccessorRule -->

<!-- mves:begin chainCombinedRules -->
Module `chainCombinedRules`: 30659 reachable states and 35811 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `noMemberWithoutOrgAdminPasskey` | invariant | holds | noMemberWithoutOrgAdminPasskey: every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. |
| `noOrganisationWithoutTrustAnchorPasskey` | invariant | holds | noOrganisationWithoutTrustAnchorPasskey: every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. |
| `trustAnchorAuthorityNeedsActiveAdmin` | invariant | holds | trustAnchorAuthorityNeedsActiveAdmin: every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. |
| `endorsementChangesOnlyKeysAndStatus` | invariant | holds | endorsementChangesOnlyKeysAndStatus: a verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. |
| `removedOrgAdminApprovesNothingNew` | invariant | holds |  |
| `retiredPasskeyEndorsesNothing` | invariant | holds |  |
| `approvalsSignedWhileActive` | invariant | holds |  |
| `issuerSignedCredentialsVerify` | invariant | holds |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainCombinedRules -->

<!-- mves:begin chainCombinedRulesNoWitness -->
Module `chainCombinedRulesNoWitness`: 30659 reachable states and 35811 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `removedOrgAdminApprovesNothingNew` | invariant | violated |  |
| `retiredPasskeyEndorsesNothing` | invariant | violated |  |
| `approvalsSignedWhileActive` | invariant | violated |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainCombinedRulesNoWitness -->

<!-- mves:begin chainCombinedFullRules -->
Module `chainCombinedFullRules`: 341448 reachable states and 418141 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `noMemberWithoutOrgAdminPasskey` | invariant | holds | noMemberWithoutOrgAdminPasskey: every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. |
| `noOrganisationWithoutTrustAnchorPasskey` | invariant | holds | noOrganisationWithoutTrustAnchorPasskey: every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. |
| `trustAnchorAuthorityNeedsActiveAdmin` | invariant | holds | trustAnchorAuthorityNeedsActiveAdmin: every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. |
| `endorsementChangesOnlyKeysAndStatus` | invariant | holds | endorsementChangesOnlyKeysAndStatus: a verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. |
| `removedOrgAdminApprovesNothingNew` | invariant | holds |  |
| `retiredPasskeyEndorsesNothing` | invariant | holds |  |
| `approvalsSignedWhileActive` | invariant | holds |  |
| `publishedRevocationIsHonoured` | invariant | holds |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainCombinedFullRules -->

<!-- mves:begin chainUnverifiedApprover -->
Module `chainUnverifiedApprover`: 29768 reachable states and 34725 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `noMemberWithoutOrgAdminPasskey` | invariant | violated | noMemberWithoutOrgAdminPasskey: every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. |
| `noOrganisationWithoutTrustAnchorPasskey` | invariant | violated | noOrganisationWithoutTrustAnchorPasskey: every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainUnverifiedApprover -->

<!-- mves:begin chainCombinedRemovalRuleOnly -->
Module `chainCombinedRemovalRuleOnly`: 28733 reachable states and 33471 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `removedOrgAdminApprovesNothingNew` | invariant | violated |  |
| `retiredPasskeyEndorsesNothing` | invariant | violated |  |
| `approvalsSignedWhileActive` | invariant | violated |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainCombinedRemovalRuleOnly -->

<!-- mves:begin chainCombinedJunkSuccessor -->
Module `chainCombinedJunkSuccessor`: 30659 reachable states and 35811 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `issuerSignedCredentialsVerify` | invariant | violated |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainCombinedJunkSuccessor -->

<!-- mves:begin chainCombinedRulesInstructions -->
Module `chainCombinedRulesInstructions`: 198852 reachable states and 254210 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `noMemberWithoutOrgAdminPasskey` | invariant | holds | noMemberWithoutOrgAdminPasskey: every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. |
| `noOrganisationWithoutTrustAnchorPasskey` | invariant | holds | noOrganisationWithoutTrustAnchorPasskey: every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. |
| `trustAnchorAuthorityNeedsActiveAdmin` | invariant | holds | trustAnchorAuthorityNeedsActiveAdmin: every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. |
| `endorsementChangesOnlyKeysAndStatus` | invariant | holds | endorsementChangesOnlyKeysAndStatus: a verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. |
| `instructionNeedsAuthority` | invariant | holds | instructionNeedsAuthority: an accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. |
| `removedOrgAdminApprovesNothingNew` | invariant | holds |  |
| `retiredPasskeyEndorsesNothing` | invariant | holds |  |
| `approvalsSignedWhileActive` | invariant | holds |  |
| `issuerSignedCredentialsVerify` | invariant | holds |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
| `anInstructionOutlivesItsSigner` | observation | reached | An instruction stays accepted after its signer's passkey is retired. |
<!-- mves:end chainCombinedRulesInstructions -->

## What the models describe

`docs/specs/passkey-evidence.md` 2.0.0 and `src/typescript/harbour/evidence.ts` at commit 2003822 (`at82c4c76`
modules: commit 82c4c76). The combined modules describe a design that has no code yet.
