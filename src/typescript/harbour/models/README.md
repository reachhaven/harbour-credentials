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
  `CrsetPinning`, `PublishOnRevoke`), a witness (`Witness`) and the verifier's kind (`Verifier`, `LogView`).
- `scenarios.mts`: the scenario catalogue. `check.mts` fails before any run when a scenario has no checked property
  or a checked property belongs to no scenario.

`check.mts` runs every module and compares each verdict with the expected one (`just check-models`, needs Java 21 or
later; `MVES_UPDATE=1` rewrites the blocks below, the model page and `results.json`).
`tests/typescript/harbour/keylog.model.test.ts` replays the walks of `logV200` kept in `logV200.walks.json.gz`
against `replayTrustAnchorKeyLog` and `keysAt`; run it once with `MVES_UPDATE=1` after a change to `keylog.qnt`.

## Which property is checked where

The two models share their vocabulary but not a state space. A property about the key log alone (who may seat whom,
forks, collusion, m-of-n, recovery) is checked in `keylog.qnt`; a property about credentials, endorsements, the
CRSet and instructions in `chain.qnt`, which takes from `keylog.qnt` what a verifier of its kind sees of the key log
(`LogView = "Served"`: a pinned verifier sees every removal, a fresh one none unless a witness cosigns the heads).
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

Combined keylog modules: admins A1, A2, recovery shareholder R1, logs of three entries, two operator moves
(`logCombinedMinimal`, `logCombinedWitness`); with m-of-n, founders A1 to A3, shareholders R1 and R2, logs of **two**
entries (three did not finish), two operator moves (`logCombinedQuorum`, `logCombinedFull`) or one (controls); clock
0 to 2, admin credentials valid one step, one colluding former admin (two in `logCombinedFull*`). Combined chain
modules: one trust anchor admin, O1 with admin B (B0, recovery passkey B2, replacement B1) and member C, O2 with
admin D, clock 0 to 2, validity two steps, at most eight credentials, one operator signature without the issuer
duties, instructions and member rotation switched off (checked in the earlier modules). Negative controls check only
the properties their missing feature should break. The 2.0.0 and earlier modules keep their bounds: A1, A2, recovery
holder R and logs of three entries (keylog); at most eight credentials and no recovery passkey (chain). The
earlier keylog modules reach the same states with the same verdicts as in the previous round; the transition counts TLC reports differ
(`logAt82c4c76`: 2059492 before, 1640816 now), since TLC counts generated successors and the extended actions
generate them differently. The 2.0.0 and earlier chain modules reach more states than before (744794 instead of
701159 for `chainAt82c4c76`): the operator may now also have a removed admin's passkey endorse its own passkey into
that admin's credential. Their verdicts are unchanged.

## Design matrix

The witness and a CRSet published with every rotation and removal close every guarantee and residual within the
bounds (`logCombinedWitness`, `chainCombinedWitnessCrsetOnRevoke`). With a CRSet published on a cadence,
`retiredPasskeyEndorsesNothing` and `approvalsSignedWhileActive` stay open even in `chainCombinedFull` (S14). The
model page explains each result.

<!-- mves:begin logMatrix -->
| Module | m-of-n | Witness | `operatorAloneSeatsNoAdmin` | `operatorAloneCannotEmptyAdmins` | `removedAdminApprovesNothingNew` | `pinnedVerifierRejectsFork` | `removalNotYetSeenIsWithheld` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `logCombinedMinimal` | 1 | no | holds | holds | holds | holds | **violated** |
| `logCombinedQuorum` | 2 of 3 | no | holds | holds | holds | holds | holds |
| `logCombinedQuorumK1` | 1 of 3 | no | – | – | – | – | **violated** |
| `logCombinedQuorumGenesisOnly` | 2 of 3, genesis, recovery and m only | no | – | – | – | – | **violated** |
| `logCombinedWitness` | 1 | yes | holds | holds | holds | holds | holds |
| `logCombinedFull` | 2 of 3, 2 colluders | yes | holds | holds | holds | holds | holds |
| `logCombinedFullNoWitness` | 2 of 3, 2 colluders | no | – | – | – | – | **violated** |
<!-- mves:end logMatrix -->

<!-- mves:begin chainMatrix -->
| Module | Witness | Org logs | CRSet | Verifier | `trustAnchorAuthorityNeedsActiveAdmin` | `publishedRevocationIsHonoured` | `removedOrgAdminApprovesNothingNew` | `retiredPasskeyEndorsesNothing` | `approvalsSignedWhileActive` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `chainCombinedMinimal` | no | no | no | pinned | holds | – | **violated** | **violated** | **violated** |
| `chainCombinedFresh` | no | no | no | fresh | **violated** | – | **violated** | **violated** | **violated** |
| `chainCombinedOrgLogs` | no | yes | no | pinned | holds | – | holds | **violated** | **violated** |
| `chainCombinedCrset` | no | no | cadence, pinned | pinned | holds | holds | **violated** | **violated** | **violated** |
| `chainCombinedCrsetNoPinning` | no | no | cadence, not pinned | pinned | – | **violated** | **violated** | **violated** | **violated** |
| `chainCombinedCrsetFresh` | no | no | cadence, pinned | fresh | **violated** | **violated** | **violated** | **violated** | **violated** |
| `chainCombinedWitness` | yes | no | no | fresh | holds | – | **violated** | **violated** | **violated** |
| `chainCombinedFull` | yes | yes | cadence, pinned | fresh | holds | holds | holds | **violated** | **violated** |
| `chainCombinedFullNoWitness` | no | yes | cadence, pinned | fresh | **violated** | **violated** | **violated** | **violated** | **violated** |
| `chainCombinedFullPublishOnRevoke` | yes | yes | on revoke, pinned | fresh | holds | holds | holds | holds | holds |
| `chainCombinedWitnessCrsetOnRevoke` | yes | no | on revoke, pinned | fresh | holds | holds | holds | holds | holds |
| `chainCombinedCrsetOnRevokeNoWitness` | no | no | on revoke, pinned | pinned | – | – | – | **violated** | **violated** |
<!-- mves:end chainMatrix -->

<!-- mves:begin numbers -->
| Module | States | Transitions | Seconds |
| --- | --- | --- | --- |
| `logAt82c4c76` | 100735 | 1640816 | 718 |
| `logV200` | 100735 | 1640816 | 683 |
| `logV200Pinned` | 18525 | 172039 | 439 |
| `logV200PinnedSignedRemovals` | 11601 | 84246 | 444 |
| `logDesignRecovery` | 7167 | 53786 | 485 |
| `logDesignGenesisOnly` | 5593 | 42941 | 521 |
| `logDesignNoAtCheck` | 8653 | 62045 | 430 |
| `chainAt82c4c76` | 744794 | 1260757 | 2284 |
| `chainV200` | 744794 | 1260757 | 2983 |
| `chainV200NoTargetCheck` | 744794 | 1260757 | 2229 |
| `chainDesign` | 744794 | 1260757 | 3544 |
| `chainDesignOrgLogs` | 744794 | 1260757 | 4023 |
| `logCombinedMinimal` | 10640 | 165714 | 571 |
| `logCombinedQuorum` | 1533 | 33077 | 88 |
| `logCombinedQuorumK1` | 2415 | 51887 | 156 |
| `logCombinedQuorumGenesisOnly` | 2523 | 54284 | 148 |
| `logCombinedWitness` | 6228 | 108126 | 86 |
| `logCombinedFull` | 1533 | 23519 | 88 |
| `logCombinedFullNoWitness` | 1551 | 33104 | 139 |
| `chainCombinedMinimal` | 24616 | 32039 | 534 |
| `chainCombinedFresh` | 24616 | 32039 | 540 |
| `chainCombinedOrgLogs` | 24616 | 32039 | 528 |
| `chainCombinedCrset` | 267640 | 358645 | 1922 |
| `chainCombinedCrsetNoPinning` | 267640 | 358645 | 610 |
| `chainCombinedCrsetFresh` | 267640 | 358645 | 1705 |
| `chainCombinedWitness` | 24616 | 32039 | 558 |
| `chainCombinedFull` | 267640 | 358645 | 1919 |
| `chainCombinedFullNoWitness` | 267640 | 358645 | 468 |
| `chainCombinedFullPublishOnRevoke` | 2455 | 2744 | 29 |
| `chainCombinedWitnessCrsetOnRevoke` | 2455 | 2744 | 32 |
| `chainCombinedCrsetOnRevokeNoWitness` | 2455 | 2744 | 71 |
<!-- mves:end numbers -->

## Results

<!-- mves:begin logAt82c4c76 -->
Module `logAt82c4c76`: 100735 reachable states and 1640816 transitions, all explored.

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
<!-- mves:end logAt82c4c76 -->

<!-- mves:begin logV200 -->
Module `logV200`: 100735 reachable states and 1640816 transitions, all explored.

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
Module `logV200Pinned`: 18525 reachable states and 172039 transitions, all explored.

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
Module `logV200PinnedSignedRemovals`: 11601 reachable states and 84246 transitions, all explored.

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
Module `logDesignRecovery`: 7167 reachable states and 53786 transitions, all explored.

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
Module `logDesignGenesisOnly`: 5593 reachable states and 42941 transitions, all explored.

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
Module `logDesignNoAtCheck`: 8653 reachable states and 62045 transitions, all explored.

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

<!-- mves:begin logCombinedMinimal -->
Module `logCombinedMinimal`: 10640 reachable states and 165714 transitions, all explored.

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
Module `logCombinedQuorum`: 1533 reachable states and 33077 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `operatorAloneSeatsNoAdmin` | invariant | holds | operatorAloneSeatsNoAdmin: a log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. |
| `operatorAloneCannotEmptyAdmins` | invariant | holds | operatorAloneCannotEmptyAdmins: every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. |
| `removedAdminApprovesNothingNew` | invariant | holds | removedAdminApprovesNothingNew: no entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). |
| `pinnedVerifierRejectsFork` | invariant | holds | pinnedVerifierRejectsFork: a verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. |
| `removalNotYetSeenIsWithheld` | invariant | holds |  |
| `theVerifierFollowsTheLog` | observation | never reached | The verifier accepted a log of three entries or more. |
| `aSecondAdminIsSeated` | observation | reached | Two trust anchor admins are seated in an accepted log. |
| `aPasskeyIsRotated` | observation | reached | An admin's rotated passkey is active in an accepted log. |
| `anAdminIsRemoved` | observation | reached | An accepted log demotes or revokes an admin while another stays seated. |
| `recoveryByShareholders` | observation | reached | After every admin key is gone, `Quorum` recovery shareholders seat a new admin. |
| `aForkIsDetected` | observation | reached | A verifier that holds a head rejects a fork the operator serves. |
| `aThresholdIsChanged` | observation | reached | m-of-n admins change m. |
<!-- mves:end logCombinedQuorum -->

<!-- mves:begin logCombinedQuorumK1 -->
Module `logCombinedQuorumK1`: 2415 reachable states and 51887 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `removalNotYetSeenIsWithheld` | invariant | violated |  |
| `theVerifierFollowsTheLog` | observation | never reached | The verifier accepted a log of three entries or more. |
| `aSecondAdminIsSeated` | observation | reached | Two trust anchor admins are seated in an accepted log. |
| `aPasskeyIsRotated` | observation | reached | An admin's rotated passkey is active in an accepted log. |
| `anAdminIsRemoved` | observation | reached | An accepted log demotes or revokes an admin while another stays seated. |
| `recoveryByShareholders` | observation | reached | After every admin key is gone, `Quorum` recovery shareholders seat a new admin. |
| `aForkIsDetected` | observation | reached | A verifier that holds a head rejects a fork the operator serves. |
<!-- mves:end logCombinedQuorumK1 -->

<!-- mves:begin logCombinedQuorumGenesisOnly -->
Module `logCombinedQuorumGenesisOnly`: 2523 reachable states and 54284 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `removalNotYetSeenIsWithheld` | invariant | violated |  |
| `theVerifierFollowsTheLog` | observation | never reached | The verifier accepted a log of three entries or more. |
| `aSecondAdminIsSeated` | observation | reached | Two trust anchor admins are seated in an accepted log. |
| `aPasskeyIsRotated` | observation | reached | An admin's rotated passkey is active in an accepted log. |
| `anAdminIsRemoved` | observation | reached | An accepted log demotes or revokes an admin while another stays seated. |
| `recoveryByShareholders` | observation | reached | After every admin key is gone, `Quorum` recovery shareholders seat a new admin. |
| `aForkIsDetected` | observation | reached | A verifier that holds a head rejects a fork the operator serves. |
| `aThresholdIsChanged` | observation | reached | m-of-n admins change m. |
<!-- mves:end logCombinedQuorumGenesisOnly -->

<!-- mves:begin logCombinedWitness -->
Module `logCombinedWitness`: 6228 reachable states and 108126 transitions, all explored.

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

<!-- mves:begin logCombinedFull -->
Module `logCombinedFull`: 1533 reachable states and 23519 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `operatorAloneSeatsNoAdmin` | invariant | holds | operatorAloneSeatsNoAdmin: a log a verifier accepts holds no entry approved by the operator's own passkey or self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a passkey assertion by someone else. |
| `operatorAloneCannotEmptyAdmins` | invariant | holds | operatorAloneCannotEmptyAdmins: every `passkey_revoked` entry in a log a verifier accepts was made by an honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and reopen a bootstrap. |
| `removedAdminApprovesNothingNew` | invariant | holds | removedAdminApprovesNothingNew: no entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). |
| `pinnedVerifierRejectsFork` | invariant | holds | pinnedVerifierRejectsFork: a verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. |
| `removalNotYetSeenIsWithheld` | invariant | holds |  |
| `theVerifierFollowsTheLog` | observation | never reached | The verifier accepted a log of three entries or more. |
| `aSecondAdminIsSeated` | observation | reached | Two trust anchor admins are seated in an accepted log. |
| `aPasskeyIsRotated` | observation | reached | An admin's rotated passkey is active in an accepted log. |
| `anAdminIsRemoved` | observation | reached | An accepted log demotes or revokes an admin while another stays seated. |
| `recoveryByShareholders` | observation | reached | After every admin key is gone, `Quorum` recovery shareholders seat a new admin. |
| `aForkIsDetected` | observation | reached | A verifier that holds a head rejects a fork the operator serves. |
| `aThresholdIsChanged` | observation | reached | m-of-n admins change m. |
<!-- mves:end logCombinedFull -->

<!-- mves:begin logCombinedFullNoWitness -->
Module `logCombinedFullNoWitness`: 1551 reachable states and 33104 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `removalNotYetSeenIsWithheld` | invariant | violated |  |
| `theVerifierFollowsTheLog` | observation | never reached | The verifier accepted a log of three entries or more. |
| `aSecondAdminIsSeated` | observation | reached | Two trust anchor admins are seated in an accepted log. |
| `aPasskeyIsRotated` | observation | reached | An admin's rotated passkey is active in an accepted log. |
| `anAdminIsRemoved` | observation | reached | An accepted log demotes or revokes an admin while another stays seated. |
| `recoveryByShareholders` | observation | reached | After every admin key is gone, `Quorum` recovery shareholders seat a new admin. |
| `aForkIsDetected` | observation | reached | A verifier that holds a head rejects a fork the operator serves. |
| `aThresholdIsChanged` | observation | reached | m-of-n admins change m. |
<!-- mves:end logCombinedFullNoWitness -->

<!-- mves:begin chainAt82c4c76 -->
Module `chainAt82c4c76`: 744794 reachable states and 1260757 transitions, all explored.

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
Module `chainV200`: 744794 reachable states and 1260757 transitions, all explored.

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
Module `chainV200NoTargetCheck`: 744794 reachable states and 1260757 transitions, all explored.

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
Module `chainDesign`: 744794 reachable states and 1260757 transitions, all explored.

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
Module `chainDesignOrgLogs`: 744794 reachable states and 1260757 transitions, all explored.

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

<!-- mves:begin chainCombinedMinimal -->
Module `chainCombinedMinimal`: 24616 reachable states and 32039 transitions, all explored.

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
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainCombinedMinimal -->

<!-- mves:begin chainCombinedFresh -->
Module `chainCombinedFresh`: 24616 reachable states and 32039 transitions, all explored.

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
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainCombinedFresh -->

<!-- mves:begin chainCombinedOrgLogs -->
Module `chainCombinedOrgLogs`: 24616 reachable states and 32039 transitions, all explored.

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
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainCombinedOrgLogs -->

<!-- mves:begin chainCombinedCrset -->
Module `chainCombinedCrset`: 267640 reachable states and 358645 transitions, all explored.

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
Module `chainCombinedCrsetNoPinning`: 267640 reachable states and 358645 transitions, all explored.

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
Module `chainCombinedCrsetFresh`: 267640 reachable states and 358645 transitions, all explored.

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
Module `chainCombinedWitness`: 24616 reachable states and 32039 transitions, all explored.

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
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainCombinedWitness -->

<!-- mves:begin chainCombinedFull -->
Module `chainCombinedFull`: 267640 reachable states and 358645 transitions, all explored.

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
Module `chainCombinedFullNoWitness`: 267640 reachable states and 358645 transitions, all explored.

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

<!-- mves:begin chainCombinedFullPublishOnRevoke -->
Module `chainCombinedFullPublishOnRevoke`: 2455 reachable states and 2744 transitions, all explored.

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
| `publishedRevocationIsHonoured` | invariant | holds |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainCombinedFullPublishOnRevoke -->

<!-- mves:begin chainCombinedWitnessCrsetOnRevoke -->
Module `chainCombinedWitnessCrsetOnRevoke`: 2455 reachable states and 2744 transitions, all explored.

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
| `publishedRevocationIsHonoured` | invariant | holds |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainCombinedWitnessCrsetOnRevoke -->

<!-- mves:begin chainCombinedCrsetOnRevokeNoWitness -->
Module `chainCombinedCrsetOnRevokeNoWitness`: 2455 reachable states and 2744 transitions, all explored.

| Property | Kind | Result | Meaning |
| --- | --- | --- | --- |
| `retiredPasskeyEndorsesNothing` | invariant | violated |  |
| `approvalsSignedWhileActive` | invariant | violated |  |
| `anOrganisationIsOnboarded` | observation | reached | O1 is onboarded: its organisation credential and its first admin's credential verify. |
| `aMemberIsApproved` | observation | reached | A member approved by their organisation's admin verifies. |
| `aPasskeyIsRotated` | observation | never reached | A member's rotated passkey verifies and the predecessor's entry is revoked. |
| `aHolderRevokes` | observation | never reached | A holder revokes their own credential. |
| `anotherOrganisationIsRefused` | observation | never reached | An admin of another organisation is refused. |
| `anAdminRotatesByRecoveryPasskey` | observation | reached | O1's admin replaces a lost passkey through their recovery passkey. |
| `anOrgAdminIsRemoved` | observation | reached | O1's admin is removed while the member they approved still verifies. |
<!-- mves:end chainCombinedCrsetOnRevokeNoWitness -->

## What the models describe

`docs/specs/passkey-evidence.md` 2.0.0 and `src/typescript/harbour/evidence.ts` at commit 2003822 (`at82c4c76`
modules: commit 82c4c76). The combined modules describe a design that has no code yet.
