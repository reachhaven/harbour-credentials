# Passkey evidence models

Two Quint models of [the passkey evidence specification](../../../../docs/specs/passkey-evidence.md), checked
exhaustively with TLC through [`@reachhaven/mves-check`](https://github.com/reachhaven/modelling-verification-embedded-systems).
They use the spec's roles and artifacts only: the operator (who holds every issuer signing key and writes the key
log, §1), the issuer, approvers and holders with passkeys, and the verifier; key log entries, credentials, evidence,
endorsements and revocation instructions.

- `keylog.qnt`: the trust anchor key log (§4.5) and the approvals it decides (§4.3 step 5.1).
- `chain.qnt`: evidence chains (§4.3 steps 5 to 8), endorsements and revocation instructions. It takes the trust
  anchor key log as the honest timeline that `keylog.qnt` establishes for the fixed designs.

`check.mts` runs every module and compares each verdict with the expected one (`just check-models`, needs Java 21 or
later). `tests/typescript/harbour/keylog.model.test.ts` replays the walks of `logV200` kept in
`logV200.walks.json.gz` against `replayTrustAnchorKeyLog` and `keysAt`; run it once with `MVES_UPDATE=1` after a
change to `keylog.qnt`.

## Guarantees

Each guarantee is an `invariant` that other models can cite by name.

| Name | Model | Meaning |
| --- | --- | --- |
| `operatorAloneSeatsNoAdmin` | keylog | The operator, with every signing key and the log server, seats no trust anchor admin. |
| `operatorAloneCannotEmptyAdmins` | keylog | The operator alone removes no admin passkey, so it cannot empty the admin set. |
| `removedAdminApprovesNothingNew` | keylog | A trust anchor admin whose removal the verifier has accepted approves no later log entry. |
| `pinnedVerifierRejectsFork` | keylog | A verifier accepts only a log that extends its head and starts with its configured first entry. |
| `noMemberWithoutOrgAdminPasskey` | chain | The operator alone makes no member credential verify. |
| `noOrganisationWithoutTrustAnchorPasskey` | chain | The operator alone makes no organisation credential verify. |
| `trustAnchorAuthorityNeedsActiveAdmin` | chain | Trust anchor authority needs a passkey that was a trust anchor admin passkey at `iat`. |
| `endorsementChangesOnlyKeysAndStatus` | chain | An endorsement changes only the passkeys, the CRSet entry, `iat` and `jti`. |
| `instructionNeedsAuthority` | chain | A revocation instruction needs a trust anchor admin, an admin of the issuer, or the holder, and a real target. |

Residuals, checked to break: `removalNotYetSeenIsWithheld` (keylog), `removedOrgAdminApprovesNothingNew`,
`retiredPasskeyEndorsesNothing` and `approvalsSignedWhileActive` (chain).

## Issuer duties

The guarantees of `chain.qnt` hold for credentials the honest issuer signs because it performs these duties, each an
explicit part of the honest actions: `issuerChecksApproverStatus` (§4.3 "Before signing"), `issuerAllocatesFreshEntry`
and the predecessor's revocation on an endorsement (§4.3 step 7), and `issuerStampsNow`. The operator's actions are
the same signatures without them.

## Bounds

`keylog.qnt`: trust anchor people A1 and A2, a recovery holder, the operator; clock 0 to 2, credentials valid for one
step, logs of at most three entries, one passkey rotation per person, at most two logs the operator serves of its own
making. `chain.qnt`: one trust anchor admin, two
organisations with one admin each, one member who rotates once, clock 0 to 2, at most eight credentials, one
instruction, one operator signature without the issuer duties.

## Results

<!-- mves:begin logAt82c4c76 -->
Module `logAt82c4c76`: 100735 reachable states and 2059492 transitions, all explored.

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
Module `logV200`: 100735 reachable states and 2059492 transitions, all explored.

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
Module `logV200Pinned`: 18525 reachable states and 295818 transitions, all explored.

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
Module `logV200PinnedSignedRemovals`: 11601 reachable states and 148396 transitions, all explored.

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
Module `logDesignRecovery`: 7167 reachable states and 53812 transitions, all explored.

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
Module `logDesignGenesisOnly`: 5593 reachable states and 41601 transitions, all explored.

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
Module `logDesignNoAtCheck`: 8653 reachable states and 112859 transitions, all explored.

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
Module `chainAt82c4c76`: 701159 reachable states and 1069003 transitions, all explored.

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
Module `chainV200`: 701159 reachable states and 1069003 transitions, all explored.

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
Module `chainV200NoTargetCheck`: 701159 reachable states and 1069003 transitions, all explored.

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
Module `chainDesign`: 701159 reachable states and 1069003 transitions, all explored.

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
Module `chainDesignOrgLogs`: 701159 reachable states and 1069003 transitions, all explored.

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

## What the models describe

`docs/specs/passkey-evidence.md` 2.0.0 and `src/typescript/harbour/evidence.ts` at commit 2003822 (`at82c4c76`
modules: commit 82c4c76).
