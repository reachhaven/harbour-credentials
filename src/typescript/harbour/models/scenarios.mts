/**
 * The scenario catalogue of the passkey evidence models: every honest flow,
 * failure and attack the models cover, each with a stable ID, the model
 * actions it uses, and the properties that check it. `check.mts` fails when a
 * scenario has no checked property, names an action the model lacks (of the
 * definitions, only those `NAMED_DEFS` lists count), or has no
 * property shown to break or be reached in some module, when a checked
 * property has no scenario, and when a step of the models belongs to no
 * scenario; it writes the catalogue into the docs.
 */

import type { Model } from "./spec.mts";

export type { Model };
/** `definitional`: the property restates a verifier rule, so no module can break it while that rule stands. */
export type Role = "guarantee" | "observation" | "residual" | "definitional";
export type Cover = { model: Model; name: string; role: Role };
export type Scenario = {
  id: string;
  kind: "honest" | "failure" | "attack";
  title: string;
  actions: string[];
  covers: Cover[];
  /** The constants a module must import the model with to exercise the scenario. */
  needs?: Record<string, string>;
  /**
   * For an attack or failure that no rule of the design closes, that only candidates close, or that needs more than
   * the assumptions allow (m insiders or m recovery shares): what stays open, in a sentence.
   */
  open?: string;
  /**
   * The families (`FAMILIES` in `plans.mts`, by id) whose charts draw the scenario. `check.mts` fails when a
   * family's modules neither meet the scenario's `needs` nor check a property that covers it.
   */
  chart?: string[];
  /**
   * The groups of the model page that tell the scenario: a section of "How each attack is resolved" or of "Limits the
   * design admits", with the anchor of the same name. A group shows only the properties of its own model, so a
   * scenario that covers both models can be in a group of each.
   */
  groups?: Group[];
  /**
   * The rules, candidates and options (`rules.mts`, as `<model> <constant>`) that the model page says close the
   * scenario. A pair of modules shows every property that flips with its one constant, and most flips are side effects
   * of the attack the pair was built for: `check.mts` credits a scenario only to a rule named here, and an open
   * scenario only to a candidate.
   */
  closedBy?: string[];
};
/** The groups of scenarios on the model page: the key log (`kl-`) and the evidence chain (`ch-`). */
export const GROUPS = ["kl-fork", "kl-retired", "kl-quorum", "kl-insider", "kl-below-m", "ch-forge", "ch-endorsement", "ch-retired",
  "ch-removed", "ch-instruction", "ch-expiry", "ch-offboard", "ch-insider", "ch-crset"] as const;
export type Group = (typeof GROUPS)[number];
export const modelOfGroup = (group: Group): Model => (group.startsWith("kl-") ? "keylog" : "chain");

/**
 * The claims of the model page's verdict that the records decide, for the status block on its first screen. A claim
 * names properties of one model and either the modules where they must break (`breaksIn`) or the rules whose pairs
 * of modules must show them (`closedBy`).
 */
export type Claim = { text: string; model: Model; names: string[]; breaksIn?: string[]; closedBy?: string[] };
export const CLAIMS: Claim[] = [
  { text: "2.0.0, key log: the operator alone seats its passkey, empties the admin set, and serves a fork", model: "keylog",
    names: ["operatorAloneSeatsNoAdmin", "operatorAloneCannotEmptyAdmins", "pinnedVerifierRejectsFork"], breaksIn: ["logV200"] },
  { text: "2.0.0, evidence chain: a removed trust anchor admin keeps their authority through an approver credential", model: "chain",
    names: ["trustAnchorAuthorityNeedsActiveAdmin"], breaksIn: ["chainV200"] },
  { text: "2.0.0, key log limit: a former admin's passkey approves after its removal", model: "keylog",
    names: ["removalNotYetSeenIsWithheld"], breaksIn: ["logV200"] },
  { text: "2.0.0, evidence chain limits: a retired passkey keeps approving, three ways", model: "chain",
    names: ["removedOrgAdminApprovesNothingNew", "retiredPasskeyEndorsesNothing", "approvalsSignedWhileActive"], breaksIn: ["chainV200"] },
  { text: "The design is meant to close the seat, the emptied admin set and the fork: pinning, signed `passkey_revoked` entries, recovery keys", model: "keylog",
    names: ["operatorAloneSeatsNoAdmin", "operatorAloneCannotEmptyAdmins", "pinnedVerifierRejectsFork"], closedBy: ["Pinning", "SignedPkRevoked", "Bootstrap"] },
  { text: "The design is meant to close the key log limit: the witness and the check at `at`", model: "keylog",
    names: ["removalNotYetSeenIsWithheld"], closedBy: ["Witness", "CheckAtLogTime"] },
  { text: "The design is meant to close the removed trust anchor admin's authority: trust anchor authority from the key log alone", model: "chain",
    names: ["trustAnchorAuthorityNeedsActiveAdmin"], closedBy: ["TaViaCredential"] },
  { text: "The design is meant to close the three chain limits: the witness, rules (a) and (b), the approver chain check", model: "chain",
    names: ["removedOrgAdminApprovesNothingNew", "retiredPasskeyEndorsesNothing", "approvalsSignedWhileActive"],
    closedBy: ["Witness", "SuccessorRetires", "WitnessedRemovals", "VerifyApproverChain"] },
  { text: "The key log limits against one insider or one recovery share", model: "keylog",
    names: ["loweredQuorumKeepsLogHonest", "operatorRenewsNoSeat", "quorumCanBeRestored"], breaksIn: ["logAll"] },
  { text: "The decided key log is meant to close them and never to get stuck: m of at least 2, a renewal by m, recovery below m with a threshold of its own, replaceable recovery shares, an anchored log that always replays (for the honest parties' entries; the skip of a failing entry the operator anchors is argued), and a stall that ends with the seat the honest parties gave", model: "keylog",
    names: ["loweredQuorumKeepsLogHonest", "operatorRenewsNoSeat", "quorumCanBeRestored", "sharesCanBeReplaced", "witnessedLogReplays", "stallIsBounded"],
    closedBy: ["MinQuorum", "RenewalNeedsQuorum", "RecoveryBelowQuorum", "RecoveryThreshold", "ShareRotation", "AnchorChecks"] },
];

const g = (model: Model, name: string): Cover => ({ model, name, role: "guarantee" });
const o = (model: Model, name: string): Cover => ({ model, name, role: "observation" });
const r = (model: Model, name: string): Cover => ({ model, name, role: "residual" });
const d = (model: Model, name: string): Cover => ({ model, name, role: "definitional" });

export const SCENARIOS: Scenario[] = [
  { id: "S01", chart: ["keylog-attacks"], kind: "honest", title: "Trust anchor genesis, approved by m of n founding admins",
    actions: ["keylog genesis", "keylog verify"],
    covers: [o("keylog", "theVerifierFollowsTheLog"), o("keylog", "aLogIsAcceptedAboveTheCompromise")] },
  { id: "S02", chart: ["keylog-attacks"], kind: "honest", title: "A trust anchor admin is seated (one admin, or m of n)",
    actions: ["keylog seat", "keylog quorumChange"], covers: [o("keylog", "aSecondAdminIsSeated"), o("keylog", "aSeatIsApprovedByQuorum")] },
  { id: "S03", chart: ["keylog-attacks"], kind: "honest", title: "A trust anchor admin rotates their passkey",
    actions: ["keylog rotate"], covers: [o("keylog", "aPasskeyIsRotated")] },
  { id: "S04", chart: ["keylog-attacks", "keylog-replay-removal"], groups: ["kl-quorum"], kind: "honest", title: "A trust anchor admin is removed (demotion, or revocation of their credential by jti)",
    actions: ["keylog demote", "keylog revoke", "keylog quorumChange"], covers: [o("keylog", "anAdminIsRemoved")] },
  { id: "S05", chart: ["keylog-attacks"], needs: { MultiSig: "true" }, kind: "honest", title: "m of n admins change m, and later entries need the new m",
    actions: ["keylog changeThreshold"], covers: [o("keylog", "aThresholdIsChanged"), o("keylog", "aChangedThresholdApplies")] },
  { id: "S06", chart: ["keylog-attacks"], groups: ["kl-below-m"], needs: { Bootstrap: "Recovery" }, kind: "honest", title: "Recovery after every admin key is gone, by m of n recovery shareholders",
    actions: ["keylog tick", "keylog recover"],
    covers: [o("keylog", "recoveryAfterAllAdminsLost"), o("keylog", "recoveryByShareholders")] },
  { id: "S07", chart: ["chain-removals"], kind: "honest", title: "An organisation is onboarded by one trust anchor admin",
    actions: ["chain onboard"], covers: [o("chain", "anOrganisationIsOnboarded")] },
  { id: "S08", chart: ["chain-removals"], kind: "honest", title: "An organisation admin approves a member",
    actions: ["chain approveMember"], covers: [o("chain", "aMemberIsApproved")] },
  { id: "S09", chart: ["chain-rotation"], needs: { MemberRotation: "true" }, kind: "honest", title: "A member rotates their passkey by endorsement",
    actions: ["chain rotate"], covers: [o("chain", "aPasskeyIsRotated")] },
  { id: "S10", needs: { RecoveryPasskeys: "true" }, kind: "honest", title: "An organisation admin replaces a lost passkey with their second passkey",
    actions: ["chain rotateByRecovery"], covers: [o("chain", "anAdminRotatesByRecoveryPasskey")] },
  { id: "S11", kind: "honest", title: "An organisation admin is removed and their CRSet entry revoked",
    actions: ["chain removeOrgAdmin", "chain publish"], covers: [o("chain", "anOrgAdminIsRemoved")] },
  { id: "S12", needs: { Instructions: "true" }, kind: "honest", title: "Revocation by the holder, an admin of the issuer, or a trust anchor admin",
    actions: ["chain instruct"],
    covers: [o("chain", "aHolderRevokes"), o("chain", "anotherOrganisationIsRefused"), g("chain", "instructionNeedsAuthority")] },
  { id: "S13", chart: ["keylog-attacks"], groups: ["kl-below-m"], closedBy: ["keylog Bootstrap"], kind: "failure", title: "Every trust anchor admin credential lapses (person loss, expiry)",
    actions: ["keylog tick", "keylog rebootstrap"],
    covers: [g("keylog", "noRecoveryAfterAllAdminsLost"), o("keylog", "recoveryByShareholders"), o("keylog", "everyAdminPasskeyIsGone"),
      o("keylog", "recoveryAfterAllAdminsLost")] },
  { id: "S14", groups: ["ch-retired"], closedBy: ["chain SuccessorRetires", "chain WitnessedRemovals", "chain Witness"], needs: { Crset: "true" }, kind: "attack", title: "The operator delays or skips the CRSet publish after a rotation or removal and uses the retired passkey meanwhile",
    actions: ["chain publish", "chain rotateByRecovery", "chain removeOrgAdmin", "chain colludedChoices"],
    covers: [r("chain", "retiredPasskeyEndorsesNothing"), r("chain", "approvalsSignedWhileActive")] },
  { id: "S15", chart: ["keylog-attacks"], groups: ["kl-fork"], closedBy: ["keylog Bootstrap", "keylog Pinning", "keylog Witness"], kind: "attack", title: "The operator alone seats a trust anchor admin",
    actions: ["keylog operatorSelfSeats", "keylog operatorForks", "keylog operatorLogsOwnSeat"],
    covers: [g("keylog", "operatorAloneSeatsNoAdmin"), g("keylog", "operatorSeatsNoAdmin")] },
  { id: "S16", chart: ["keylog-attacks"], groups: ["kl-fork"], closedBy: ["keylog SignedPkRevoked", "keylog Bootstrap"], kind: "attack", title: "The operator alone removes admin passkeys to reopen the bootstrap",
    actions: ["keylog operatorRemovesPasskey", "keylog operatorLogsRemoval"],
    covers: [g("keylog", "operatorAloneCannotEmptyAdmins"), g("keylog", "operatorRemovesNoAdmin")] },
  { id: "S17", chart: ["chain-insiders"], groups: ["ch-forge"], closedBy: ["chain VerifyApproverChain", "chain TaViaCredential"], kind: "attack", title: "The operator alone forges a member or organisation credential",
    actions: ["chain operatorForges", "chain operatorForgesApprover", "chain operatorForgesTaApprover"],
    covers: [g("chain", "noMemberWithoutOrgAdminPasskey"), g("chain", "noOrganisationWithoutTrustAnchorPasskey"),
      g("chain", "operatorCredentialsNeedInsider")] },
  { id: "S18", chart: ["keylog-attacks"], groups: ["kl-retired"], closedBy: ["keylog Witness", "keylog CheckAtLogTime"], kind: "attack", title: "The operator and one former trust anchor admin back-date a seat",
    actions: ["keylog formerAdminColludes", "keylog operatorDrops"],
    covers: [g("keylog", "removedAdminApprovesNothingNew"), r("keylog", "removalNotYetSeenIsWithheld")] },
  { id: "S19", groups: ["kl-retired"], closedBy: ["keylog Witness", "keylog CheckAtLogTime"], needs: { Colluders: "2" }, kind: "attack", title: "The operator holds m former admins' passkeys",
    actions: ["keylog formerAdminsCollude"], covers: [r("keylog", "removalNotYetSeenIsWithheld")] },
  { id: "S20", chart: ["keylog-attacks"], groups: ["kl-fork"], closedBy: ["keylog Pinning", "keylog Witness"], kind: "attack", title: "The operator serves a forked key log",
    actions: ["keylog operatorForks", "keylog operatorDrops", "keylog operatorServesFork"],
    covers: [g("keylog", "pinnedVerifierRejectsFork"), o("keylog", "aForkIsDetected"), g("keylog", "acceptedLogDropsNothing"),
      g("keylog", "acceptedLogIsComplete")] },
  { id: "S21", groups: ["ch-crset"], closedBy: ["chain Witness"], needs: { Crset: "true", Verifier: "Fresh" }, kind: "attack", title: "The operator serves a CRSet history without a published revocation (split view)",
    actions: ["chain publish", "chain colludedChoices"], covers: [g("chain", "publishedRevocationIsHonoured")] },
  { id: "S22", chart: ["chain-removals"], groups: ["ch-retired"], closedBy: ["chain SuccessorRetires", "chain WitnessedRemovals", "chain Witness"], kind: "attack", title: "The operator back-dates an approval by a passkey that no longer speaks for its role",
    actions: ["chain colludedChoices", "chain operatorColludes"], covers: [r("chain", "approvalsSignedWhileActive")] },
  { id: "S23", chart: ["chain-removals"], groups: ["kl-retired", "ch-removed"], closedBy: ["keylog Witness", "keylog CheckAtLogTime", "chain Witness"], kind: "attack", title: "The operator withholds a trust anchor admin's removal from a fresh verifier",
    actions: ["chain removeTrustAnchorAdmin", "chain colludedChoices"],
    covers: [g("chain", "trustAnchorAuthorityNeedsActiveAdmin"), r("keylog", "removalNotYetSeenIsWithheld")] },
  { id: "S24", groups: ["ch-instruction"], closedBy: ["chain InstructionRules"], needs: { Instructions: "true" }, kind: "attack", title: "A revocation instruction names a forged target",
    actions: ["chain operatorForges", "chain instruct"], covers: [g("chain", "instructionNeedsAuthority")] },
  { id: "S25", chart: ["chain-rotation"], groups: ["ch-retired"], closedBy: ["chain SuccessorRetires", "chain WitnessedRemovals", "chain Witness"], kind: "attack", title: "A retired (rotated or lost) passkey endorses a new credential",
    actions: ["chain rotate", "chain rotateByRecovery", "chain colludedChoices"],
    covers: [r("chain", "retiredPasskeyEndorsesNothing")] },
  { id: "S26", chart: ["chain-removals"], groups: ["ch-removed"], closedBy: ["chain WitnessedRemovals", "chain Witness", "chain OrgLogs"], kind: "attack", title: "A removed organisation admin approves a member",
    actions: ["chain removeOrgAdmin", "chain colludedChoices"], covers: [r("chain", "removedOrgAdminApprovesNothingNew")] },
  { id: "S27", chart: ["chain-removals"], groups: ["ch-removed"], closedBy: ["chain TaViaCredential"], needs: { TaViaCredential: "true" }, kind: "attack", title: "A removed trust anchor admin approves through an approver credential",
    actions: ["chain removeTrustAnchorAdmin", "chain colludedChoices"],
    covers: [g("chain", "trustAnchorAuthorityNeedsActiveAdmin")] },
  { id: "S28", chart: ["chain-rotation"], groups: ["ch-endorsement"], kind: "attack", title: "An endorsement changes more than the passkeys",
    actions: ["chain colludedChoices"], covers: [d("chain", "endorsementChangesOnlyKeysAndStatus")] },
  { id: "S29", chart: ["chain-rotation"], groups: ["ch-retired"], closedBy: ["chain SuccessorMustVerify"], needs: { SuccessorRetires: "true" }, kind: "attack",
    title: "The operator logs a successor its passkey cannot endorse, to retire an honest approver credential",
    actions: ["chain operatorLogsJunkSuccessor"], covers: [g("chain", "issuerSignedCredentialsVerify")] },
  { id: "S30", groups: ["ch-removed"], needs: { Instructions: "true", WitnessedRemovals: "true" }, kind: "honest",
    title: "A revocation instruction stays valid after its signer is removed",
    actions: ["chain instruct", "chain removeOrgAdmin"], covers: [o("chain", "anInstructionOutlivesItsSigner")] },

  // --- the trust anchor key log against everything the operator can do
  { id: "S31", chart: ["keylog-attacks"], needs: { SecondPasskeys: "true" }, kind: "honest",
    title: "A trust anchor admin adds a second passkey, replaces a lost first one through it, or removes a passkey of their own",
    actions: ["keylog addPasskey", "keylog rotateBySecond", "keylog removeSecondPasskey", "keylog removeOwnPasskey"],
    covers: [o("keylog", "aSecondPasskeyIsAdded"), o("keylog", "aLostPasskeyIsReplacedBySecond"), o("keylog", "anAdminRemovesTheirOwnPasskey")] },
  { id: "S32", chart: ["keylog-attacks"], kind: "honest", title: "A trust anchor admin's credential is renewed",
    actions: ["keylog seat", "keylog tick"], covers: [o("keylog", "anAdminCredentialIsRenewed")] },
  { id: "S33", chart: ["keylog-attacks"], groups: ["kl-quorum"], closedBy: ["keylog QuorumByPerson"], needs: { SecondPasskeys: "true" }, kind: "attack",
    title: "One admin's two passkeys fill a quorum of two",
    actions: ["keylog operatorLogsOwnSeat", "keylog operatorLogsKeyChange", "keylog operatorLogsRemoval", "keylog operatorLogsThreshold"],
    covers: [g("keylog", "quorumCountsAdmins")] },
  { id: "S34", chart: ["keylog-attacks"], groups: ["kl-quorum"], closedBy: ["keylog PkRevNeedsQuorum"], needs: { MultiSig: "true" }, kind: "attack",
    title: "One admin's passkey removes another admin's passkey with a `passkey_revoked` entry, where removing the admin needs m",
    actions: ["keylog operatorLogsRemoval"], covers: [g("keylog", "operatorRemovesNoAdmin")] },
  { id: "S35", chart: ["keylog-attacks"], groups: ["kl-retired"], closedBy: ["keylog CheckAtLogTime", "keylog Witness"], needs: { RotatedOutKeys: "true" }, kind: "attack",
    title: "A passkey its owner replaced approves an entry",
    actions: ["keylog operatorLogsOwnSeat", "keylog operatorLogsKeyChange", "keylog operatorLogsRemoval"],
    covers: [g("keylog", "replacedPasskeyApprovesNothing")] },
  { id: "S36", chart: ["keylog-attacks"], groups: ["kl-insider"], closedBy: ["keylog Quorum", "keylog QuorumAdminChanges", "keylog QuorumByPerson", "keylog PkRevNeedsQuorum", "keylog RevokeRemovesHolder"],
    needs: { Insiders: "Set(A1)" }, kind: "attack",
    title: "A current admin's passkey signs what the operator shows it: misled by the approval screen or a batch, robbed, or disloyal",
    actions: ["keylog operatorLogsOwnSeat", "keylog operatorLogsKeyChange", "keylog operatorLogsRemoval", "keylog operatorLogsThreshold"],
    covers: [g("keylog", "acceptedLogIsHonest"), g("keylog", "acceptedStateIsHonest"), g("keylog", "operatorChangesNoThreshold"),
      g("keylog", "unchangedQuorumKeepsLogHonest"), o("keylog", "theOperatorChangesAnInsidersPasskeys"), o("keylog", "anInsiderIsLockedOut"), o("keylog", "anInsiderIsRemovedByTheQuorum"),
      o("keylog", "aLockedOutInsiderIsRemoved")] },
  { id: "S37", chart: ["keylog-attacks"], groups: ["kl-insider"], needs: { Insiders: "Set(A1, A2)" }, kind: "attack",
    title: "As many admins as m sign what the operator shows them",
    actions: ["keylog operatorLogsOwnSeat", "keylog operatorLogsKeyChange", "keylog operatorLogsRemoval", "keylog operatorLogsThreshold"],
    covers: [g("keylog", "unchangedQuorumKeepsLogHonest")],
    open: "m admins are the quorum. Nothing in a log entry tells an approval the admins meant from one they were misled into." },
  { id: "S38", chart: ["keylog-attacks"], groups: ["kl-quorum"], needs: { RecoveryColluders: "Set(R1, R2)" }, kind: "attack",
    title: "The operator holds recovery shares",
    actions: ["keylog operatorLogsOwnSeat", "keylog operatorLogsKeyChange"],
    covers: [g("keylog", "unchangedQuorumKeepsLogHonest")],
    open: "As many recovery shares as m in the operator's hands is beyond the assumption: m shares recover alone. One share is S58." },
  { id: "S39", chart: ["keylog-attacks", "keylog-decided"], groups: ["kl-insider"], closedBy: ["keylog MinQuorum"], needs: { MultiSig: "true" }, kind: "attack",
    title: "The admins lower m to the number of passkeys or recovery shares the operator can sign with",
    actions: ["keylog changeThreshold", "keylog operatorLogsOwnSeat"],
    covers: [r("keylog", "loweredQuorumKeepsLogHonest")] },
  { id: "S40", chart: ["keylog-replay-threshold", "keylog-replay-removal", "keylog-replay-passkey"], groups: ["kl-quorum"], closedBy: ["keylog LoggedOnce"], needs: { Relogging: "true" }, kind: "attack",
    title: "The operator logs an entry again: a change of m, a revocation, a passkey removal",
    actions: ["keylog operatorRelogs"],
    covers: [g("keylog", "nothingIsLoggedTwice"), o("keylog", "theAdminsRaiseTheThresholdAgain"), o("keylog", "aRemovedAdminIsSeatedAgain"),
      o("keylog", "aRemovedPasskeyIsListedAgain")] },
  { id: "S41", chart: ["keylog-attacks", "keylog-recovery-below-quorum", "keylog-decided"], groups: ["kl-below-m"], closedBy: ["keylog RecoveryBelowQuorum"], needs: { Quorum: "2" }, kind: "failure",
    title: "Fewer admins than m have a passkey left",
    actions: ["keylog demote", "keylog revoke", "keylog removeOwnPasskey", "keylog tick"],
    covers: [o("keylog", "fewerAdminsThanTheQuorumRemain"), o("keylog", "anEntryIsLoggedBelowQuorum"),
      g("keylog", "belowQuorumApprovesOnlyOwnChanges"), r("keylog", "quorumCanBeRestored")] },

  // --- the credential chain with removals that have an effect
  { id: "S42", chart: ["chain-removals"], groups: ["ch-removed"], needs: { SignedRemovals: "true" }, kind: "honest",
    title: "A removal is a signed instruction with an effect: an admin revokes a member, a trust anchor admin removes an organisation admin, a holder revokes their own credential",
    actions: ["chain revokeBy"],
    covers: [o("chain", "anAdminRevokesAMember"), o("chain", "aTrustAnchorAdminRemovesAnOrgAdmin"), o("chain", "aHolderRevokesTheirOwnCredential")] },
  { id: "S43", chart: ["chain-removals", "chain-rotation", "chain-expiry", "chain-offboarding"], groups: ["ch-removed", "ch-expiry", "ch-retired", "ch-offboard"],
    closedBy: ["chain WitnessedRemovals", "chain WitnessOrder", "chain Witness", "chain SuccessorRetires", "chain OrgRemovalRetires"], needs: { SignedRemovals: "true" }, kind: "attack",
    title: "A passkey approves after it stopped speaking for its holder: removed, revoked, replaced, lapsed or offboarded",
    actions: ["chain operatorColludes", "chain revokeBy", "chain removeTrustAnchorAdmin"], covers: [g("chain", "approvalsSignedWithAuthority")] },
  { id: "S44", chart: ["chain-removals"], groups: ["ch-instruction"], closedBy: ["chain RemovalMustVerify"], needs: { SignedRemovals: "true" }, kind: "attack",
    title: "The operator logs a removal that nobody with the authority signed, to retire an honest credential",
    actions: ["chain operatorLogsInstruction"],
    covers: [g("chain", "removalsCountExactlyWhenAuthorised"), g("chain", "everyIssuerCheckedCredentialVerifies"), o("chain", "anInstructionIsRefused")] },
  { id: "S45", chart: ["chain-expiry"], groups: ["ch-expiry"], needs: { Renewals: "true" }, kind: "honest",
    title: "A credential in the chain reaches the end of its validity and is renewed, or lapses",
    actions: ["chain renewOrgAdmin", "chain tick"],
    covers: [o("chain", "anAdminCredentialIsRenewed"), o("chain", "anAdminCredentialLapses")] },
  { id: "S46", chart: ["chain-two-admins"], groups: ["ch-removed"], needs: { SecondAdmin: "true" }, kind: "honest",
    title: "An organisation has two admins: the first seats the second, either approves members, either removes the other",
    actions: ["chain seatSecondAdmin", "chain approveMemberBySecondAdmin", "chain revokeBy"],
    covers: [o("chain", "aSecondAdminIsSeated"), o("chain", "aSecondAdminApprovesAMember"), o("chain", "anAdminRemovesAnotherAdmin")] },
  { id: "S47", chart: ["chain-offboarding"], groups: ["ch-offboard"], needs: { Offboarding: "true" }, kind: "honest",
    title: "A trust anchor admin offboards an organisation",
    actions: ["chain revokeBy"], covers: [o("chain", "anOrganisationIsOffboarded")] },
  { id: "S48", chart: ["chain-offboarding"], groups: ["ch-offboard"], closedBy: ["chain OrgRemovalRetires"], needs: { Offboarding: "true" }, kind: "attack",
    title: "An admin of an offboarded organisation approves a new member",
    actions: ["chain operatorColludes"], covers: [g("chain", "offboardedOrganisationApprovesNothingNew")] },
  { id: "S49", chart: ["chain-insiders"], groups: ["ch-insider"], needs: { Insiders: "Set(B0)" }, kind: "attack",
    title: "An organisation admin's passkey signs what the operator shows it",
    actions: ["chain operatorColludes"],
    covers: [g("chain", "operatorCredentialsNeedInsider"), g("chain", "organisationInsiderStaysInOrganisation"),
      o("chain", "anInsiderSeatsTheOperator"), o("chain", "theOperatorsAdminSeatApproves")],
    open: "Within their own organisation the admin's passkey approves members and admins. The harm stays inside that organisation, and removing the admin and what they approved undoes it." },
  { id: "S50", chart: ["chain-insider-member"], groups: ["ch-instruction"], closedBy: ["chain InstructionRules", "chain RemovalMustVerify"], needs: { Insiders: "Set(C0)" }, kind: "attack",
    title: "A member's passkey signs what the operator shows it: the revocation of a forged copy that names the member as its holder",
    actions: ["chain operatorLogsInstruction", "chain operatorForges"],
    covers: [g("chain", "removalsCountExactlyWhenAuthorised"), g("chain", "instructionNeedsAuthority"),
      o("chain", "theInsiderRevokesTheirOwnCredential"), o("chain", "aForgedCopyIsShown"), o("chain", "removingAForgedCopyRetiresNobody")] },
  { id: "S51", chart: ["chain-insider-trust-anchor"], groups: ["ch-insider"], closedBy: ["chain TaQuorum"], needs: { Insiders: "Set(A0)" }, kind: "attack",
    title: "A trust anchor admin's passkey signs what the operator shows it",
    actions: ["chain operatorColludes"],
    covers: [g("chain", "trustAnchorInsiderApprovesNothingAlone"), o("chain", "aRogueOrganisationIsOnboarded")] },
  { id: "S52", chart: ["chain-rotation"], groups: ["ch-retired"], needs: { MemberRotation: "true", SignedRemovals: "true" }, kind: "honest",
    title: "A member and an admin replace their passkeys while removals have an effect",
    actions: ["chain rotate", "chain rotateByRecovery"],
    covers: [o("chain", "aMemberReplacesTheirPasskey"), o("chain", "anAdminReplacesALostPasskey")] },
  { id: "S53", chart: ["chain-insiders"], groups: ["ch-insider"], needs: { Insiders: "Set(D0)" }, kind: "attack",
    title: "An admin of another organisation signs what the operator shows it: a member or an admin of O1",
    actions: ["chain operatorColludes"],
    covers: [g("chain", "organisationInsiderStaysInOrganisation"), o("chain", "anotherOrganisationsAdminApprovesInO1")] },

  // --- the trust anchor key log: an own entry also renews
  { id: "S54", chart: ["keylog-attacks", "keylog-renewal-quorum", "keylog-decided"], groups: ["kl-insider"], closedBy: ["keylog RenewalNeedsQuorum"], needs: { Insiders: "Set(A1)" }, kind: "attack",
    title: "The operator renews an insider's seat: with the insider's passkey, and once the seat lists the operator's passkey, with that alone",
    actions: ["keylog operatorLogsKeyChange", "keylog tick", "keylog recover"],
    covers: [r("keylog", "operatorRenewsNoSeat"), o("keylog", "theOperatorRenewsALockedOutSeat"), o("keylog", "recoveryFollowsALockout"),
      o("keylog", "anOperatorCredentialIsAcceptedAboveTheCompromise")] },

  // --- the trust anchor key log: what a recovery restores, and what one approval screen can mislead
  { id: "S55", chart: ["keylog-attacks", "keylog-recovery-below-quorum", "keylog-decided"], groups: ["kl-below-m"], closedBy: ["keylog RecoveryBelowQuorum"], needs: { Quorum: "2" }, kind: "failure",
    title: "A recovery seats one admin, so with m of 2 or more fewer admins than m remain",
    actions: ["keylog tick", "keylog recover", "keylog removeOwnPasskey"],
    covers: [r("keylog", "quorumCanBeRestored"), o("keylog", "aRecoveryLeavesTheLogBelowQuorum"),
      o("keylog", "theQuorumIsRestoredAfterARecovery"), o("keylog", "theHonestLogFallsBelowTheQuorum")] },
  { id: "S56", chart: ["keylog-attacks"], groups: ["kl-insider"], needs: { Insiders: "Set(A1, A2)" }, kind: "attack",
    title: "One approval screen or one batch misleads every approving admin at once",
    actions: ["keylog operatorLogsOwnSeat", "keylog operatorLogsThreshold"],
    covers: [g("keylog", "unchangedQuorumKeepsLogHonest")],
    open: "The operator renders the approval screen, and both verifiers accept a key log entry through a batch path. One misleading screen is a common cause for every admin who approves through it. m admins misled at once are m insiders (S37). The design assumes fewer than m admins are misled (questions 15 and 16)." },

  // --- the trust anchor key log: a passkey that no longer speaks for its holder removes itself
  { id: "S57", groups: ["kl-retired"], closedBy: ["keylog RemovalByActiveKey"], kind: "attack",
    title: "A passkey that no longer speaks for its holder signs its own removal, and the operator logs it alone",
    actions: ["keylog operatorLogsRemoval"],
    covers: [g("keylog", "operatorRemovesNoAdmin"), g("keylog", "acceptedLogIsHonest")] },

  // --- the trust anchor key log: one recovery share, within the assumption
  { id: "S58", groups: ["kl-quorum"], closedBy: ["keylog QuorumAdminChanges"], needs: { RecoveryColluders: "Set(R1)" }, kind: "attack",
    title: "While no admin passkey is active, the operator holds one recovery share and counts it as one approval of a seat",
    actions: ["keylog operatorLogsOwnSeat"],
    covers: [g("keylog", "recoverySharesBelowQuorumSeatNobody")] },

  // --- the trust anchor key log: recovery shares do not wear away
  { id: "S59", chart: ["keylog-decided"], groups: ["kl-below-m"], closedBy: ["keylog ShareRotation"], kind: "failure",
    title: "A recovery share is lost or leaks; m admins replace it, and the operator cannot replace the shares itself",
    actions: ["keylog replaceShare", "keylog operatorLogsShares"],
    covers: [g("keylog", "sharesCanBeReplaced"), g("keylog", "operatorChangesNoShares"), o("keylog", "aRecoveryShareIsReplaced")] },
  { id: "S60", chart: ["keylog-decided"], groups: ["kl-fork"], closedBy: ["keylog AnchorChecks"], kind: "failure",
    title: "An honest entry that fails on the anchored log is anchored, and no log replays again",
    actions: ["keylog operatorLogsKeyChange", "keylog addPasskey"],
    covers: [g("keylog", "witnessedLogReplays")] },
  { id: "S61", chart: [], groups: ["kl-below-m"], closedBy: ["keylog RecoveryThreshold"], needs: { TrustAnchorPeople: "Set(A1, A2, A3)" }, kind: "failure",
    title: "The admins raise m above the number of recovery shares, every seat lapses, and recovery is out of reach",
    actions: ["keylog changeThreshold", "keylog tick", "keylog recover"],
    covers: [r("keylog", "quorumCanBeRestored"), o("keylog", "aRecoveryFollowsARaiseAboveTheShares")] },
  { id: "S62", chart: ["keylog-decided"], groups: ["kl-below-m"], closedBy: ["keylog RenewalNeedsQuorum"], needs: { Insiders: "Set(A1)" }, kind: "attack",
    title: "The operator locks an insider's seat to its own passkey while m admins are counted, so recovery stays shut and the honest admins are short of m until the seat lapses",
    actions: ["keylog operatorLogsKeyChange", "keylog tick", "keylog recover"],
    covers: [g("keylog", "stallIsBounded"), o("keylog", "theKeyLogStalls")] },
  { id: "S63", chart: ["keylog-decided"], groups: ["kl-below-m"], closedBy: ["keylog FreshPasskeys"], kind: "attack",
    title: "An admin's passkey is removed or their seat lapses, the operator keeps the passkey, and a recovery or a new seat lists it again",
    actions: ["keylog removeOwnPasskey", "keylog recover"],
    covers: [d("keylog", "honestEntriesListNoFormerKey")] },
];

/** The steps of the models that no scenario names. */
export function uncovered(steps: Record<Model, string[]>): string[] {
  const named = new Set(SCENARIOS.flatMap((s) => s.actions.map((a) => a.split("(")[0])));
  return (Object.keys(steps) as Model[]).flatMap((model) =>
    steps[model].filter((step) => !named.has(`${model} ${step}`)).map((step) => `${model}: the step ${step} belongs to no scenario`));
}

const actionName = (a: string) => a.split(" ")[1].split("(")[0];

/**
 * The definitions a scenario may name beside the actions: `colludedChoices` is what a passkey the operator can use
 * approves through `operatorColludes`, and the scenarios about one such passkey name it.
 */
export const NAMED_DEFS: Record<Model, string[]> = { keylog: [], chain: ["colludedChoices"] };

/**
 * Fails with the gaps between the catalogue, the properties the plans check, and the actions the models declare
 * (`actions`, with `NAMED_DEFS`).
 */
export function checkCatalogue(checked: Record<Model, Set<string>>, actions: Record<Model, string[]>): string[] {
  const names: Record<Model, Set<string>> = {
    keylog: new Set([...actions.keylog, ...NAMED_DEFS.keylog]), chain: new Set([...actions.chain, ...NAMED_DEFS.chain]),
  };
  const gaps: string[] = [];
  for (const s of SCENARIOS) {
    if (!s.covers.some((c) => checked[c.model].has(c.name))) gaps.push(`${s.id} has no checked property`);
    for (const c of s.covers) if (!checked[c.model].has(c.name)) gaps.push(`${s.id} names ${c.model}:${c.name}, which no plan checks`);
    for (const a of s.actions) {
      const model = a.split(" ")[0] as Model;
      if (!names[model]?.has(actionName(a))) gaps.push(`${s.id} names ${a}, which ${model} does not declare`);
    }
  }
  for (const model of ["keylog", "chain"] as Model[]) {
    for (const name of checked[model]) {
      if (!SCENARIOS.some((s) => s.covers.some((c) => c.model === model && c.name === name))) {
        gaps.push(`${model}:${name} belongs to no scenario`);
      }
    }
  }
  return gaps;
}

/**
 * Fails with every scenario none of whose covering properties is shown in a module whose constants match the
 * scenario's `needs`: a guarantee or residual that breaks there, an observation that is reached there, or a
 * property marked definitional.
 */
export function checkShown(
  runs: { model: Model; params: Record<string, string>; verdicts: Record<string, boolean> }[],
): string[] {
  const shown = (s: Scenario, c: Cover) =>
    c.role === "definitional" ||
    runs.some((run) =>
      run.model === c.model && Object.entries(s.needs ?? {}).every(([k, v]) => run.params[k] === v) &&
      run.verdicts[c.name] === (c.role === "observation"));
  return SCENARIOS.filter((s) => !s.covers.some((c) => shown(s, c)))
    .map((s) => `${s.id}: ${s.covers.map((c) => c.name).join(", ")}`);
}

/** The catalogue as a Markdown table for the docs. */
export function catalogueTable(): string {
  const rows = SCENARIOS.map((s) => {
    const covers = s.covers.map((c) => `\`${c.name}\` (${c.model}, ${c.role})`).join("<br>");
    const needs = Object.entries(s.needs ?? {}).map(([k, v]) => `\`${k} = ${v}\``).join(", ");
    return `| ${s.id} | ${s.kind} | ${s.title}${needs ? ` (shown with ${needs})` : ""} | ${s.actions.map((a) => `\`${a}\``).join(", ")} | ${covers} |`;
  });
  return ["| ID | Kind | Scenario | Model actions | Checked by |", "| --- | --- | --- | --- | --- |", ...rows].join("\n");
}
