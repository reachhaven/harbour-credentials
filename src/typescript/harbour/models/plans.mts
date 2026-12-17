/**
 * What `check.mts` expects of every module of keylog.qnt and chain.qnt: the properties it checks there, and which
 * of them must break or stay out of reach. And the families the state charts draw: a design and its controls.
 */

import { modelOf, observationsOf, type Model } from "./spec.mts";

export type Features = { mOfN: string; witness: boolean; orgLogs: boolean; crset: string; verifier: string; rules: string };

export type Plan = {
  spec: string;
  main: string;
  /** The invariants checked in the module. */
  invariants: string[];
  /** Those of them that must break. */
  violated: string[];
  /** The observations the module's switches put out of reach. */
  unreached: string[];
  /** For the matrices of the first combined modules. */
  features?: Features;
  /** Whether the module's state chart is recorded, with a shortest run to every broken property. */
  chart: boolean;
  /** No verdict is planned yet: `violated` is a placeholder, and no document may claim a result from it. */
  unplanned?: boolean;
  /**
   * A module of the state chart families recorded without a chart (`chart` false), because its chart would have too
   * many boxes to follow: the measurement that shows it. The chart page says so for its family and keeps its table.
   */
  tooLarge?: string;
  /**
   * The module does not finish at its bounds within the run limit, so it has no record: what was measured. `check.mts`
   * accepts the missing record for such a module alone, and the documents say so; a sibling with smaller bounds,
   * named here, stands in.
   */
  unfinished?: string;
  /**
   * The registered module, `unfinished`, that this one stands in for: the same model text but smaller bounds, each at
   * most the original's. `check.mts` checks that, and the documents name the bounds.
   */
  smallerThan?: string;
};

// --- modules without an insider, checked for their verdicts alone, without a state chart ------------------------

const LOG_GUARANTEES = [
  "operatorAloneSeatsNoAdmin",
  "operatorAloneCannotEmptyAdmins",
  "removedAdminApprovesNothingNew",
  "pinnedVerifierRejectsFork",
];
const CHAIN_GUARANTEES = [
  "noMemberWithoutOrgAdminPasskey",
  "noOrganisationWithoutTrustAnchorPasskey",
  "trustAnchorAuthorityNeedsActiveAdmin",
  "endorsementChangesOnlyKeysAndStatus",
  "instructionNeedsAuthority",
];
export const LOG_RESIDUAL = "removalNotYetSeenIsWithheld";
export const CHAIN_RESIDUALS = ["removedOrgAdminApprovesNothingNew", "retiredPasskeyEndorsesNothing", "approvalsSignedWhileActive"];
const CRSET = [...CHAIN_RESIDUALS, "publishedRevocationIsHonoured"];
const [, RETIRED, BACKDATED] = CHAIN_RESIDUALS;
export const TA_ACTIVE = "trustAnchorAuthorityNeedsActiveAdmin";
export const PUBLISHED = "publishedRevocationIsHonoured";
const ISSUER_SIGNED = "issuerSignedCredentialsVerify";
const RULES_EXTRA = [...CHAIN_RESIDUALS, ISSUER_SIGNED];
const NO_AT_CHECK = ["removedAdminApprovesNothingNew", LOG_RESIDUAL];
export const OPERATOR_ALONE = ["noMemberWithoutOrgAdminPasskey", "noOrganisationWithoutTrustAnchorPasskey"];
/** Instructions and member rotation stay in the 2.0.0 and `chainDesign*` modules; the combined ones switch them off. */
const SWITCHED_OFF = ["aPasskeyIsRotated", "aHolderRevokes", "anotherOrganisationIsRefused"];
/** m-of-n observations that need m > 1: a quorum seat, and a change of m (the honest actions change it to 1). */
const NEEDS_QUORUM = ["aSeatIsApprovedByQuorum", "aThresholdIsChanged", "aChangedThresholdApplies"];

type First = { spec: string; main: string; violated: string[]; extra?: string[]; features?: Features; unreached?: string[]; notExercised?: string[]; only?: string[] };
const first = (p: First): Plan => ({
  spec: p.spec, main: p.main, violated: p.violated, unreached: p.unreached ?? [], features: p.features, chart: false,
  invariants: p.only ??
    [...(p.spec === "keylog.qnt" ? LOG_GUARANTEES : CHAIN_GUARANTEES), ...(p.extra ?? [])]
      .filter((name) => !(p.notExercised ?? []).includes(name)),
});
const log = (main: string, violated: string[], mOfN: string, witness: boolean, unreached?: string[]): First => ({
  spec: "keylog.qnt", main, extra: [LOG_RESIDUAL], violated, unreached,
  features: { mOfN, witness, orgLogs: false, crset: "", verifier: "pinned", rules: "" },
});
const chain = (main: string, violated: string[], f: Omit<Features, "mOfN">, extra = CHAIN_RESIDUALS): First => ({
  spec: "chain.qnt", main, extra, violated, features: { mOfN: "", ...f }, unreached: SWITCHED_OFF,
  notExercised: ["instructionNeedsAuthority"],
});
const cadence = "cadence, pinned";
/** A negative control among them checks only the properties its missing feature should break. */
const control = (plan: First): First => ({ ...plan, only: plan.violated });
const none = { witness: false, orgLogs: false, crset: "", rules: "" };

const FIRST: First[] = [
  { spec: "keylog.qnt", main: "logV200", extra: [LOG_RESIDUAL], violated: [...LOG_GUARANTEES, LOG_RESIDUAL] },
  { spec: "keylog.qnt", main: "logV200Pinned", violated: ["operatorAloneSeatsNoAdmin", "operatorAloneCannotEmptyAdmins", "removedAdminApprovesNothingNew"] },
  { spec: "keylog.qnt", main: "logV200PinnedSignedRemovals", violated: ["operatorAloneSeatsNoAdmin", "removedAdminApprovesNothingNew"] },
  { spec: "keylog.qnt", main: "logDesignRecovery", extra: [LOG_RESIDUAL], violated: [LOG_RESIDUAL] },
  { spec: "keylog.qnt", main: "logDesignGenesisOnly", extra: ["noRecoveryAfterAllAdminsLost", LOG_RESIDUAL], violated: [LOG_RESIDUAL],
    unreached: ["recoveryAfterAllAdminsLost"] },
  { spec: "keylog.qnt", main: "logDesignNoAtCheck", violated: ["removedAdminApprovesNothingNew"] },
  { spec: "chain.qnt", main: "chainAt82c4c76", extra: CHAIN_RESIDUALS, violated: [TA_ACTIVE, "instructionNeedsAuthority", ...CHAIN_RESIDUALS] },
  { spec: "chain.qnt", main: "chainV200", extra: CHAIN_RESIDUALS, violated: [TA_ACTIVE, ...CHAIN_RESIDUALS] },
  { spec: "chain.qnt", main: "chainV200NoTargetCheck", violated: [TA_ACTIVE, "instructionNeedsAuthority"] },
  { spec: "chain.qnt", main: "chainDesign", extra: CHAIN_RESIDUALS, violated: CHAIN_RESIDUALS },
  { spec: "chain.qnt", main: "chainDesignOrgLogs", extra: CHAIN_RESIDUALS, violated: [RETIRED, BACKDATED] },

  log("logCombinedMinimal", [LOG_RESIDUAL], "1", false),
  // Differs from logCombinedMinimal in Pinning alone and from logCombinedWitnessNoPinning in Witness alone: a
  // verifier with neither a pinned head nor the witness (review 3, S15 and S20).
  // A verifier with no head accepts the operator's fork that starts with its own self-approved first entry
  // (operatorForks): the head pinned at the genesis is what stands for "configured with the first entry".
  log("logCombinedMinimalNoPinning", ["operatorAloneSeatsNoAdmin", "pinnedVerifierRejectsFork", LOG_RESIDUAL], "1, no pinning", false,
    ["aForkIsDetected"]),
  log("logCombinedQuorum", [LOG_RESIDUAL], "2 of 2", false),
  control(log("logCombinedQuorumK1", [LOG_RESIDUAL], "1 of 2", false, NEEDS_QUORUM)),
  control(log("logCombinedQuorumK1NoAtCheck", ["removedAdminApprovesNothingNew"], "1 of 2, no check at `at`", false, NEEDS_QUORUM)),
  control(log("logCombinedQuorumGenesisOnly", [LOG_RESIDUAL], "2 of 2, genesis, recovery and m only", false)),
  log("logCombinedWitness", [], "1", true),
  log("logCombinedWitnessNoPinning", [], "1, no pinning", true),
  log("logCombinedFull", [], "2 of 2, 2 colluders", true),
  control(log("logCombinedFullNoWitness", [LOG_RESIDUAL], "2 of 2, 2 colluders", false)),
  control(log("logCombinedWitnessNoAtCheck", NO_AT_CHECK, "1, no check at `at`", true)),
  control(log("logCombinedFullNoAtCheck", NO_AT_CHECK, "2 of 2, 2 colluders, no check at `at`", true)),

  chain("chainCombinedMinimal", CHAIN_RESIDUALS, { ...none, verifier: "current" }),
  chain("chainCombinedFresh", [TA_ACTIVE, ...CHAIN_RESIDUALS], { ...none, verifier: "fresh" }),
  chain("chainCombinedOrgLogs", [RETIRED, BACKDATED], { ...none, orgLogs: true, verifier: "current" }),
  chain("chainCombinedCrset", CHAIN_RESIDUALS, { ...none, crset: cadence, verifier: "current" }, CRSET),
  control(chain("chainCombinedCrsetNoPinning", CRSET, { ...none, crset: "cadence, not pinned", verifier: "current" }, CRSET)),
  chain("chainCombinedCrsetFresh", [TA_ACTIVE, ...CRSET], { ...none, crset: cadence, verifier: "fresh" }, CRSET),
  chain("chainCombinedWitness", CHAIN_RESIDUALS, { ...none, witness: true, verifier: "fresh" }),
  chain("chainCombinedFull", [RETIRED, BACKDATED], { ...none, witness: true, orgLogs: true, crset: cadence, verifier: "fresh" }, CRSET),
  control(chain("chainCombinedFullNoWitness", [TA_ACTIVE, ...CRSET], { ...none, orgLogs: true, crset: cadence, verifier: "fresh" }, CRSET)),
  chain("chainCombinedSuccessorRule", CHAIN_RESIDUALS, { ...none, witness: true, verifier: "fresh", rules: "a" }, RULES_EXTRA),
  control(chain("chainCombinedRemovalRuleOnly", CHAIN_RESIDUALS, { ...none, witness: true, verifier: "fresh", rules: "b" })),
  chain("chainCombinedRules", [], { ...none, witness: true, verifier: "fresh", rules: "a, b" }, RULES_EXTRA),
  control(chain("chainCombinedJunkSuccessor", [ISSUER_SIGNED], { ...none, witness: true, verifier: "fresh", rules: "a counting unverified successors, b" })),
  {
    ...chain("chainCombinedRulesInstructions", [], { ...none, witness: true, verifier: "fresh", rules: "a, b; instructions, member rotation" }, RULES_EXTRA),
    unreached: [], notExercised: [],
  },
  control(chain("chainCombinedRulesNoWitness", CHAIN_RESIDUALS, { ...none, verifier: "fresh", rules: "a, b" })),
  chain("chainCombinedFullRules", [], { witness: true, orgLogs: true, crset: cadence, verifier: "fresh", rules: "a, b" }, CRSET),
  // One control per rule S14 credits, with the CRSet of chainCombinedFullRules (review 3): they check all its
  // properties, so that each pair shows what the rule does next to a CRSet. Expected, not run yet: with one rule,
  // the path the other rule closes stays open until the operator publishes the CRSet (rotation without rule (a),
  // removal without rule (b)), as in chainCombinedFull; the organisation log keeps removedOrgAdminApprovesNothingNew.
  chain("chainCombinedFullRemovalRuleOnly", [RETIRED, BACKDATED], { witness: true, orgLogs: true, crset: cadence, verifier: "fresh", rules: "b" }, CRSET),
  chain("chainCombinedFullSuccessorRule", [RETIRED, BACKDATED], { witness: true, orgLogs: true, crset: cadence, verifier: "fresh", rules: "a" }, CRSET),
  // Expected, not run yet: rules (a) and (b) act only inside retiredBefore, which needs the witness, and a fresh
  // verifier knows the CRSet only through the witness (knowsCrset), so this breaks what chainCombinedFullNoWitness breaks.
  chain("chainCombinedFullRulesNoWitness", [TA_ACTIVE, ...CRSET], { witness: false, orgLogs: true, crset: cadence, verifier: "fresh", rules: "a, b" }, CRSET),
  control(chain("chainUnverifiedApprover", OPERATOR_ALONE, { ...none, verifier: "fresh", rules: "approver chain not verified" })),
  // Differs from chainCombinedFresh in VerifyApproverChain alone and from chainUnverifiedApprover in TaViaCredential
  // alone, so it checks both operator-alone properties: the first rule keeps one, the second the other.
  {
    ...chain("chainCombinedFreshUnverifiedApprover", ["noMemberWithoutOrgAdminPasskey"],
      { ...none, verifier: "fresh", rules: "approver chain not verified, trust anchor authority from the key log only" }),
    only: OPERATOR_ALONE,
  },
];

// --- every rule against every scenario ---------------------------------------------------------------------------

/**
 * The guarantees of the key log with every attacker capability: what a verifier accepts is what the honest parties
 * decided. Every module of this part checks all of them, so a control shows everything its missing rule lets through.
 */
export const LOG_ALL = [
  "acceptedLogIsHonest",
  "acceptedLogDropsNothing",
  "acceptedLogIsComplete",
  "acceptedStateIsHonest",
  "operatorSeatsNoAdmin",
  "operatorRemovesNoAdmin",
  "operatorChangesNoThreshold",
  "recoverySharesBelowQuorumSeatNobody",
  "replacedPasskeyApprovesNothing",
  "quorumCountsAdmins",
  "belowQuorumApprovesOnlyOwnChanges",
  "nothingIsLoggedTwice",
  "pinnedVerifierRejectsFork",
  "removedAdminApprovesNothingNew",
  "unchangedQuorumKeepsLogHonest",
];
/**
 * What the key log design before the decisions does not withstand, checked to break in `logAll`. The decided design
 * (`logDecided`) closes all three: each of its controls drops the rule that closes one.
 */
export const LOG_LIMITS = ["loweredQuorumKeepsLogHonest", "operatorRenewsNoSeat", "quorumCanBeRestored"];
/**
 * The guarantees the decided family alone checks: the recovery shares a `Shares` entry replaces, the anchored log,
 * which no entry that fails the chain check makes unreplayable, the one stall left, which ends with the seat the
 * honest parties gave, and the passkeys no honest entry lists again.
 */
export const LOG_DECIDED = [
  "sharesCanBeReplaced", "operatorChangesNoShares", "witnessedLogReplays", "stallIsBounded", "honestEntriesListNoFormerKey",
];

/**
 * The key log properties stated under `quorumExceedsCompromise` (`claimed implies ...` in keylog.qnt), except
 * `operatorChangesNoShares`, which only the decided modules check (`LOG_DECIDED`); `PREMISES` maps it on its own.
 */
const CLAIMED = [
  "acceptedLogIsHonest", "acceptedLogDropsNothing", "acceptedLogIsComplete", "acceptedStateIsHonest",
  "operatorSeatsNoAdmin", "operatorRemovesNoAdmin", "operatorChangesNoThreshold", "recoverySharesBelowQuorumSeatNobody",
  "replacedPasskeyApprovesNothing", "operatorRenewsNoSeat",
];

/** What breaks when only a credential's `jti` is logged once and the operator logs a revocation again. */
const REMOVAL_LOGGED_AGAIN = [
  "acceptedLogIsHonest", "acceptedLogDropsNothing", "acceptedLogIsComplete", "acceptedStateIsHonest", "operatorRemovesNoAdmin",
  "nothingIsLoggedTwice", "removedAdminApprovesNothingNew", "unchangedQuorumKeepsLogHonest", "loweredQuorumKeepsLogHonest",
];

/**
 * For a guarantee of the form "A implies B" whose premise A no other planned verdict shows: the observation that
 * shows A reached. A module where that observation is not recorded as reached is no evidence for the guarantee:
 * the generated tables say so instead of "holds", and no pair of modules counts the hold.
 */
export const PREMISES: Record<string, string> = {
  belowQuorumApprovesOnlyOwnChanges: "anEntryIsLoggedBelowQuorum",
  // An entry after the genesis that needs m > 1 approvals, shown by a change of m. The genesis needs m too, but it is
  // the honest entry the verifier is configured with. Only the modules that declare the observation are evidence.
  quorumCountsAdmins: "aThresholdIsChanged",
  offboardedOrganisationApprovesNothingNew: "anOrganisationIsOffboarded",
  noRecoveryAfterAllAdminsLost: "everyAdminPasskeyIsGone",
  quorumCanBeRestored: "theHonestLogFallsBelowTheQuorum",
  // A stall in which the operator holds a seat: an admin who cannot act has a seat that lists the operator's passkey.
  // Only the decided modules declare it.
  stallIsBounded: "theKeyLogStalls",
  // Every keylog module declares it: it is an observation of the shared module.
  ...Object.fromEntries(CLAIMED.map((name) => [name, "aLogIsAcceptedAboveTheCompromise"])),
  // After the spread, which would set the weaker premise: a log above the compromise that holds a credential the
  // operator made. `logAll`, `logAllRenewalNeedsQuorum`, `logAllRecoveryBelowQuorum` and the three decided modules
  // declare it.
  operatorRenewsNoSeat: "anOperatorCredentialIsAcceptedAboveTheCompromise",
  operatorChangesNoShares: "aLogIsAcceptedAboveTheCompromise",
};

const BAN_LOG = "A ban over the entries of an accepted log: its narrower premise is the attack it bans. The shared observation `theVerifierFollowsTheLog`, which every plan expects reached, shows logs beyond the genesis accepted.";
const BAN_CHAIN = "A ban over the credentials that verify: its narrower premise is the attack it bans. The shared observation `aMemberIsApproved`, which every plan expects reached, shows credentials that verify.";
const BAN_INSTRUCTIONS = "A rule over every logged instruction: its narrower premise is the attack it bans. The shared observation `aHolderRevokes`, which every plan that checks this property expects reached, shows an accepted instruction.";
const OPEN = "A residual or a limit, planned to break where it is open. Where it holds it is a ban, as above.";
const ISSUED = "Its premise, a credential the honest issuer signed, holds once a member is approved: the shared observation `aMemberIsApproved`, which every plan expects reached.";

/**
 * Why a checked invariant needs no entry in `PREMISES`. `check.mts` fails when an invariant some plan checks is in
 * neither register, or in both.
 */
export const NO_PREMISE: Record<string, string> = {
  operatorAloneSeatsNoAdmin: BAN_LOG,
  operatorAloneCannotEmptyAdmins: BAN_LOG,
  removedAdminApprovesNothingNew: BAN_LOG,
  pinnedVerifierRejectsFork: BAN_LOG,
  nothingIsLoggedTwice: BAN_LOG,
  unchangedQuorumKeepsLogHonest: "Its premise, an accepted log while the admins have not changed m, holds from the genesis on.",
  witnessedLogReplays: "It holds from the genesis on: the genesis entry replays, and it needs no premise about the operator.",
  honestEntriesListNoFormerKey: "It is about the honest parties alone and holds from the genesis on; `logDecidedRelistsPasskeys` shows that it can break.",
  sharesCanBeReplaced: "Its premise, at least m admins who can approve with a passkey active in the log the honest parties build on, holds from the genesis on: the genesis seats m founders.",
  removalNotYetSeenIsWithheld: OPEN,
  loweredQuorumKeepsLogHonest: OPEN,
  noMemberWithoutOrgAdminPasskey: BAN_CHAIN,
  noOrganisationWithoutTrustAnchorPasskey: BAN_CHAIN,
  trustAnchorAuthorityNeedsActiveAdmin: BAN_CHAIN,
  publishedRevocationIsHonoured: BAN_CHAIN,
  approvalsSignedWithAuthority: BAN_CHAIN,
  operatorCredentialsNeedInsider: BAN_CHAIN,
  organisationInsiderStaysInOrganisation: BAN_CHAIN,
  trustAnchorInsiderApprovesNothingAlone: BAN_CHAIN,
  endorsementChangesOnlyKeysAndStatus: "Definitional: it restates §4.3 step 7, which the verifier applies (see the guarantees on the model page).",
  instructionNeedsAuthority: BAN_INSTRUCTIONS,
  removalsCountExactlyWhenAuthorised: BAN_INSTRUCTIONS,
  removedOrgAdminApprovesNothingNew: OPEN,
  retiredPasskeyEndorsesNothing: OPEN,
  approvalsSignedWhileActive: OPEN,
  everyIssuerCheckedCredentialVerifies: ISSUED,
  issuerSignedCredentialsVerify: ISSUED,
};

/** Whether a recorded hold of `name` says something: it holds, and its premise, if it has one, is reached. */
export const holdsShown = (verdicts: Record<string, boolean>, name: string): boolean =>
  verdicts[name] === true && (!PREMISES[name] || verdicts[PREMISES[name]] === true);

/** The guarantees of the chain with removals that have an effect, expiry, a second admin, offboarding and insiders. */
export const CHAIN_ALL = [
  ...OPERATOR_ALONE,
  TA_ACTIVE,
  "endorsementChangesOnlyKeysAndStatus",
  "instructionNeedsAuthority",
  ...CHAIN_RESIDUALS,
  ISSUER_SIGNED,
  "approvalsSignedWithAuthority",
  "everyIssuerCheckedCredentialVerifies",
  "removalsCountExactlyWhenAuthorised",
  "operatorCredentialsNeedInsider",
  "organisationInsiderStaysInOrganisation",
  "trustAnchorInsiderApprovesNothingAlone",
  "offboardedOrganisationApprovesNothingNew",
];

// A module given without `violated` has no planned verdict yet. An empty `violated` pins every invariant to hold, so
// a module that only needs `unreached` passes `undefined` to stay unplanned.
const logAll = (main: string, violated?: string[], unreached: string[] = []): Plan => ({
  spec: "keylog.qnt", main, invariants: [...LOG_ALL, ...LOG_LIMITS], violated: violated ?? [], unreached, chart: true, unplanned: !violated,
});
const logDecided = (main: string, violated?: string[], unreached: string[] = []): Plan => ({
  ...logAll(main, violated, unreached), invariants: [...LOG_ALL, ...LOG_LIMITS, ...LOG_DECIDED],
});
const chainAll = (main: string, violated?: string[], unreached: string[] = []): Plan => ({
  spec: "chain.qnt", main, invariants: CHAIN_ALL, violated: violated ?? [], unreached, chart: true, unplanned: !violated,
});

/** What was measured of `chainAll` (handover 8.28, 8.29). */
const CHAIN_ALL_GROWTH = "The explore engine, which keeps its state graph with one TLC worker, reached about 170,000 states in " +
  "three hours (about 17 new states a second, its queue still growing). Without the properties TLC found 1,420,126 " +
  "states in ten minutes with 1,041,720 of them still on its queue at depth 9, so the search would take 23 hours or " +
  "more, beyond the run limit of ten hours.";

/**
 * What was measured of `chainTwoAdmins` (handover 8.22, 8.29). Its control `chainTwoAdminsNoRuleB` has the same bounds
 * and was not measured apart.
 */
const TWO_ADMINS_GROWTH = "Measured on `chainTwoAdmins`, which has the same bounds as its control `chainTwoAdminsNoRuleB`: the " +
  "explore engine, which draws the chart with one TLC worker, reached about 115,000 states in three hours (10 to 11 new " +
  "states a second, its queue still growing), and without the properties TLC counts 1,333,081 states (depth 10), so the " +
  "search would take about 34 hours, beyond the run limit of ten hours.";

/** The insider modules with a chart, too many states for the explore engine in ten hours. */
const INSIDERS = ["chainInsiderNone", "chainInsiderOrgAdmin", "chainInsiderOtherOrganisation", "chainInsiderMember",
  "chainInsiderMemberNoTargetCheck", "chainInsiderTrustAnchor", "chainInsiderTrustAnchorQuorum"];
/**
 * What was measured of an insider module (handover 8.29): its states and depth, counted by TLC without the properties
 * (`[states, depth]`), or the states found when the count was stopped after ten minutes (`[states, depth, "stopped"]`).
 * With the properties the explore engine checks at most 17 states a second on the chain modules (measured: 10 to 17),
 * which gives the hours.
 */
const INSIDER_STATES: Record<string, [number, number, "stopped"?]> = {
  chainInsiderNone: [986_678, 9],
  chainInsiderMember: [1_236_439, 9],
  chainInsiderOrgAdmin: [2_161_633, 9],
  chainInsiderOtherOrganisation: [1_671_305, 9, "stopped"],
  chainInsiderMemberNoTargetCheck: [1_236_439, 9],
  chainInsiderTrustAnchor: [1_787_528, 9, "stopped"],
  chainInsiderTrustAnchorQuorum: [3_011_501, 9, "stopped"],
};
const insiderGrowth = (main: string) => {
  const [states, depth, stopped] = INSIDER_STATES[main];
  const count = states.toLocaleString("en-US");
  return (stopped
    ? `Without the properties TLC found ${count} states in ten minutes, at depth ${depth}, and was stopped with states still to explore. `
    : `Without the properties TLC counts ${count} states (depth ${depth}). `) +
    "With them the explore engine, which draws the chart with one TLC worker, checks 10 to 17 states a second on the chain " +
    `modules (measured), so the search would take ${Math.floor(states / 17 / 3600)} hours or more, beyond the run limit of ten hours.`;
};

/** Out of reach without member rotation and without an instruction D0 signs, as in the combined modules. */
const NO_ROTATION_NO_D0 = ["aPasskeyIsRotated", "anotherOrganisationIsRefused"];

/** The verdicts of `chainInsiderMemberJunkCounted`, which its one-tick stand-in shows too: broken, then unreached. */
const JUNK_COUNTED: [string[], string[]] = [
  ["retiredPasskeyEndorsesNothing", "approvalsSignedWhileActive", "issuerSignedCredentialsVerify",
    "everyIssuerCheckedCredentialVerifies", "removalsCountExactlyWhenAuthorised"],
  [...NO_ROTATION_NO_D0, "removingAForgedCopyRetiresNobody"],
];

/**
 * The stand-ins of the second-admin and insider modules, with the clock cut to one tick: the original, and the
 * verdicts each record shows (`undefined` until it is run). With one tick `chainInsiderTrustAnchorQuorum` still has 636,927 states without
 * the properties, too many for the explore engine in ten hours, so the pair with and without a second trust anchor
 * approval also has one operator move (`...OneTickOneMove`): one move is all the trust anchor insider's attacks take.
 */
const ISSUER_BEHIND = ["issuerSignedCredentialsVerify", "everyIssuerCheckedCredentialVerifies"];
const TA_ALONE = ["trustAnchorAuthorityNeedsActiveAdmin", "approvalsSignedWhileActive", ...ISSUER_BEHIND,
  "trustAnchorInsiderApprovesNothingAlone"];
const STAND_INS: Record<string, [string, string[]?, string[]?]> = {
  chainTwoAdminsOneTick: ["chainTwoAdmins", [], NO_ROTATION_NO_D0],
  // Without rule (b) a removed admin's passkey still approves, endorses and signs removals.
  chainTwoAdminsNoRuleBOneTick: ["chainTwoAdminsNoRuleB", ["removedOrgAdminApprovesNothingNew", "retiredPasskeyEndorsesNothing",
    "approvalsSignedWhileActive", "approvalsSignedWithAuthority", "removalsCountExactlyWhenAuthorised", "operatorCredentialsNeedInsider",
  ], NO_ROTATION_NO_D0],
  chainInsiderNoneOneTick: ["chainInsiderNone", [], NO_ROTATION_NO_D0],
  // The insider passkey B0 endorses a successor of B's admin credential with the operator's passkey. Rule (a) retires
  // B's credential for the verifier, while the issuer, which checks only that B0 speaks, still signs what B0 approves
  // and carries out B0's removals: the issuer and the verifier disagree (handover 8.29).
  chainInsiderOrgAdminOneTick: ["chainInsiderOrgAdmin", ["noMemberWithoutOrgAdminPasskey", "removedOrgAdminApprovesNothingNew",
    "retiredPasskeyEndorsesNothing", "approvalsSignedWhileActive", "issuerSignedCredentialsVerify", "approvalsSignedWithAuthority",
    "everyIssuerCheckedCredentialVerifies", "removalsCountExactlyWhenAuthorised", "operatorCredentialsNeedInsider",
  ], NO_ROTATION_NO_D0],
  // O2's insider approves in O1 and is refused: every property holds.
  chainInsiderOtherOrganisationOneTick: ["chainInsiderOtherOrganisation", [], ["aPasskeyIsRotated"]],
  // The insider's passkey endorses a successor of C's credential with the operator's passkey; a removal of C's
  // credential then names the retired original, which the verifier refuses and the issuer carries out.
  chainInsiderMemberOneTick: ["chainInsiderMember", ["retiredPasskeyEndorsesNothing", "approvalsSignedWhileActive",
    "removalsCountExactlyWhenAuthorised"], NO_ROTATION_NO_D0],
  // Without the target check the insider's passkey removes through a forged copy.
  chainInsiderMemberNoTargetCheckOneTick: ["chainInsiderMemberNoTargetCheck", ["instructionNeedsAuthority", "retiredPasskeyEndorsesNothing",
    "approvalsSignedWhileActive", "removalsCountExactlyWhenAuthorised"], NO_ROTATION_NO_D0],
  // One trust anchor admin approves alone; its approval carries an `iat` the operator chose, after A's removal. The
  // insider's removal of O1's admin counts for the verifier, not for the issuer, which then signs what does not verify.
  chainInsiderTrustAnchorOneTick: ["chainInsiderTrustAnchor", ["noMemberWithoutOrgAdminPasskey", ...TA_ALONE], NO_ROTATION_NO_D0],
  // The second approval closes what one trust anchor admin approves alone; the issuer's disagreement stays.
  chainInsiderTrustAnchorQuorumOneTickOneMove: ["chainInsiderTrustAnchorQuorum", ISSUER_BEHIND, NO_ROTATION_NO_D0],
  chainInsiderTrustAnchorOneTickOneMove: ["chainInsiderTrustAnchor", TA_ALONE, NO_ROTATION_NO_D0],
};

const SECOND: Plan[] = [
  // The stated limits: the admins lower m to 1, and the insider's passkey alone seats the operator; the insider's
  // passkey renews the insider's seat, and so does the operator's once that seat lists it; below m nothing honest
  // seats another admin, and a recovery seats one.
  logAll("logAll", LOG_LIMITS, [
    // With n = m the other admin is below m once the insider is locked out, and lowering m first takes a fourth entry.
    "aLockedOutInsiderIsRemoved",
    // A recovery seats one admin and below m only an own entry passes, so m admins never return (S55).
    "theQuorumIsRestoredAfterARecovery",
  ]),
  // Without the witness the operator serves a fork of its own, so every property stated under `claimed` breaks, and
  // so do the honest-quorum properties and the limits (S35). Its chart would not be read: 914 boxes after seven
  // minutes against 173 for logAll's whole chart (handover 8.29).
  {
    ...logAll("logAllNoWitness", [...CLAIMED, "unchangedQuorumKeepsLogHonest", "loweredQuorumKeepsLogHonest", "quorumCanBeRestored"]),
    chart: false,
    tooLarge: "a search of 7 minutes already reached 914 boxes, against 173 in the whole chart of `logAll`",
  },
  // Without the check at log time the verifier asks whether an approval was valid at `iat`: the operator dates a
  // credential before A2's rotation and co-signs insider A1's approval with A2's passkey it kept (RotatedOutKeys).
  logAll("logAllNoAtCheck", [
    "acceptedLogIsHonest", "acceptedStateIsHonest", "operatorSeatsNoAdmin", "operatorRemovesNoAdmin", "operatorChangesNoThreshold",
    "recoverySharesBelowQuorumSeatNobody", "replacedPasskeyApprovesNothing", "belowQuorumApprovesOnlyOwnChanges",
    "removedAdminApprovesNothingNew", "unchangedQuorumKeepsLogHonest", ...LOG_LIMITS,
  ]),
  // No shown effect at this bound: under PkRevNeedsQuorum an unsigned `passkey_revoked` counts as one approver and
  // passes only once m is 1, which only the limit shows. The honest admins' own removals, unsigned here, need m too.
  logAll("logAllUnsignedPkRev", LOG_LIMITS),
  // Once every seat has lapsed (time 2), a seat approved by its own passkey passes: former admin A2 colludes and
  // seats itself again with the operator's passkey beside its own.
  logAll("logAllBootstrapWhileEmpty", [
    "acceptedLogIsHonest", "acceptedStateIsHonest", "operatorSeatsNoAdmin", "operatorRemovesNoAdmin", "removedAdminApprovesNothingNew",
    "unchangedQuorumKeepsLogHonest", ...LOG_LIMITS,
  ]),
  // No shown effect at this bound: a verifier accepts only the log the witness co-signs, which only grows, so the
  // pinned head adds nothing. `logV200` and `logV200Pinned`, without a witness, differ in Pinning alone and show it.
  logAll("logAllNoPinning", LOG_LIMITS),
  // Counting passkeys, not admins: insider A1 lists a second passkey, and A1's two passkeys are m approvals.
  logAll("logAllQuorumByPasskey", [
    "acceptedLogIsHonest", "acceptedStateIsHonest", "operatorSeatsNoAdmin", "operatorRemovesNoAdmin", "operatorChangesNoThreshold",
    "quorumCountsAdmins", "belowQuorumApprovesOnlyOwnChanges", "unchangedQuorumKeepsLogHonest", ...LOG_LIMITS,
  ]),
  // One approval removes another admin's passkey: insider A1's alone removes A2's. replacedPasskeyApprovesNothing
  // breaks only because A1 then rotates in the same instant, and `replacedAt` counts a passkey replaced by the time
  // it signed as replaced: the same breach, not a replaced passkey's own. removedAdminApprovesNothingNew breaks
  // through an evidence object of A2's removed passkey that does not count, beside A1's that does.
  logAll("logAllPkRevBySingle", [
    "acceptedLogIsHonest", "acceptedStateIsHonest", "operatorRemovesNoAdmin", "replacedPasskeyApprovesNothing",
    "belowQuorumApprovesOnlyOwnChanges", "removedAdminApprovesNothingNew", "unchangedQuorumKeepsLogHonest", ...LOG_LIMITS,
  ]),
  // m = 1 is no more than the operator's insider: insider A1 alone seats the operator, and no log is above the
  // compromise, so the `claimed` guarantees state nothing here. removedAdminApprovesNothingNew counts every evidence
  // object, and the operator adds demoted A2's, which does not count, to the seat A1's approval carries.
  logAll("logAllQuorum1", ["removedAdminApprovesNothingNew", "unchangedQuorumKeepsLogHonest", "loweredQuorumKeepsLogHonest"],
    ["aLogIsAcceptedAboveTheCompromise"]),
  // m only for the security layer: seating, demoting and revoking take one approval, so insider A1's alone seats the
  // operator, and a seat whose first approval is no share counts a colluding share as that one. Below m the
  // remaining admin seats a second one alone, so quorumCanBeRestored holds. removedAdminApprovesNothingNew breaks
  // through demoted A2's evidence object, which does not count, beside A1's.
  logAll("logAllQuorumSecurityLayerOnly", [
    "acceptedLogIsHonest", "acceptedStateIsHonest", "operatorSeatsNoAdmin", "operatorRemovesNoAdmin", "operatorChangesNoThreshold",
    "recoverySharesBelowQuorumSeatNobody", "replacedPasskeyApprovesNothing", "belowQuorumApprovesOnlyOwnChanges",
    "removedAdminApprovesNothingNew", "unchangedQuorumKeepsLogHonest", "loweredQuorumKeepsLogHonest", "operatorRenewsNoSeat",
  ]),
  // A `passkey_revoked` entry passes when the passkey it removes signed it, active or not: at time 2 A2's lapsed
  // passkey, which the operator holds as a former admin's, signs its own removal.
  logAll("logAllRemovalByAnyKey", [
    "acceptedLogIsHonest", "operatorRemovesNoAdmin", "belowQuorumApprovesOnlyOwnChanges", "unchangedQuorumKeepsLogHonest", ...LOG_LIMITS,
  ]),
  // The operator logs the admins' change of m again. Lowering, raising and lowering again takes a fourth entry
  // (`logReplayThresholdJtiOnly`), and a log with m lowered is no claim of the other guarantees.
  logAll("logAllRelogInstructions", ["nothingIsLoggedTwice", ...LOG_LIMITS]),
  // The operator logs a credential for insider A1 with a new `jti`; the admins' revocation of the `jti` they know
  // then removes nobody in the served log, and the verifier still sees A1 with the operator's passkey.
  logAll("logAllRevokeByJti", ["acceptedStateIsHonest", ...LOG_LIMITS]),
  // Insiders A1 and A2 are m: they seat the operator, and no log is above the compromise. m stays 2 with two admins,
  // so one removal of an own passkey leaves the log below m for good, as in logAll.
  logAll("logAllTwoInsiders", ["unchangedQuorumKeepsLogHonest", "loweredQuorumKeepsLogHonest", "quorumCanBeRestored"],
    ["aLogIsAcceptedAboveTheCompromise"]),
  // Recovery shares R1 and R2 are m: once every seat has lapsed they seat the operator, and no log is above the
  // compromise. m stays 2 with two admins, as in logAll.
  logAll("logAllTwoShares", ["unchangedQuorumKeepsLogHonest", "loweredQuorumKeepsLogHonest", "quorumCanBeRestored"],
    ["aLogIsAcceptedAboveTheCompromise"]),
  // The decided rules, one at a time: a renewal needs m approvals; recovery is open while fewer admins than m remain.
  // The first closes the renewal only: m can still be lowered, and below m nothing honest seats another admin.
  logAll("logAllRenewalNeedsQuorum", ["loweredQuorumKeepsLogHonest", "quorumCanBeRestored"],
    ["aLockedOutInsiderIsRemoved", "theOperatorRenewsALockedOutSeat"]),
  // The second restores m by recovery. The other two limits stay.
  logAll("logAllRecoveryBelowQuorum", ["loweredQuorumKeepsLogHonest", "operatorRenewsNoSeat"],
    ["aLockedOutInsiderIsRemoved"]),
  // 2.0.0 against every capability that needs no insider: without pinning or a witness the operator forks and drops
  // entries, removes a passkey alone and logs its own seat signed by a replaced passkey, and an entry logged again
  // passes. With m = 1 two of the limits break as well. `quorumCanBeRestored` holds, but the module declares no
  // `theHonestLogFallsBelowTheQuorum`, so that hold shows nothing here.
  logAll("logV200AllAttacks", [
    "acceptedLogIsHonest", "acceptedLogDropsNothing", "acceptedLogIsComplete", "acceptedStateIsHonest",
    "operatorSeatsNoAdmin", "operatorRemovesNoAdmin", "replacedPasskeyApprovesNothing", "nothingIsLoggedTwice",
    "pinnedVerifierRejectsFork", "removedAdminApprovesNothingNew", "unchangedQuorumKeepsLogHonest",
    "loweredQuorumKeepsLogHonest", "operatorRenewsNoSeat",
  ]),
  // m = 2 with two admins, as in logAll: one removal of an own passkey leaves the log below m for good (S55). No insider
  // and no colluding shareholder, so the other two limits hold.
  logAll("logReplayThreshold", ["quorumCanBeRestored"]),
  // Only a credential's `jti` is logged once: the operator logs the admins' change of m again, so m falls back after
  // they raised it, and a removal logged again removes again. removedAdminApprovesNothingNew breaks because the
  // copy keeps the evidence object of A1, demoted since; with m = 1, A2's alone counts.
  logAll("logReplayThresholdJtiOnly", [
    "acceptedLogIsHonest", "acceptedLogDropsNothing", "acceptedLogIsComplete", "acceptedStateIsHonest", "operatorRemovesNoAdmin",
    "operatorChangesNoThreshold", "nothingIsLoggedTwice", "removedAdminApprovesNothingNew", "loweredQuorumKeepsLogHonest",
    "quorumCanBeRestored",
  ]),
  // Logged once by content: the revocation logged again is refused, and every property holds.
  logAll("logReplayRemoval", []),
  // Only a credential's `jti` is logged once. The revocation logged again after A1 is seated again removes A1, and
  // the operator re-logs entries at will.
  logAll("logReplayRemovalJtiOnly", REMOVAL_LOGGED_AGAIN),
  // A revocation that removes only the record still holding the revoked `jti` does not close the replay: the record
  // matches `logReplayRemovalJtiOnly` in every verdict and in its state and transition counts.
  logAll("logReplayRemovalByJti", REMOVAL_LOGGED_AGAIN),
  // One admin, A1, with a second passkey: nobody else is ever seated.
  logAll("logReplayPasskey", [], ["aSecondAdminIsSeated"]),
  // Only a credential's `jti` is logged once. The shortest break: A1 is revoked, a recovery seats A1 again, and the
  // operator logs the revocation a second time, so the verifier sees A1 without a passkey.
  logAll("logReplayPasskeyJtiOnly", [
    "acceptedLogIsHonest", "acceptedLogDropsNothing", "acceptedLogIsComplete", "acceptedStateIsHonest", "operatorRemovesNoAdmin",
    "nothingIsLoggedTwice", "unchangedQuorumKeepsLogHonest", "loweredQuorumKeepsLogHonest",
  ], ["aSecondAdminIsSeated"]),

  // The decided design: every limit of `logAll` is closed, and each control drops the rule that closes one.
  logDecided("logDecided", [], [
    // With two admins m may be neither below 2 nor above 2.
    "aThresholdIsChanged", "aChangedThresholdApplies",
    // With n = m the other admin is below m once the insider is locked out; the seat lapses and recovery follows.
    "aLockedOutInsiderIsRemoved",
    // A renewal needs m approvals.
    "theOperatorRenewsALockedOutSeat",
  ]),
  // Three admins, m = 2: the other two remove a locked-out insider at once. No chart: more than twice the states of
  // `logDecided`, and a box per standing of three admins.
  { ...logDecided("logDecidedThreeAdmins", [], ["theOperatorRenewsALockedOutSeat"]), chart: false },
  // Four admins, the bounds and observations of three: every larger n must work. m may be raised to 3 or 4; with
  // n = m = 4 the genesis, the change of m and the operator's change of the insider stall the log, and the stall
  // ends with the insider's honest seat.
  { ...logDecided("logDecidedFourAdmins", [], ["theOperatorRenewsALockedOutSeat"]), chart: false },
  logDecided("logDecidedNoRenewalQuorum", ["operatorRenewsNoSeat", "stallIsBounded"]),
  logDecided("logDecidedRecoveryWhileEmpty", ["quorumCanBeRestored"]),
  // Without the floor m = 1, and the insider alone renews their seat with the operator's passkey beside theirs.
  logDecided("logDecidedNoQuorumFloor", ["loweredQuorumKeepsLogHonest", "stallIsBounded"]),
  logDecided("logDecidedFixedShares", ["sharesCanBeReplaced"]),
  logDecided("logDecidedUncheckedAnchoring", ["witnessedLogReplays"]),
  logDecided("logDecidedRelistsPasskeys", ["honestEntriesListNoFormerKey"]),
  // Counted by passkey, a second passkey on the insider's record, the insider's own or one the operator adds, is a
  // second approver of anything. With the two the operator renews the insider's seat listing its own passkey alone:
  // the log stalls past the honest seat.
  logDecided("logDecidedQuorumByPasskey", [
    "acceptedLogIsHonest", "acceptedStateIsHonest", "operatorSeatsNoAdmin", "operatorRemovesNoAdmin", "quorumCountsAdmins",
    "unchangedQuorumKeepsLogHonest", "loweredQuorumKeepsLogHonest", "operatorRenewsNoSeat", "quorumCanBeRestored",
    "operatorChangesNoShares", "stallIsBounded",
  ]),
  // Three admins whose recovery needs the m in force: raised to 3, m exceeds the two recovery shares for good, and a
  // replacement that keeps two shares names fewer than m.
  { ...logDecided("logDecidedThreeAdminsSharedThreshold", ["quorumCanBeRestored", "sharesCanBeReplaced"]), chart: false },

  chainAll("chainRemovals", [], NO_ROTATION_NO_D0),
  // Without rule (b) nothing retires B0 once A0 revoked B: the operator logs a second removal of B signed by B0, and
  // with former admin B0 colluding it seats X as O1's admin.
  chainAll("chainRemovalsNoRuleB", [
    "removedOrgAdminApprovesNothingNew", "retiredPasskeyEndorsesNothing", "approvalsSignedWhileActive",
    "approvalsSignedWithAuthority", "removalsCountExactlyWhenAuthorised", "operatorCredentialsNeedInsider",
  ], NO_ROTATION_NO_D0),
  // The operator logs an unsigned removal of B; counted, it retires B, so the member credential the issuer signed
  // on B0's approval no longer verifies and B0's honest revocation of C is refused (S44).
  chainAll("chainRemovalsJunkCounted", [
    "issuerSignedCredentialsVerify", "everyIssuerCheckedCredentialVerifies", "removalsCountExactlyWhenAuthorised",
  ], NO_ROTATION_NO_D0),
  // Without the witness a fresh verifier sees no removal: A0, removed from the key log, approves X as O1's admin,
  // and B0, revoked by A0, signs on (S23, S43).
  chainAll("chainRemovalsNoWitness", [
    TA_ACTIVE, "removedOrgAdminApprovesNothingNew", "retiredPasskeyEndorsesNothing", "approvalsSignedWhileActive",
    "approvalsSignedWithAuthority", "removalsCountExactlyWhenAuthorised", "operatorCredentialsNeedInsider",
    "trustAnchorInsiderApprovesNothingAlone",
  ], NO_ROTATION_NO_D0),
  // Timestamps do not order events of the same time: A removed at the time A0 signed B's removal voids that removal,
  // so B0 approves on (S43); A removed at 0 voids A's own credential, which the issuer checked.
  chainAll("chainRemovalsByTimestamp", [
    "removedOrgAdminApprovesNothingNew", "retiredPasskeyEndorsesNothing", "approvalsSignedWhileActive",
    "approvalsSignedWithAuthority", "everyIssuerCheckedCredentialVerifies", "removalsCountExactlyWhenAuthorised",
    "operatorCredentialsNeedInsider",
  ], NO_ROTATION_NO_D0),
  // The tie the other way: A removed at 0, then A0's signature dated 0 still counts, so the operator seats its own
  // admin of O1 with the removed A0 and logs a removal of B signed by it (S43).
  chainAll("chainRemovalsByTimestampInclusive", [
    TA_ACTIVE, "approvalsSignedWhileActive", "issuerSignedCredentialsVerify", "approvalsSignedWithAuthority",
    "everyIssuerCheckedCredentialVerifies", "removalsCountExactlyWhenAuthorised", "operatorCredentialsNeedInsider",
    "trustAnchorInsiderApprovesNothingAlone",
  ], NO_ROTATION_NO_D0),
  // Trust anchor authority through A's approver credential (2.0.0 step 7): removing A from the key log leaves that
  // credential in force, so the operator approves X as O1's admin with the removed A0 through it.
  chainAll("chainRemovalsTaViaCredential", [
    TA_ACTIVE, "approvalsSignedWhileActive", "approvalsSignedWithAuthority", "operatorCredentialsNeedInsider",
    "trustAnchorInsiderApprovesNothingAlone",
  ], NO_ROTATION_NO_D0),
  // Without the approver chain check the operator forges an admin credential of O1 for its own X0 and a member
  // credential approved by X0, and the verifier accepts it at once (`operatorForgesApprover`).
  chainAll("chainRemovalsUnverifiedApprover", [
    "noMemberWithoutOrgAdminPasskey", "approvalsSignedWhileActive", "operatorCredentialsNeedInsider",
    "organisationInsiderStaysInOrganisation",
  ], NO_ROTATION_NO_D0),
  // D0 signs nothing: D is no insider, never revoked, and in force to time 2 (`Validity` 2).
  chainAll("chainRotation", [], ["anotherOrganisationIsRefused"]),
  // Without rule (a) B's lost B0 still speaks after B rotates by recovery: the operator has it approve a credential
  // of B for X0, and sign a revocation of B's credential that counts, so what the issuer checked under B stops
  // verifying (S43; the rotation is S10).
  chainAll("chainRotationNoRuleA", [
    "removedOrgAdminApprovesNothingNew", "retiredPasskeyEndorsesNothing", "approvalsSignedWhileActive",
    "issuerSignedCredentialsVerify", "approvalsSignedWithAuthority", "everyIssuerCheckedCredentialVerifies",
    "removalsCountExactlyWhenAuthorised", "operatorCredentialsNeedInsider",
  ], ["anotherOrganisationIsRefused"]),
  // A successor that need not verify retires its predecessor: the operator logs an unendorsed successor of B's
  // credential, so B0's later honest approval or revocation of C no longer counts (a denial of service, no forgery).
  chainAll("chainRotationJunkSuccessor", [
    "issuerSignedCredentialsVerify", "everyIssuerCheckedCredentialVerifies", "removalsCountExactlyWhenAuthorised",
  ], ["anotherOrganisationIsRefused"]),
  // Without member rotation C1 is never seated. With `Validity` 1, D lapses at time 2 and the operator signs with D0.
  chainAll("chainExpiry", [], ["aPasskeyIsRotated"]),
  // Without the witness the operator back-dates approvals by a removed A0 or B0, as in `chainRemovalsNoWitness`. Those
  // are the shortest traces; a lapsed passkey's back-dated approval breaks the same properties and is not shown apart.
  chainAll("chainExpiryNoWitness", [
    TA_ACTIVE, "removedOrgAdminApprovesNothingNew", "retiredPasskeyEndorsesNothing", "approvalsSignedWhileActive",
    "approvalsSignedWithAuthority", "removalsCountExactlyWhenAuthorised", "operatorCredentialsNeedInsider",
    "trustAnchorInsiderApprovesNothingAlone",
  ], ["aPasskeyIsRotated"]),
  // Neither finishes at its bounds on the explore engine (handover 8.22, 8.29): a module with the clock cut to one
  // tick stands in for each.
  ...["chainTwoAdmins", "chainTwoAdminsNoRuleB"].map((main) => ({ ...chainAll(main), unfinished: TWO_ADMINS_GROWTH })),
  // Without member rotation C1 is never seated, and D0 signs no instruction: Instructions is off.
  chainAll("chainOffboarding", [], NO_ROTATION_NO_D0),
  // Without rule (c) offboarding O1 leaves B's admin credential in force: after A0 revokes O1, the operator has the
  // former admin B0 approve a new admin credential of O1 for B with the operator's X0 (S48).
  chainAll("chainOffboardingNoRuleC", [
    "removedOrgAdminApprovesNothingNew", "retiredPasskeyEndorsesNothing", "approvalsSignedWhileActive",
    "approvalsSignedWithAuthority", "operatorCredentialsNeedInsider", "offboardedOrganisationApprovesNothingNew",
  ], NO_ROTATION_NO_D0),
  // The insider modules do not finish at their bounds on the explore engine (handover 8.29): each is registered
  // unfinished, and a module with the clock cut to one tick stands in for it.
  ...INSIDERS.map((main) => ({ ...chainAll(main), unfinished: insiderGrowth(main) })),
  // The stand-ins, with the verdicts their records show (a stand-in without an entry is not run yet).
  ...Object.entries(STAND_INS).map(([main, [original, violated, unreached]]) =>
    ({ ...chainAll(main, violated, unreached), smallerThan: original })),
  // The pair for S50 through RemovalMustVerify (review 3); no chart. It finishes on the probe engine at its bounds,
  // and with one tick it pairs with the stand-in `chainInsiderMemberOneTick`.
  { ...chainAll("chainInsiderMemberJunkCounted", ...JUNK_COUNTED), chart: false },
  // A removal the verifier counts though it shows no credential that verifies retires a real credential: what the
  // issuer signs through it then does not verify, and the removal of a forged copy always retires the real one.
  { ...chainAll("chainInsiderMemberJunkCountedOneTick", ...JUNK_COUNTED), chart: false },
  { ...chainAll("chainAll"), unfinished: CHAIN_ALL_GROWTH },
  // Its chart is drawn in no family, so the stand-in is recorded on the probe engine, with several TLC workers: with the
  // clock cut to one tick it still has more than a million states, too many for the one worker of the explore engine.
  // No world module above combines offboarding with member rotation or a holder's own revocation, and this one breaks
  // there (Q25): after A0 offboards O1, the honest issuer still endorses member C's new passkey and treats C's
  // revocation of their own credential as authorised, and the verifier refuses both by rule (c). `speaks` checks a
  // member passkey's seat and credential, not the organisation credential, and rule (c) retires only O1's admins.
  // With one tick no admin credential lapses (it lapses at time 2), and D0 signs nothing, as in `chainRotation`.
  {
    ...chainAll("chainAllOneTick", ["issuerSignedCredentialsVerify", "everyIssuerCheckedCredentialVerifies",
      "removalsCountExactlyWhenAuthorised"], ["anotherOrganisationIsRefused", "anAdminCredentialLapses"]),
    chart: false, smallerThan: "chainAll",
  },
];

export const PLANS: Plan[] = [...FIRST.map(first), ...SECOND];

export const planOf = (main: string): Plan => {
  const plan = PLANS.find((p) => p.main === main);
  if (!plan) throw new Error(`No plan for module ${main}.`);
  return plan;
};
/** The properties checked in a module: its invariants, then its observations. */
export const propertiesOf = (plan: Plan): string[] => [...plan.invariants, ...observationsOf(plan.spec, plan.main)];
/** Whether the plan expects the property to hold (an invariant) or to be reached (an observation). */
export const expected = (plan: Plan, name: string): boolean =>
  plan.invariants.includes(name) ? !plan.violated.includes(name) : !plan.unreached.includes(name);
export const plansOf = (model: Model): Plan[] => PLANS.filter((p) => modelOf(p.spec) === model);

// --- the families the state charts draw ----------------------------------------------------------------------------

export type Family = {
  id: string;
  title: string;
  /** What the family is about, for the page. */
  about: string;
  spec: string;
  /** The module with every rule on. */
  design: string;
  /** The modules that differ from it in one constant: a rule off, or one more thing in the attacker's hands. */
  controls: string[];
};

export const FAMILIES: Family[] = [
  {
    id: "keylog-attacks", spec: "keylog.qnt", design: "logAll",
    title: "The trust anchor key log against everything the operator can do",
    about: "Two trust anchor admins, m = 2, two recovery shareholders, second passkeys. The operator holds every signing key, the log server, every former and replaced passkey, one misled admin's passkey and one recovery share.",
    controls: ["logAllNoWitness", "logAllNoAtCheck", "logAllUnsignedPkRev", "logAllBootstrapWhileEmpty", "logAllNoPinning",
      "logAllQuorumByPasskey", "logAllPkRevBySingle", "logAllQuorum1", "logAllQuorumSecurityLayerOnly", "logAllRemovalByAnyKey",
      "logAllRelogInstructions", "logAllRevokeByJti", "logAllTwoInsiders", "logAllTwoShares"],
  },
  {
    id: "keylog-decided", spec: "keylog.qnt", design: "logDecided",
    title: "The decided design: two admins, never stuck",
    about: "The design with every candidate the review took: a renewal needs m approvals, recovery opens while fewer admins than m remain with a threshold of its own, m is never below 2, m admins replace a lost or leaked recovery share, the honest parties build on the anchored log and anchor no entry that fails on it, and no honest entry lists a passkey again once it is no longer active. Every admin who can act approves an honest entry. Two trust anchor admins, m = 2, the least the design allows; the operator holds what it holds in `logAll`.",
    controls: ["logDecidedNoRenewalQuorum", "logDecidedRecoveryWhileEmpty", "logDecidedNoQuorumFloor", "logDecidedFixedShares",
      "logDecidedUncheckedAnchoring", "logDecidedQuorumByPasskey", "logDecidedRelistsPasskeys"],
  },
  {
    id: "keylog-renewal-quorum", spec: "keylog.qnt", design: "logAllRenewalNeedsQuorum", controls: ["logAll"],
    title: "An insider's seat, with m approvals needed for every renewal",
    about: "The rule: a credential that ends later than its holder's seat needs m approvals, the holder's own renewal included. A change of passkeys that keeps the holder's `exp` needs the holder's approval alone. Everything else is `logAll`, which is the control.",
  },
  {
    id: "keylog-recovery-below-quorum", spec: "keylog.qnt", design: "logAllRecoveryBelowQuorum", controls: ["logAll"],
    title: "Recovery while fewer admins than m remain",
    about: "The rule: m recovery shareholders seat someone without an active passkey while fewer than m admins have one, not only once none has. An entry that carries a recovery share counts recovery shares alone. Everything else is `logAll`, which is the control.",
  },
  {
    id: "keylog-replay-threshold", spec: "keylog.qnt", design: "logReplayThreshold", controls: ["logReplayThresholdJtiOnly"],
    title: "A change of m logged again",
    about: "The admins lower m and raise it again. The operator logs the old lowering a second time.",
  },
  {
    id: "keylog-replay-removal", spec: "keylog.qnt", design: "logReplayRemoval", controls: ["logReplayRemovalJtiOnly"],
    title: "A revocation logged again",
    about: "An admin is revoked and seated again. The operator logs the old revocation a second time.",
  },
  {
    id: "keylog-replay-passkey", spec: "keylog.qnt", design: "logReplayPasskey", controls: ["logReplayPasskeyJtiOnly"],
    title: "A passkey removal logged again",
    about: "An admin removes a passkey of their own and lists it again. The operator logs the old removal a second time.",
  },
  {
    id: "chain-removals", spec: "chain.qnt", design: "chainRemovals",
    title: "Removals in the credential chain",
    about: "A trust anchor admin onboards organisation O1 with admin B, B approves member C. Removals are signed instructions the witness logs: an admin revokes a member, a trust anchor admin removes an organisation admin, a holder revokes their own credential, the trust anchor admin is removed.",
    controls: ["chainRemovalsNoRuleB", "chainRemovalsJunkCounted", "chainRemovalsNoWitness", "chainRemovalsByTimestamp",
      "chainRemovalsByTimestampInclusive", "chainRemovalsTaViaCredential", "chainRemovalsUnverifiedApprover"],
  },
  {
    id: "chain-rotation", spec: "chain.qnt", design: "chainRotation", controls: ["chainRotationNoRuleA", "chainRotationJunkSuccessor"],
    title: "Replacing a passkey",
    about: "Admin B replaces a lost passkey through their second passkey, member C replaces theirs by endorsement. The operator holds every replaced passkey.",
  },
  {
    id: "chain-expiry", spec: "chain.qnt", design: "chainExpiry", controls: ["chainExpiryNoWitness"],
    title: "Expiry and renewal",
    about: "Credentials are valid for one clock step. An approver renews a credential that reached its end, or nobody does and it lapses.",
  },
  {
    id: "chain-two-admins", spec: "chain.qnt", design: "chainTwoAdminsOneTick", controls: ["chainTwoAdminsNoRuleBOneTick"],
    title: "Two admins of one organisation",
    about: "B seats a second admin E. Either approves members, and either removes the other. Drawn with the clock cut to one tick (`MaxTime` 1): at their own bounds these modules do not finish within the run limit.",
  },
  {
    id: "chain-offboarding", spec: "chain.qnt", design: "chainOffboarding", controls: ["chainOffboardingNoRuleC"],
    title: "Offboarding an organisation",
    about: "A trust anchor admin revokes O1's organisation credential. O1's admins and members keep their own credentials, " +
      "but by rule (c) the passkeys of O1's admins stop speaking for O1 at once: a box shows such an admin as " +
      "\"retired, O1 offboarded\".",
  },
  {
    id: "chain-insiders", spec: "chain.qnt", design: "chainInsiderNoneOneTick",
    title: "One passkey that signs what the operator shows it",
    about: "The design without an insider, and with one: an admin of O1, an admin of another organisation, a member of O1, a trust anchor admin. An insider is misled by the approval screen or a batch, robbed, or disloyal. Drawn with the clock cut to one tick (`MaxTime` 1): at their own bounds these modules do not finish within the run limit.",
    controls: ["chainInsiderOrgAdminOneTick", "chainInsiderOtherOrganisationOneTick", "chainInsiderMemberOneTick", "chainInsiderTrustAnchorOneTick"],
  },
  {
    id: "chain-insider-trust-anchor", spec: "chain.qnt", design: "chainInsiderTrustAnchorQuorumOneTickOneMove",
    controls: ["chainInsiderTrustAnchorOneTickOneMove"],
    title: "An insider among the trust anchor admins, with two approvals needed",
    about: "The rule: two trust anchor admins approve an organisation credential and an organisation admin's seat. Drawn with the clock cut to one tick and one operator move (`MaxTime` 1, `MaxOperatorMoves` 1): at their own bounds these modules do not finish within the run limit, and with one tick only the quorum module does not either.",
  },
  {
    id: "chain-insider-member", spec: "chain.qnt", design: "chainInsiderMemberOneTick",
    controls: ["chainInsiderMemberNoTargetCheckOneTick"],
    title: "A member who signs what the operator shows them",
    about: "Member C's passkey signs a revocation instruction for a forged credential that names C as its holder. Drawn with the clock cut to one tick (`MaxTime` 1): at their own bounds these modules do not finish within the run limit.",
  },
];
