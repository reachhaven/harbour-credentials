/**
 * Checks every module of keylog.qnt and chain.qnt exhaustively with TLC and
 * compares each verdict with the expected one below; writes the property
 * tables, the scenario catalogue and the design matrix into README.md and
 * docs/specs/passkey-evidence-model.md (`MVES_UPDATE=1`, which also records
 * the numbers in results.json) or fails while they are stale. Fails before
 * any run when a scenario has no checked property or a checked property has
 * no scenario.
 * Usage: `corepack yarn node models/check.mts [module ...]`.
 */

import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { evidenceTable, formatCounterexample, updateDocument, verify } from "@reachhaven/mves-check";

import { catalogueTable, checkCatalogue, checkShown, type Model } from "./scenarios.mts";

const here = (name: string) => fileURLToPath(new URL(name, import.meta.url));
const README = here("README.md");
const PAGE = here("../../../../docs/specs/passkey-evidence-model.md");
const RESULTS = here("results.json");

type Features = { mOfN: string; witness: boolean; orgLogs: boolean; crset: string; verifier: string; rules: string };
/**
 * A module's plan: the properties that must break (`violated`), the residuals checked beside its invariants
 * (`extra`), the observations its switches make unreachable (`unreached`), the properties its switches leave
 * unexercised, which are neither checked nor counted (`notExercised`), and, for a negative control, the only
 * properties it checks (`only`).
 */
type Plan = {
  spec: string; main: string; violated: string[]; extra?: string[]; features?: Features; unreached?: string[];
  notExercised?: string[]; only?: string[];
};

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
const LOG_RESIDUAL = "removalNotYetSeenIsWithheld";
const CHAIN_RESIDUALS = ["removedOrgAdminApprovesNothingNew", "retiredPasskeyEndorsesNothing", "approvalsSignedWhileActive"];
const CRSET = [...CHAIN_RESIDUALS, "publishedRevocationIsHonoured"];
const [, RETIRED, BACKDATED] = CHAIN_RESIDUALS;
const TA_ACTIVE = "trustAnchorAuthorityNeedsActiveAdmin";
const PUBLISHED = "publishedRevocationIsHonoured";
const ISSUER_SIGNED = "issuerSignedCredentialsVerify";
const RULES_EXTRA = [...CHAIN_RESIDUALS, ISSUER_SIGNED];
const NO_AT_CHECK = ["removedAdminApprovesNothingNew", LOG_RESIDUAL];
const OPERATOR_ALONE = ["noMemberWithoutOrgAdminPasskey", "noOrganisationWithoutTrustAnchorPasskey"];
/** Instructions and member rotation stay in the 2.0.0 and `chainDesign*` modules; the combined ones switch them off. */
const SWITCHED_OFF = ["aPasskeyIsRotated", "aHolderRevokes", "anotherOrganisationIsRefused"];
const NO_INSTRUCTIONS = ["instructionNeedsAuthority"];
/** m-of-n observations that need m > 1: a quorum seat, and a change of m (the honest actions change it to 1). */
const NEEDS_QUORUM = ["aSeatIsApprovedByQuorum", "aThresholdIsChanged", "aChangedThresholdApplies"];

const log = (main: string, violated: string[], mOfN: string, witness: boolean, unreached?: string[]): Plan => ({
  spec: "keylog.qnt", main, extra: [LOG_RESIDUAL], violated, unreached,
  features: { mOfN, witness, orgLogs: false, crset: "", verifier: "pinned", rules: "" },
});
const chain = (main: string, violated: string[], f: Omit<Features, "mOfN">, extra = CHAIN_RESIDUALS): Plan => ({
  spec: "chain.qnt", main, extra, violated, features: { mOfN: "", ...f }, unreached: SWITCHED_OFF,
  notExercised: NO_INSTRUCTIONS,
});
const cadence = "cadence, pinned";
const control = (plan: Plan): Plan => ({ ...plan, only: plan.violated });
const none = { witness: false, orgLogs: false, crset: "", rules: "" };

/** Each module, the residual properties checked beside its invariants, and which properties must break. */
const PLANS: Plan[] = [
  { spec: "keylog.qnt", main: "logV200", extra: [LOG_RESIDUAL], violated: [...LOG_GUARANTEES, LOG_RESIDUAL] },
  { spec: "keylog.qnt", main: "logV200Pinned", violated: ["operatorAloneSeatsNoAdmin", "operatorAloneCannotEmptyAdmins", "removedAdminApprovesNothingNew"] },
  { spec: "keylog.qnt", main: "logV200PinnedSignedRemovals", violated: ["operatorAloneSeatsNoAdmin", "removedAdminApprovesNothingNew"] },
  { spec: "keylog.qnt", main: "logDesignRecovery", extra: [LOG_RESIDUAL], violated: [LOG_RESIDUAL] },
  { spec: "keylog.qnt", main: "logDesignGenesisOnly", extra: ["noRecoveryAfterAllAdminsLost", LOG_RESIDUAL], violated: [LOG_RESIDUAL] },
  { spec: "keylog.qnt", main: "logDesignNoAtCheck", violated: ["removedAdminApprovesNothingNew"] },
  { spec: "chain.qnt", main: "chainAt82c4c76", extra: CHAIN_RESIDUALS, violated: [TA_ACTIVE, "instructionNeedsAuthority", ...CHAIN_RESIDUALS] },
  { spec: "chain.qnt", main: "chainV200", extra: CHAIN_RESIDUALS, violated: [TA_ACTIVE, ...CHAIN_RESIDUALS] },
  { spec: "chain.qnt", main: "chainV200NoTargetCheck", violated: [TA_ACTIVE, "instructionNeedsAuthority"] },
  { spec: "chain.qnt", main: "chainDesign", extra: CHAIN_RESIDUALS, violated: CHAIN_RESIDUALS },
  { spec: "chain.qnt", main: "chainDesignOrgLogs", extra: CHAIN_RESIDUALS, violated: [RETIRED, BACKDATED] },

  log("logCombinedMinimal", [LOG_RESIDUAL], "1", false),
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
  control(chain("chainUnverifiedApprover", OPERATOR_ALONE, { ...none, verifier: "fresh", rules: "approver chain not verified" })),
];

/** The observations a module declares: those of the shared module and its own. */
const observationsOf = (spec: string, main: string): string[] => {
  const text = readFileSync(here(spec), "utf8");
  const shared = text.slice(0, text.indexOf("\nmodule ", text.indexOf("\nmodule ") + 1));
  const own = text.slice(text.indexOf(`module ${main} {`)).split("\n}\n")[0];
  return [...`${shared}\n${own}`.matchAll(/^\s*observation (\w+)/gm)].map((m) => m[1]);
};
const invariantsOf = (plan: Plan) =>
  plan.only ??
  [...(plan.spec === "keylog.qnt" ? LOG_GUARANTEES : CHAIN_GUARANTEES), ...(plan.extra ?? [])]
    .filter((name) => !(plan.notExercised ?? []).includes(name));

const checked: Record<Model, Set<string>> = { keylog: new Set(), chain: new Set() };
for (const plan of PLANS) {
  const model: Model = plan.spec === "keylog.qnt" ? "keylog" : "chain";
  for (const name of [...invariantsOf(plan), ...observationsOf(plan.spec, plan.main)]) checked[model].add(name);
}
/** The constants a module imports its model with, by name. */
const paramsOf = (spec: string, main: string): Record<string, string> => {
  const text = readFileSync(here(spec), "utf8");
  const args = text.slice(text.indexOf(`module ${main} {`)).match(/import \w+\(([^]*?)\)\.\*/)![1];
  return Object.fromEntries([...args.matchAll(/(\w+) = ("[^"]*"|Set\([^)]*\)|\w+)/g)].map((m) => [m[1], m[2].replace(/"/g, "")]));
};
/** The actions, definitions and values a model's text declares, which the catalogue names. */
const namesOf = (spec: string) =>
  new Set([...readFileSync(here(spec), "utf8").matchAll(/^\s*(?:pure )?(?:action|def|val) (\w+)/gm)].map((m) => m[1]));
const gaps = checkCatalogue(checked, { keylog: namesOf("keylog.qnt"), chain: namesOf("chain.qnt") });
if (gaps.length) {
  console.error(`The scenario catalogue and the plans disagree:\n${gaps.join("\n")}`);
  process.exit(1);
}

type Recorded = { states?: number; transitions?: number; seconds: number; verdicts: Record<string, boolean>; table: string };
const recorded: Record<string, Recorded> = JSON.parse(readFileSync(RESULTS, "utf8"));
const results: Record<string, Recorded> = Object.fromEntries(
  PLANS.filter((p) => recorded[p.main]).map((p) => [p.main, recorded[p.main]]),
);

const only = process.argv.slice(2);
let failed = false;
for (const plan of PLANS.filter((p) => only.length === 0 || only.includes(p.main))) {
  const started = Date.now();
  const result = await verify(here(plan.spec), { main: plan.main, invariants: invariantsOf(plan) });
  const seconds = Math.round((Date.now() - started) / 1000);
  console.log(`\n${evidenceTable(result)}\n(${seconds} s)`);
  for (const verdict of result.verdicts) {
    const expectedHolds = verdict.kind === "observation"
      ? !(plan.unreached ?? []).includes(verdict.name)
      : !plan.violated.includes(verdict.name);
    if (verdict.counterexample) console.log(`\n${verdict.name}:\n${formatCounterexample(verdict.counterexample)}`);
    if (verdict.holds !== expectedHolds) {
      failed = true;
      console.error(`UNEXPECTED: ${plan.main} ${verdict.name} ${verdict.holds ? "holds" : "is violated"}`);
    }
  }
  results[plan.main] = {
    states: result.states, transitions: result.transitions, seconds,
    verdicts: Object.fromEntries(result.verdicts.map((v) => [v.name, v.holds])),
    table: evidenceTable(result),
  };
  if (process.env.MVES_UPDATE) await writeDocs();
}

/** The combined modules of one model, their features, and the result of each listed property. */
function matrix(model: Model, columns: string[]): string {
  const rows = PLANS.filter((p) => p.features && (p.spec === "keylog.qnt") === (model === "keylog")).map((p) => {
    const f = p.features!;
    const r = results[p.main];
    const cell = (name: string) =>
      r ? (r.verdicts[name] === undefined ? "–" : r.verdicts[name] ? "holds" : "**violated**") : "not run";
    const feats = model === "keylog"
      ? [f.mOfN, f.witness ? "yes" : "no"]
      : [f.witness ? "yes" : "no", f.orgLogs ? "yes" : "no", f.crset || "no", f.rules || "no", f.verifier];
    return `| \`${p.main}\` | ${feats.join(" | ")} | ${columns.map(cell).join(" | ")} |`;
  });
  const head = model === "keylog" ? ["m-of-n", "Witness"] : ["Witness", "Org logs", "CRSet", "Rules", "Verifier"];
  return [
    `| Module | ${head.join(" | ")} | ${columns.map((c) => `\`${c}\``).join(" | ")} |`,
    `| --- | ${head.map(() => "---").join(" | ")} | ${columns.map(() => "---").join(" | ")} |`,
    ...rows,
  ].join("\n");
}
/** Every checked property, the modules where it breaks, and those where it holds. */
function evidence(): string {
  const rows: string[] = [];
  for (const model of ["keylog", "chain"] as Model[]) {
    const plans = PLANS.filter((p) => (p.spec === "keylog.qnt") === (model === "keylog") && results[p.main]);
    const names = [...new Set(plans.flatMap((p) => invariantsOf(p)))];
    for (const name of names) {
      const where = (holds: boolean) =>
        plans.filter((p) => results[p.main].verdicts[name] === holds).map((p) => `\`${p.main}\``).join(", ") || "none";
      rows.push(`| \`${name}\` | ${model} | ${where(false)} | ${where(true)} |`);
    }
  }
  return ["| Property | Model | Breaks in | Holds in |", "| --- | --- | --- | --- |", ...rows].join("\n");
}

async function writeDocs(): Promise<void> {
  const blocks: Record<string, string> = {};
  for (const p of PLANS) if (results[p.main]) blocks[p.main] = results[p.main].table;
  blocks.logMatrix = matrix("keylog", [...LOG_GUARANTEES, LOG_RESIDUAL]);
  blocks.chainMatrix = matrix("chain", [...OPERATOR_ALONE, TA_ACTIVE, PUBLISHED, ...CHAIN_RESIDUALS]);
  blocks.evidence = evidence();
  blocks.numbers = [
    "| Module | States | Transitions | Seconds |",
    "| --- | --- | --- | --- |",
    ...PLANS.map((p) => `| \`${p.main}\` | ${results[p.main]?.states ?? "not run"} | ${results[p.main]?.transitions ?? ""} | ${results[p.main]?.seconds ?? ""} |`),
  ].join("\n");

  if (process.env.MVES_UPDATE) writeFileSync(RESULTS, `${JSON.stringify(results, null, 2)}\n`);
  await updateDocument(README, blocks, { check: !process.env.MVES_UPDATE });
  await updateDocument(PAGE, { scenarios: catalogueTable(), ...blocks }, { check: !process.env.MVES_UPDATE });
}

await writeDocs();

const unshown = checkShown(PLANS.filter((p) => results[p.main]).map((p) => ({
  model: (p.spec === "keylog.qnt" ? "keylog" : "chain") as Model, params: paramsOf(p.spec, p.main),
  verdicts: results[p.main].verdicts,
})));
if (unshown.length) {
  failed = true;
  console.error(`Scenarios without a property shown to break or be reached in a module with their switches:\n${unshown.join("\n")}`);
}

process.exit(failed ? 1 : 0);
