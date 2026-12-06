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

import { catalogueTable, checkCatalogue, type Model } from "./scenarios.mts";

const here = (name: string) => fileURLToPath(new URL(name, import.meta.url));
const README = here("README.md");
const PAGE = here("../../../../docs/specs/passkey-evidence-model.md");
const RESULTS = here("results.json");

type Features = { mOfN: string; witness: boolean; orgLogs: boolean; crset: string; verifier: string };
/** `unreached`: observations the module's switches make unreachable (`Instructions` and `MemberRotation` off). */
/** `only`: a negative control checks just the properties its missing feature should break. */
type Plan = {
  spec: string; main: string; violated: string[]; extra?: string[]; features?: Features; unreached?: string[]; only?: string[];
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

/** The m-of-n modules keep logs of two entries; a log of three is out of their bound. */
const SHORT_LOG = ["theVerifierFollowsTheLog"];
const log = (main: string, violated: string[], mOfN: string, witness: boolean): Plan => ({
  unreached: mOfN === "1" ? undefined : SHORT_LOG,
  spec: "keylog.qnt", main, extra: [LOG_RESIDUAL], violated,
  features: { mOfN, witness, orgLogs: false, crset: "", verifier: "pinned" },
});
const chain = (main: string, violated: string[], f: Omit<Features, "mOfN">, extra = CHAIN_RESIDUALS): Plan => ({
  spec: "chain.qnt", main, extra, violated, features: { mOfN: "", ...f }, unreached: SWITCHED_OFF,
});
const cadence = "cadence, pinned";
const control = (plan: Plan): Plan => ({ ...plan, only: plan.violated });
/** Instructions and member rotation stay in the 2.0.0 and `chainDesign*` modules; the combined ones switch them off. */
const SWITCHED_OFF = ["aPasskeyIsRotated", "aHolderRevokes", "anotherOrganisationIsRefused"];

/** Each module, the residual properties checked beside its invariants, and which properties must break. */
const PLANS: Plan[] = [
  { spec: "keylog.qnt", main: "logAt82c4c76", extra: [LOG_RESIDUAL], violated: [...LOG_GUARANTEES, LOG_RESIDUAL] },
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
  log("logCombinedQuorum", [], "2 of 3", false),
  control(log("logCombinedQuorumK1", [LOG_RESIDUAL], "1 of 3", false)),
  control(log("logCombinedQuorumGenesisOnly", [LOG_RESIDUAL], "2 of 3, genesis, recovery and m only", false)),
  log("logCombinedWitness", [], "1", true),
  log("logCombinedFull", [], "2 of 3, 2 colluders", true),
  control(log("logCombinedFullNoWitness", [LOG_RESIDUAL], "2 of 3, 2 colluders", false)),

  chain("chainCombinedMinimal", CHAIN_RESIDUALS, { witness: false, orgLogs: false, crset: "", verifier: "pinned" }),
  chain("chainCombinedFresh", [TA_ACTIVE, ...CHAIN_RESIDUALS], { witness: false, orgLogs: false, crset: "", verifier: "fresh" }),
  chain("chainCombinedOrgLogs", [RETIRED, BACKDATED], { witness: false, orgLogs: true, crset: "", verifier: "pinned" }),
  chain("chainCombinedCrset", CHAIN_RESIDUALS, { witness: false, orgLogs: false, crset: cadence, verifier: "pinned" }, CRSET),
  control(chain("chainCombinedCrsetNoPinning", CRSET, { witness: false, orgLogs: false, crset: "cadence, not pinned", verifier: "pinned" }, CRSET)),
  chain("chainCombinedCrsetFresh", [TA_ACTIVE, ...CRSET], { witness: false, orgLogs: false, crset: cadence, verifier: "fresh" }, CRSET),
  chain("chainCombinedWitness", CHAIN_RESIDUALS, { witness: true, orgLogs: false, crset: "", verifier: "fresh" }),
  chain("chainCombinedFull", [RETIRED, BACKDATED], { witness: true, orgLogs: true, crset: cadence, verifier: "fresh" }, CRSET),
  control(chain("chainCombinedFullNoWitness", [TA_ACTIVE, ...CRSET], { witness: false, orgLogs: true, crset: cadence, verifier: "fresh" }, CRSET)),
  chain("chainCombinedFullPublishOnRevoke", [], { witness: true, orgLogs: true, crset: "on revoke, pinned", verifier: "fresh" }, CRSET),
  chain("chainCombinedWitnessCrsetOnRevoke", [], { witness: true, orgLogs: false, crset: "on revoke, pinned", verifier: "fresh" }, CRSET),
  control(chain("chainCombinedCrsetOnRevokeNoWitness", [RETIRED, BACKDATED], { witness: false, orgLogs: false, crset: "on revoke, pinned", verifier: "pinned" }, CRSET)),
];

/** The observations a module declares: those of the shared module and its own. */
const observationsOf = (spec: string, main: string): string[] => {
  const text = readFileSync(here(spec), "utf8");
  const shared = text.slice(0, text.indexOf("\nmodule ", text.indexOf("\nmodule ") + 1));
  const own = text.slice(text.indexOf(`module ${main} {`)).split("\n}\n")[0];
  return [...`${shared}\n${own}`.matchAll(/^\s*observation (\w+)/gm)].map((m) => m[1]);
};
const invariantsOf = (plan: Plan) =>
  plan.only ?? [...(plan.spec === "keylog.qnt" ? LOG_GUARANTEES : CHAIN_GUARANTEES), ...(plan.extra ?? [])];

const checked: Record<Model, Set<string>> = { keylog: new Set(), chain: new Set() };
for (const plan of PLANS) {
  const model: Model = plan.spec === "keylog.qnt" ? "keylog" : "chain";
  for (const name of [...invariantsOf(plan), ...observationsOf(plan.spec, plan.main)]) checked[model].add(name);
}
const gaps = checkCatalogue(checked);
if (gaps.length) {
  console.error(`The scenario catalogue and the plans disagree:\n${gaps.join("\n")}`);
  process.exit(1);
}

type Recorded = { states?: number; transitions?: number; seconds: number; verdicts: Record<string, boolean>; table: string };
const results: Record<string, Recorded> = JSON.parse(readFileSync(RESULTS, "utf8"));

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
      : [f.witness ? "yes" : "no", f.orgLogs ? "yes" : "no", f.crset || "no", f.verifier];
    return `| \`${p.main}\` | ${feats.join(" | ")} | ${columns.map(cell).join(" | ")} |`;
  });
  const head = model === "keylog" ? ["m-of-n", "Witness"] : ["Witness", "Org logs", "CRSet", "Verifier"];
  return [
    `| Module | ${head.join(" | ")} | ${columns.map((c) => `\`${c}\``).join(" | ")} |`,
    `| --- | ${head.map(() => "---").join(" | ")} | ${columns.map(() => "---").join(" | ")} |`,
    ...rows,
  ].join("\n");
}
async function writeDocs(): Promise<void> {
  const blocks: Record<string, string> = {};
  for (const p of PLANS) if (results[p.main]) blocks[p.main] = results[p.main].table;
  blocks.logMatrix = matrix("keylog", [...LOG_GUARANTEES, LOG_RESIDUAL]);
  blocks.chainMatrix = matrix("chain", [TA_ACTIVE, PUBLISHED, ...CHAIN_RESIDUALS]);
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

process.exit(failed ? 1 : 0);
