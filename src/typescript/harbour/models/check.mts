/**
 * Checks every module of keylog.qnt and chain.qnt exhaustively with TLC and
 * compares each verdict with the expected one below; writes the property
 * tables into README.md (`MVES_UPDATE=1`) or fails while they are stale.
 * Usage: `corepack yarn node models/check.mts [module ...]`.
 */

import { fileURLToPath } from "node:url";
import { evidenceTable, formatCounterexample, updateDocument, verify } from "@reachhaven/mves-check";

const here = (name: string) => fileURLToPath(new URL(name, import.meta.url));

type Plan = { spec: string; main: string; violated: string[]; extra?: string[] };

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
const CHAIN_RESIDUALS = ["removedOrgAdminApprovesNothingNew", "retiredPasskeyEndorsesNothing", "approvalsSignedWhileActive"];

/** Each module, the residual properties checked beside its invariants, and which properties must break. */
const PLANS: Plan[] = [
  { spec: "keylog.qnt", main: "logAt82c4c76", extra: ["removalNotYetSeenIsWithheld"], violated: [...LOG_GUARANTEES, "removalNotYetSeenIsWithheld"] },
  { spec: "keylog.qnt", main: "logV200", extra: ["removalNotYetSeenIsWithheld"], violated: [...LOG_GUARANTEES, "removalNotYetSeenIsWithheld"] },
  { spec: "keylog.qnt", main: "logV200Pinned", violated: ["operatorAloneSeatsNoAdmin", "operatorAloneCannotEmptyAdmins", "removedAdminApprovesNothingNew"] },
  { spec: "keylog.qnt", main: "logV200PinnedSignedRemovals", violated: ["operatorAloneSeatsNoAdmin", "removedAdminApprovesNothingNew"] },
  { spec: "keylog.qnt", main: "logDesignRecovery", extra: ["removalNotYetSeenIsWithheld"], violated: ["removalNotYetSeenIsWithheld"] },
  { spec: "keylog.qnt", main: "logDesignGenesisOnly", extra: ["removalNotYetSeenIsWithheld"], violated: ["removalNotYetSeenIsWithheld"] },
  { spec: "keylog.qnt", main: "logDesignNoAtCheck", violated: ["removedAdminApprovesNothingNew"] },
  { spec: "chain.qnt", main: "chainAt82c4c76", extra: CHAIN_RESIDUALS, violated: ["trustAnchorAuthorityNeedsActiveAdmin", "instructionNeedsAuthority", ...CHAIN_RESIDUALS] },
  { spec: "chain.qnt", main: "chainV200", extra: CHAIN_RESIDUALS, violated: ["trustAnchorAuthorityNeedsActiveAdmin", ...CHAIN_RESIDUALS] },
  { spec: "chain.qnt", main: "chainV200NoTargetCheck", violated: ["trustAnchorAuthorityNeedsActiveAdmin", "instructionNeedsAuthority"] },
  { spec: "chain.qnt", main: "chainDesign", extra: CHAIN_RESIDUALS, violated: CHAIN_RESIDUALS },
  { spec: "chain.qnt", main: "chainDesignOrgLogs", extra: CHAIN_RESIDUALS, violated: ["retiredPasskeyEndorsesNothing", "approvalsSignedWhileActive"] },
];

const only = process.argv.slice(2);
const blocks: Record<string, string> = {};
let failed = false;
for (const plan of PLANS.filter((p) => only.length === 0 || only.includes(p.main))) {
  const started = Date.now();
  const declared = plan.spec === "keylog.qnt" ? LOG_GUARANTEES : CHAIN_GUARANTEES;
  const own = plan.main === "logDesignGenesisOnly" ? ["noRecoveryAfterAllAdminsLost"] : [];
  const result = await verify(here(plan.spec), {
    main: plan.main,
    invariants: [...declared, ...own, ...(plan.extra ?? [])],
  });
  const seconds = Math.round((Date.now() - started) / 1000);
  console.log(`\n${evidenceTable(result)}\n(${seconds} s)`);
  for (const verdict of result.verdicts) {
    const expectedHolds = verdict.kind === "observation" || !plan.violated.includes(verdict.name);
    if (verdict.counterexample) console.log(`\n${verdict.name}:\n${formatCounterexample(verdict.counterexample)}`);
    if (verdict.holds !== expectedHolds) {
      failed = true;
      console.error(`UNEXPECTED: ${plan.main} ${verdict.name} ${verdict.holds ? "holds" : "is violated"}`);
    }
  }
  blocks[plan.main] = evidenceTable(result);
}
await updateDocument(here("README.md"), blocks, { check: !process.env.MVES_UPDATE });
process.exit(failed ? 1 : 0);
