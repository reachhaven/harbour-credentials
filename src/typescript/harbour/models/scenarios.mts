/**
 * The scenario catalogue of the passkey evidence models: every honest flow,
 * failure and attack the models cover, each with a stable ID, the model
 * actions it uses, and the properties that check it. `check.mts` fails when a
 * scenario has no checked property, names an action the model lacks, or has no
 * property shown to break or be reached in some module, and when a checked
 * property has no scenario; it writes the catalogue into the docs.
 */

export type Model = "keylog" | "chain";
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
};

const g = (model: Model, name: string): Cover => ({ model, name, role: "guarantee" });
const o = (model: Model, name: string): Cover => ({ model, name, role: "observation" });
const r = (model: Model, name: string): Cover => ({ model, name, role: "residual" });
const d = (model: Model, name: string): Cover => ({ model, name, role: "definitional" });

export const SCENARIOS: Scenario[] = [
  { id: "S01", kind: "honest", title: "Trust anchor genesis, approved by m of n founding admins",
    actions: ["keylog genesis", "keylog verify"], covers: [o("keylog", "theVerifierFollowsTheLog")] },
  { id: "S02", kind: "honest", title: "A trust anchor admin is seated (one admin, or m of n)",
    actions: ["keylog seat", "keylog quorumChange"], covers: [o("keylog", "aSecondAdminIsSeated"), o("keylog", "aSeatIsApprovedByQuorum")] },
  { id: "S03", kind: "honest", title: "A trust anchor admin rotates their passkey",
    actions: ["keylog rotate"], covers: [o("keylog", "aPasskeyIsRotated")] },
  { id: "S04", kind: "honest", title: "A trust anchor admin is removed (demotion, or revocation of their credential by jti)",
    actions: ["keylog demote", "keylog revoke", "keylog quorumChange"], covers: [o("keylog", "anAdminIsRemoved")] },
  { id: "S05", needs: { MultiSig: "true" }, kind: "honest", title: "m of n admins change m, and later entries need the new m",
    actions: ["keylog changeThreshold"], covers: [o("keylog", "aThresholdIsChanged"), o("keylog", "aChangedThresholdApplies")] },
  { id: "S06", needs: { Bootstrap: "Recovery" }, kind: "honest", title: "Recovery after every admin key is gone, by m of n recovery shareholders",
    actions: ["keylog tick", "keylog recover"],
    covers: [o("keylog", "recoveryAfterAllAdminsLost"), o("keylog", "recoveryByShareholders")] },
  { id: "S07", kind: "honest", title: "An organisation is onboarded by one trust anchor admin",
    actions: ["chain onboard"], covers: [o("chain", "anOrganisationIsOnboarded")] },
  { id: "S08", kind: "honest", title: "An organisation admin approves a member",
    actions: ["chain approveMember"], covers: [o("chain", "aMemberIsApproved")] },
  { id: "S09", needs: { MemberRotation: "true" }, kind: "honest", title: "A member rotates their passkey by endorsement",
    actions: ["chain rotate"], covers: [o("chain", "aPasskeyIsRotated")] },
  { id: "S10", needs: { RecoveryPasskeys: "true" }, kind: "honest", title: "An organisation admin replaces a lost passkey with their second passkey",
    actions: ["chain rotateByRecovery"], covers: [o("chain", "anAdminRotatesByRecoveryPasskey")] },
  { id: "S11", kind: "honest", title: "An organisation admin is removed and their CRSet entry revoked",
    actions: ["chain removeOrgAdmin", "chain publish"], covers: [o("chain", "anOrgAdminIsRemoved")] },
  { id: "S12", needs: { Instructions: "true" }, kind: "honest", title: "Revocation by the holder, an admin of the issuer, or a trust anchor admin",
    actions: ["chain instruct"],
    covers: [o("chain", "aHolderRevokes"), o("chain", "anotherOrganisationIsRefused"), g("chain", "instructionNeedsAuthority")] },
  { id: "S13", kind: "failure", title: "Every trust anchor admin credential lapses (person loss, expiry)",
    actions: ["keylog tick"], covers: [g("keylog", "noRecoveryAfterAllAdminsLost"), o("keylog", "recoveryByShareholders")] },
  { id: "S14", needs: { Crset: "true" }, kind: "attack", title: "The operator delays or skips the CRSet publish after a rotation or removal and uses the retired passkey meanwhile",
    actions: ["chain publish", "chain rotateByRecovery", "chain removeOrgAdmin", "chain colludedChoices"],
    covers: [r("chain", "retiredPasskeyEndorsesNothing"), r("chain", "approvalsSignedWhileActive")] },
  { id: "S15", kind: "attack", title: "The operator alone seats a trust anchor admin",
    actions: ["keylog operatorSelfSeats", "keylog operatorForks"], covers: [g("keylog", "operatorAloneSeatsNoAdmin")] },
  { id: "S16", kind: "attack", title: "The operator alone removes admin passkeys to reopen the bootstrap",
    actions: ["keylog operatorRemovesPasskey"], covers: [g("keylog", "operatorAloneCannotEmptyAdmins")] },
  { id: "S17", kind: "attack", title: "The operator alone forges a member or organisation credential",
    actions: ["chain operatorForges", "chain operatorForgesApprover", "chain operatorForgesTaApprover"],
    covers: [g("chain", "noMemberWithoutOrgAdminPasskey"), g("chain", "noOrganisationWithoutTrustAnchorPasskey")] },
  { id: "S18", kind: "attack", title: "The operator and one former trust anchor admin back-date a seat",
    actions: ["keylog formerAdminColludes", "keylog operatorDrops"],
    covers: [g("keylog", "removedAdminApprovesNothingNew"), r("keylog", "removalNotYetSeenIsWithheld")] },
  { id: "S19", needs: { Colluders: "2" }, kind: "attack", title: "The operator holds m former admins' passkeys",
    actions: ["keylog formerAdminsCollude"], covers: [r("keylog", "removalNotYetSeenIsWithheld")] },
  { id: "S20", kind: "attack", title: "The operator serves a forked key log",
    actions: ["keylog operatorForks", "keylog operatorDrops", "keylog operatorServesFork"],
    covers: [g("keylog", "pinnedVerifierRejectsFork"), o("keylog", "aForkIsDetected")] },
  { id: "S21", needs: { Crset: "true" }, kind: "attack", title: "The operator serves a CRSet history without a published revocation (split view)",
    actions: ["chain publish", "chain colludedChoices"], covers: [g("chain", "publishedRevocationIsHonoured")] },
  { id: "S22", kind: "attack", title: "The operator back-dates an approval by a passkey that no longer speaks for its role",
    actions: ["chain colludedChoices"], covers: [r("chain", "approvalsSignedWhileActive")] },
  { id: "S23", kind: "attack", title: "The operator withholds a trust anchor admin's removal from a fresh verifier",
    actions: ["chain removeTrustAnchorAdmin", "chain colludedChoices"],
    covers: [g("chain", "trustAnchorAuthorityNeedsActiveAdmin"), r("keylog", "removalNotYetSeenIsWithheld")] },
  { id: "S24", needs: { Instructions: "true" }, kind: "attack", title: "A revocation instruction names a forged target",
    actions: ["chain operatorForges", "chain instruct"], covers: [g("chain", "instructionNeedsAuthority")] },
  { id: "S25", kind: "attack", title: "A retired (rotated or lost) passkey endorses a new credential",
    actions: ["chain rotate", "chain rotateByRecovery", "chain colludedChoices"],
    covers: [r("chain", "retiredPasskeyEndorsesNothing")] },
  { id: "S26", kind: "attack", title: "A removed organisation admin approves a member",
    actions: ["chain removeOrgAdmin", "chain colludedChoices"], covers: [r("chain", "removedOrgAdminApprovesNothingNew")] },
  { id: "S27", needs: { TaViaCredential: "true" }, kind: "attack", title: "A removed trust anchor admin approves through an approver credential",
    actions: ["chain removeTrustAnchorAdmin", "chain colludedChoices"],
    covers: [g("chain", "trustAnchorAuthorityNeedsActiveAdmin")] },
  { id: "S28", kind: "attack", title: "An endorsement changes more than the passkeys",
    actions: ["chain colludedChoices"], covers: [d("chain", "endorsementChangesOnlyKeysAndStatus")] },
  { id: "S29", needs: { SuccessorRetires: "true" }, kind: "attack",
    title: "The operator logs a successor its passkey cannot endorse, to retire an honest approver credential",
    actions: ["chain operatorLogsJunkSuccessor"], covers: [g("chain", "issuerSignedCredentialsVerify")] },
  { id: "S30", needs: { Instructions: "true", WitnessedRemovals: "true" }, kind: "honest",
    title: "A revocation instruction stays valid after its signer is removed",
    actions: ["chain instruct", "chain removeOrgAdmin"], covers: [o("chain", "anInstructionOutlivesItsSigner")] },
];

const actionName = (a: string) => a.split(" ")[1].split("(")[0];

/** Fails with the gaps between the catalogue, the properties the plans check, and the names the models declare. */
export function checkCatalogue(checked: Record<Model, Set<string>>, names: Record<Model, Set<string>>): string[] {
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
