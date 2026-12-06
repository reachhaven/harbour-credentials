/**
 * The scenario catalogue of the passkey evidence models: every honest flow,
 * failure and attack the models cover, each with a stable ID, the model
 * actions it uses, and the properties that check it. `check.mts` fails when a
 * scenario has no checked property or a checked property has no scenario, and
 * writes the catalogue into the docs.
 */

export type Model = "keylog" | "chain";
export type Role = "guarantee" | "observation" | "residual";
export type Cover = { model: Model; name: string; role: Role };
export type Scenario = {
  id: string;
  kind: "honest" | "failure" | "attack";
  title: string;
  actions: string[];
  covers: Cover[];
};

const g = (model: Model, name: string): Cover => ({ model, name, role: "guarantee" });
const o = (model: Model, name: string): Cover => ({ model, name, role: "observation" });
const r = (model: Model, name: string): Cover => ({ model, name, role: "residual" });

export const SCENARIOS: Scenario[] = [
  { id: "S01", kind: "honest", title: "Trust anchor genesis, approved by m of n founding admins",
    actions: ["keylog genesis", "keylog verify"], covers: [o("keylog", "theVerifierFollowsTheLog")] },
  { id: "S02", kind: "honest", title: "A trust anchor admin is seated (one admin, or m of n)",
    actions: ["keylog seat", "keylog quorumChange(Seat)"], covers: [o("keylog", "aSecondAdminIsSeated")] },
  { id: "S03", kind: "honest", title: "A trust anchor admin rotates their passkey",
    actions: ["keylog rotate"], covers: [o("keylog", "aPasskeyIsRotated")] },
  { id: "S04", kind: "honest", title: "A trust anchor admin is removed",
    actions: ["keylog demote", "keylog revoke", "keylog quorumChange(Demote or Revoke)"], covers: [o("keylog", "anAdminIsRemoved")] },
  { id: "S05", kind: "honest", title: "m of n admins change m",
    actions: ["keylog changeThreshold"], covers: [o("keylog", "aThresholdIsChanged")] },
  { id: "S06", kind: "honest", title: "Recovery after every admin key is gone, by m of n recovery shareholders",
    actions: ["keylog tick", "keylog recover"],
    covers: [o("keylog", "recoveryAfterAllAdminsLost"), o("keylog", "recoveryByShareholders")] },
  { id: "S07", kind: "honest", title: "An organisation is onboarded by one trust anchor admin",
    actions: ["chain onboard"], covers: [o("chain", "anOrganisationIsOnboarded")] },
  { id: "S08", kind: "honest", title: "An organisation admin approves a member",
    actions: ["chain approveMember"], covers: [o("chain", "aMemberIsApproved")] },
  { id: "S09", kind: "honest", title: "A member rotates their passkey by endorsement",
    actions: ["chain rotate"], covers: [o("chain", "aPasskeyIsRotated")] },
  { id: "S10", kind: "honest", title: "An organisation admin replaces a lost passkey with their second passkey",
    actions: ["chain rotateByRecovery"], covers: [o("chain", "anAdminRotatesByRecoveryPasskey")] },
  { id: "S11", kind: "honest", title: "An organisation admin is removed and their CRSet entry revoked",
    actions: ["chain removeOrgAdmin", "chain publish"], covers: [o("chain", "anOrgAdminIsRemoved")] },
  { id: "S12", kind: "honest", title: "Revocation by the holder, an admin of the issuer, or a trust anchor admin",
    actions: ["chain instruct"],
    covers: [o("chain", "aHolderRevokes"), o("chain", "anotherOrganisationIsRefused"), g("chain", "instructionNeedsAuthority")] },
  { id: "S13", kind: "failure", title: "Every trust anchor admin credential lapses (person loss, expiry)",
    actions: ["keylog tick"], covers: [g("keylog", "noRecoveryAfterAllAdminsLost"), o("keylog", "recoveryByShareholders")] },
  { id: "S14", kind: "failure", title: "A revocation is not yet published (CRSet cadence)",
    actions: ["chain rotate", "chain rotateByRecovery", "chain removeOrgAdmin", "chain publish"],
    covers: [r("chain", "retiredPasskeyEndorsesNothing"), r("chain", "approvalsSignedWhileActive")] },
  { id: "S15", kind: "attack", title: "The operator alone seats a trust anchor admin",
    actions: ["keylog operatorSelfSeats", "keylog operatorForks"], covers: [g("keylog", "operatorAloneSeatsNoAdmin")] },
  { id: "S16", kind: "attack", title: "The operator alone removes admin passkeys to reopen the bootstrap",
    actions: ["keylog operatorRemovesPasskey"], covers: [g("keylog", "operatorAloneCannotEmptyAdmins")] },
  { id: "S17", kind: "attack", title: "The operator alone forges a member or organisation credential",
    actions: ["chain operatorForges", "chain operatorForgesApprover"],
    covers: [g("chain", "noMemberWithoutOrgAdminPasskey"), g("chain", "noOrganisationWithoutTrustAnchorPasskey")] },
  { id: "S18", kind: "attack", title: "The operator and one former trust anchor admin back-date a seat",
    actions: ["keylog formerAdminColludes", "keylog operatorDrops"],
    covers: [g("keylog", "removedAdminApprovesNothingNew"), r("keylog", "removalNotYetSeenIsWithheld")] },
  { id: "S19", kind: "attack", title: "The operator holds m former admins' passkeys",
    actions: ["keylog formerAdminsCollude"], covers: [r("keylog", "removalNotYetSeenIsWithheld")] },
  { id: "S20", kind: "attack", title: "The operator serves a forked key log",
    actions: ["keylog operatorForks", "keylog operatorDrops", "keylog operatorServesFork"],
    covers: [g("keylog", "pinnedVerifierRejectsFork"), o("keylog", "aForkIsDetected")] },
  { id: "S21", kind: "attack", title: "The operator serves a CRSet history without a published revocation (split view)",
    actions: ["chain publish", "chain colluded credential"], covers: [g("chain", "publishedRevocationIsHonoured")] },
  { id: "S22", kind: "attack", title: "The operator back-dates an approval by a passkey that no longer speaks for its role",
    actions: ["chain colluded credential"], covers: [r("chain", "approvalsSignedWhileActive")] },
  { id: "S23", kind: "attack", title: "The operator withholds a trust anchor admin's removal from a fresh verifier",
    actions: ["chain removeTrustAnchorAdmin", "chain colluded credential"],
    covers: [g("chain", "trustAnchorAuthorityNeedsActiveAdmin"), r("keylog", "removalNotYetSeenIsWithheld")] },
  { id: "S24", kind: "attack", title: "A revocation instruction names a forged target",
    actions: ["chain operatorForges", "chain instruct"], covers: [g("chain", "instructionNeedsAuthority")] },
  { id: "S25", kind: "attack", title: "A retired (rotated or lost) passkey endorses a new credential",
    actions: ["chain rotate", "chain rotateByRecovery", "chain colluded credential"],
    covers: [r("chain", "retiredPasskeyEndorsesNothing")] },
  { id: "S26", kind: "attack", title: "A removed organisation admin approves a member",
    actions: ["chain removeOrgAdmin", "chain colluded credential"], covers: [r("chain", "removedOrgAdminApprovesNothingNew")] },
  { id: "S27", kind: "attack", title: "A removed trust anchor admin approves through an approver credential",
    actions: ["chain removeTrustAnchorAdmin", "chain colluded credential"],
    covers: [g("chain", "trustAnchorAuthorityNeedsActiveAdmin")] },
  { id: "S28", kind: "attack", title: "An endorsement changes more than the passkeys",
    actions: ["chain colluded credential"], covers: [g("chain", "endorsementChangesOnlyKeysAndStatus")] },
];

/** Fails with the gaps between the catalogue and the properties the plans check. */
export function checkCatalogue(checked: Record<Model, Set<string>>): string[] {
  const gaps: string[] = [];
  for (const s of SCENARIOS) {
    if (!s.covers.some((c) => checked[c.model].has(c.name))) gaps.push(`${s.id} has no checked property`);
    for (const c of s.covers) if (!checked[c.model].has(c.name)) gaps.push(`${s.id} names ${c.model}:${c.name}, which no plan checks`);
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

/** The catalogue as a Markdown table for the docs. */
export function catalogueTable(): string {
  const rows = SCENARIOS.map((s) => {
    const covers = s.covers.map((c) => `\`${c.name}\` (${c.model}, ${c.role})`).join("<br>");
    return `| ${s.id} | ${s.kind} | ${s.title} | ${s.actions.map((a) => `\`${a}\``).join(", ")} | ${covers} |`;
  });
  return ["| ID | Kind | Scenario | Model actions | Checked by |", "| --- | --- | --- | --- | --- |", ...rows].join("\n");
}
