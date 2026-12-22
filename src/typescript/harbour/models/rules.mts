/**
 * What every constant of keylog.qnt and chain.qnt stands for.
 *
 * A module of the models is the shared module with a value for each constant. This register says, for each
 * constant, whether it switches a rule of the design, an alternative mechanism, something that happens in the
 * world, something the attacker can do, the verifier's kind, or a size. For a rule it also says what in the
 * credential model carries it and where the specification stands.
 *
 * `check.mts` fails when a constant is missing here, and when a rule has no pair of modules that differ in that
 * rule alone and in which a property holds with the rule and breaks without it.
 */

import { constsOf, paramsOf, SPEC, type Model } from "./spec.mts";

/**
 * `rule`: a check of the verifier, of the log replay or of the witness. `option`: a mechanism the smallest design
 * leaves out. `world`: an honest flow or fact a module includes. `attacker`: what the operator holds or does.
 * `view`: what the verifier knows. `bound`: a size.
 */
export type Kind = "rule" | "option" | "world" | "attacker" | "view" | "bound";

/** Where the specification stands on a rule. */
export type Status =
  | "2.0.0" // the specification has it
  | "design" // the combined design adds it: a change to the specification
  | "candidate"; // the model shows what it closes; whether the design takes it is a decision for the review

export type Constant = {
  kind: Kind;
  /** A rule or option, said as a sentence that is true when it is on. Anything else: what the constant sets. */
  title: string;
  /** For a rule or option: the value that switches it on, when that is not `true`. */
  on?: string;
  /** For a rule or option: what in the credential model carries it. */
  carriedBy?: string;
  status?: Status;
  /** For a rule no module can drop alone: the rule whose controls show what it is for. */
  shownBy?: string;
  /**
   * For a world, attacker or view constant whose values have no order of their own: the value that puts more in the
   * world or in the attacker's hands. Without it only `true` over `false`, a larger number or a larger set does.
   */
  more?: string;
};

const bound = (title: string): Constant => ({ kind: "bound", title });
const world = (title: string): Constant => ({ kind: "world", title });
const attacker = (title: string): Constant => ({ kind: "attacker", title });

export const CONSTANTS: Record<Model, Record<string, Constant>> = {
  keylog: {
    Bootstrap: {
      kind: "rule", on: "Recovery", status: "design",
      title: "Self-approval only in the first entry. Later, with no admin passkey active, only the recovery keys the first entry names seat an admin",
      carriedBy: "§4.5 chain check 2. The first key log entry names the recovery keys, and a verifier is configured with that entry. 2.0.0 accepts a self-approval whenever no admin key is active.",
    },
    SignedPkRevoked: {
      kind: "rule", status: "design",
      title: "A `passkey_revoked` entry carries a passkey approval",
      carriedBy: "§4.5 chain check 3: an `evidence` object in the `passkey_revoked` material, verified like the evidence of a `revocation` entry. 2.0.0 has none (§7).",
    },
    CheckAtLogTime: {
      kind: "rule", status: "design",
      title: "The approving passkey is active at the entry's `at`, not only at the credential's `iat`",
      carriedBy: "§4.5 chain check 2: `E.credentialId` is in `keysAt(iat)` and in `keysAt(at)`. With a witness, `at` is the time the witness cosigned the entry.",
    },
    Pinning: {
      kind: "rule", status: "design",
      title: "A verifier accepts only a log that starts with the first entry it is configured with and extends the head it accepted before",
      carriedBy: "The `prev` and `hash` of every entry (§4.5 chain check 1) and two hashes the verifier keeps: the first entry's and the latest head's (§7 names this as future work).",
    },
    MultiSig: {
      kind: "rule", status: "design", shownBy: "Quorum",
      title: "A key log entry carries a list of evidence objects, and the first entry seats every founder",
      carriedBy: "§4.1: `evidence` of a logged credential holds one object per approver. §4.5: the first entry names the founders, m and the recovery keys.",
    },
    Quorum: {
      kind: "rule", on: "2", status: "design",
      title: "m = 2 admins approve an entry of the security layer",
      carriedBy: "m stands in the first entry and in every entry that changes it. The replay counts the evidence objects of an entry against the m in force.",
    },
    QuorumAdminChanges: {
      kind: "rule", status: "design",
      title: "Seating, demoting and revoking a trust anchor admin needs m approvals",
      carriedBy: "§4.5 chain checks 2 and 3 count m evidence objects on a `credential` entry that seats or demotes and on a `revocation` entry. A credential approved by its holder's own passkeys alone needs no other approval. It changes the holder's passkeys and, since every credential carries a new `exp`, may renew the seat too; with `RenewalNeedsQuorum` (Q9) it keeps the seat's `exp`, and a renewal needs m.",
    },
    Witness: {
      kind: "rule", status: "design",
      title: "A witness cosigns every head of the key log, only as an extension of the head it cosigned before and at the time it is shown",
      carriedBy: "A cosigned checkpoint of the key log, from a party other than the operator that checks every head extends the one it cosigned before, in the style of a C2SP tlog-witness. An RFC 3161 timestamp over the head `hash` gives the time but not that check. The verifier takes every `at` from it and accepts only the head cosigned last (§7 names this as future work).",
    },
    QuorumByPerson: {
      kind: "rule", status: "design",
      title: "A quorum counts admins, each once, whatever the number of their passkeys",
      carriedBy: "§4.5: the replay binds every `credentialId` to the `sub` of the credential that lists it, and the threshold counts distinct `sub`.",
    },
    PkRevNeedsQuorum: {
      kind: "rule", status: "design",
      title: "Removing another admin's passkey needs the approvals of a removal",
      carriedBy: "§4.5 chain check 3: a `passkey_revoked` entry that the owner of the passkey did not approve carries m evidence objects.",
    },
    RemovalByActiveKey: {
      kind: "rule", status: "design",
      title: "A passkey that approves its own `passkey_revoked` entry must be listed and active, like any approver",
      carriedBy: "§4.5 chain check 3: the owner's evidence is checked against `keysAt`, as every approval is.",
    },
    LoggedOnce: {
      kind: "rule", on: "All", status: "design",
      title: "Nothing signed is logged twice: a credential by its `jti`, an instruction by its `nonce`",
      carriedBy: "`jti` of a logged credential (§4.5 chain check 2, in 2.0.0) and `nonce` of a logged instruction (§3). New: the replay refuses an instruction whose `nonce` an earlier entry carries.",
    },
    RevokeRemovesHolder: {
      kind: "rule", status: "design",
      title: "A `revocation` entry removes the admin the revoked credential was logged for, whichever credential they hold now",
      carriedBy: "§4.5 replay of `revocation`: remove the record of the `sub` whose credential had that `jti`. 2.0.0 removes only a record whose current `jti` matches, which a successor credential evades.",
    },
    RenewalNeedsQuorum: {
      kind: "rule", status: "design",
      title: "A credential that ends later than its holder's seat needs m approvals, the holder's own renewal included",
      carriedBy: "§4.5 chain check 2: the replay compares the `exp` of a logged credential with the `exp` of its holder's record. A later one counts m evidence objects. A credential approved by its holder alone keeps the record's `exp`.",
    },
    RecoveryBelowQuorum: {
      kind: "rule", status: "design",
      title: "m recovery shareholders seat someone without an active passkey while fewer admins than m have one, not only once none has",
      carriedBy: "§4.5 chain check 2: the replay counts the admins with an active passkey at the entry's `iat` and at its log time, and opens recovery while they are fewer than m, for a `sub` that is none of them. An entry that carries a recovery share counts recovery shares alone. New: no recovery evidence object exists in 2.0.0 (see the spec changes).",
    },
    MinQuorum: {
      kind: "rule", on: "2", status: "design",
      title: "m is never below 2: no single admin and no single stolen passkey acts on the security layer",
      carriedBy: "§4.5 chain check 2: the replay refuses a change of m below 2, and the first entry seats at least two founders with m of at least 2. 2.0.0 has one admin and no m. The models " +
        "show the refusal of a lower m; only the honest genesis writes a first entry, so its count of founders is " +
        "argued, not modelled.",
    },
    ShareRotation: {
      kind: "rule", status: "design",
      title: "m admins replace the recovery shares, so a lost or leaked share does not stay in force",
      carriedBy: "§4.5 chain check 2: a new `recovery_shares` entry, approved like a change of m, names the shares in force from then on. The replay checks a recovery share against the shares in force, not against the first entry's.",
    },
    RecoveryThreshold: {
      kind: "rule", status: "design",
      title: "Recovery needs a threshold of its own, never above the number of recovery shares, not the m in force",
      carriedBy: "§4.5 chain check 2: the first entry and every `recovery_shares` entry set the recovery threshold, at least 2 and at most the shares they name. A recovery entry needs that many shares. A change of m leaves it as it is.",
    },
    AnchorChecks: {
      kind: "rule", status: "design",
      title: "The honest parties build on the anchored log, and no entry that fails on it counts",
      carriedBy: "§4.5 and §7: an author reads the anchored key log and submits only an entry that passes the chain check on it, and the replay skips an anchored entry that fails, so no entry anyone anchors stops the log from replaying. The models check the first half; their operator anchors only a log that replays, so the skip is argued, not modelled.",
    },
    FreshPasskeys: {
      kind: "rule", status: "design",
      title: "No honest entry lists a passkey again once it is no longer active",
      carriedBy: "§4.5: a seat lists the holder's passkey only while it is active; anyone whose passkey was removed or whose seat lapsed registers a new one, a recovery included, and a removed second passkey is not added again. The replay can check it: a credential entry that lists a passkey an earlier entry listed and that is no longer active fails.",
    },

    TrustAnchorPeople: world("The trust anchor admins; with m-of-n, the founders"),
    RecoveryHolders: world("The recovery shareholders the first entry names"),
    SecondPasskeys: world("An admin holds a second passkey, listed in the same credential, which replaces a lost first one"),
    ThresholdRaises: world("The admins also raise m"),
    Colluders: attacker("How many former admins' passkeys the operator holds"),
    ShowForks: attacker("The operator also serves logs a verifier rejects"),
    RotatedOutKeys: attacker("The operator also holds the passkeys their owners replaced"),
    ColludersSignAnything: attacker("The passkeys and recovery shares the operator can use sign any entry, not only a seat for the operator"),
    Insiders: attacker("The current admins whose passkeys sign what the operator shows them: misled by the approval screen or a batch, robbed, or disloyal"),
    RecoveryColluders: attacker("The recovery shareholders whose shares the operator holds"),
    Relogging: attacker("The operator logs an entry again with the signatures it already carries"),
    MaxTime: bound("The last instant of the clock"),
    Validity: bound("The validity of an admin credential, in clock steps"),
    MaxLog: bound("The longest log"),
    MaxOperatorMoves: bound("How many logs of its own making the operator serves"),
  },

  chain: {
    TaViaCredential: {
      kind: "rule", on: "false", status: "design",
      title: "Trust anchor authority comes from the key log alone, never from an approver credential",
      carriedBy: "§4.3 step 7: \"trust anchor admin\" means step 5.1 only. 2.0.0 also accepts an approver credential of the trust anchor with role `admin`, which a removal in the key log does not touch.",
    },
    InstructionRules: {
      kind: "rule", on: "Full", status: "2.0.0",
      title: "A revocation instruction needs an authorised signer and a target credential whose own chain verifies",
      carriedBy: "§4.3 \"For an instruction\", steps 4 and 6: the target is verified as a credential, and its `jti` and status entry must be the ones the instruction names.",
    },
    Witness: {
      kind: "rule", status: "design",
      title: "A witness logs every credential and every removal instruction in order, and cosigns the key log heads",
      carriedBy: "A witness statement with each credential and each instruction: its position in the witnessed log and its witnessed time. The verifier checks an approval at that time as well as at `iat`. Where the statement travels is an open design question.",
    },
    VerifyApproverChain: {
      kind: "rule", status: "2.0.0",
      title: "The verifier verifies the chain of every embedded approver credential up to the key log",
      carriedBy: "§4.3 step 8: repeat from step 1 with the approver credential, until a passkey of the key log.",
    },
    SuccessorRetires: {
      kind: "rule", status: "design",
      title: "Rule (a): a witnessed successor retires its predecessor",
      carriedBy: "§4.3 step 7 (new): an approval or endorsement through approver credential AC is invalid when the witness logged it after a successor of AC. The witnessed position of both decides.",
    },
    SuccessorMustVerify: {
      kind: "rule", status: "design",
      title: "Rule (a) counts only a successor whose own chain verifies",
      carriedBy: "§4.3 step 7 (new): the successor is verified as a credential, endorsement included, before it retires anything.",
    },
    WitnessedRemovals: {
      kind: "rule", status: "design",
      title: "Rule (b): a witnessed removal retires the removed credential",
      carriedBy: "§4.3 step 7 (new): a removal is a `haven:RevokeCredential` instruction the witness logs. An approval, endorsement or instruction through the credential it names, logged after it, is invalid. The instruction names the credential by `credential` (its `jti`) and `entry`.",
    },
    RemovalMustVerify: {
      kind: "rule", status: "design",
      title: "Rules (b) and (c) count only a removal instruction that verifies",
      carriedBy: "§4.3 \"For an instruction\": the logged instruction is verified, authority and target included, at its own witnessed position.",
    },
    WitnessOrder: {
      kind: "rule", on: "Witness", status: "design",
      title: "The witness's order, not the timestamps, decides whether a trust anchor admin signed before their removal",
      carriedBy: "New: the witness statement of a credential or instruction names the key log head the witness had cosigned when it logged it. The verifier looks the approving passkey up in the log up to that head.",
    },
    OrgRemovalRetires: {
      kind: "rule", status: "design",
      title: "Rule (c): a witnessed removal of an organisation credential retires every approver credential of that organisation",
      carriedBy: "New: the logged removal records the kind and the subject of its target. A verifier of a member chain never sees the organisation credential, so the instruction alone has to say that it removes organisation O.",
    },
    TaQuorum: {
      kind: "rule", on: "2", status: "design",
      title: "m trust anchor admins, two in the models, approve an organisation credential and an organisation admin's seat",
      carriedBy: "§4.1: `evidence` of a credential that needs trust anchor authority holds m objects by different admins of the key log, the m of the key log (Q10); the models set two. 2.0.0 allows exactly one.",
    },
    OrgLogs: {
      kind: "option",
      title: "Organisation admins approve only through a key log of their organisation",
      carriedBy: "Issue #20: a key log per organisation with the rules of the trust anchor key log.",
    },
    Crset: {
      kind: "option",
      title: "The verifier checks that the approver credential was not revoked in the CRSet at the anchor time",
      carriedBy: "`credentialStatus` of the approver credential and the published CRSet snapshots.",
    },
    CrsetPinning: {
      kind: "option",
      title: "The verifier pins the CRSet head it accepted and walks the `prev` links",
      carriedBy: "`prev` and version of every CRSet snapshot, and the head the verifier keeps.",
    },

    RecoveryPasskeys: world("O1's admin holds a second passkey that endorses a replacement for a lost first one"),
    Instructions: world("Someone signs a revocation instruction"),
    MemberRotation: world("Member C replaces their passkey by endorsement"),
    SignedRemovals: world("A removal is a revocation instruction someone signs and the witness logs"),
    SecondAdmin: world("O1 has a second admin, seated by its first"),
    Offboarding: world("A trust anchor admin offboards O1 by revoking its organisation credential"),
    Renewals: world("An approver renews a credential that reached the end of its validity"),
    Insiders: attacker("The passkeys of current role holders that sign what the operator shows them: misled by the approval screen or a batch, robbed, or disloyal"),
    OperatorSeatsAdmins: attacker("A passkey the operator can use also approves an admin seat for the operator's passkey"),
    LogView: { kind: "view", more: "Served", title: "What the verifier knows of the key logs: the honest timeline, or what the key log model shows it can see" },
    Verifier: { kind: "view", more: "Fresh", title: "A current verifier holds the honest heads of every log as of now, a fresh one holds none" },
    MaxTime: bound("The last instant of the clock"),
    Validity: bound("The validity of every credential, in clock steps"),
    MaxCreds: bound("The most credentials"),
    MaxOperatorMoves: bound("How many credentials the operator signs without the issuer's duties"),
    MaxInstrs: bound("The most instructions"),
  },
};

/** The constants a model file declares and the register lacks, and those the register has and the file lacks. */
export function unregistered(): string[] {
  const gaps: string[] = [];
  for (const model of Object.keys(SPEC) as Model[]) {
    const declared = constsOf(SPEC[model]);
    for (const name of declared) if (!CONSTANTS[model][name]) gaps.push(`${model}: constant ${name} is not in rules.mts`);
    for (const name of Object.keys(CONSTANTS[model])) if (!declared.includes(name)) gaps.push(`${model}: rules.mts names ${name}, which the model does not declare`);
    for (const [name, c] of Object.entries(CONSTANTS[model])) {
      if ((c.kind === "rule") !== (c.status !== undefined)) gaps.push(`${model}: ${name} needs a status exactly when it is a rule`);
      if ((c.kind === "rule" || c.kind === "option") !== (c.carriedBy !== undefined)) gaps.push(`${model}: ${name} needs what carries it exactly when it is a rule or an option`);
    }
  }
  return gaps;
}

/** Whether a module has the rule or option `name` on. */
export const isOn = (model: Model, name: string, value: string): boolean => value === (CONSTANTS[model][name].on ?? "true");

/** How module `other` differs from module `base`: the constants with another value, without the bounds. */
export type Difference = { name: string; constant: Constant; from: string; to: string };
export function differences(model: Model, base: string, other: string): Difference[] {
  const a = paramsOf(SPEC[model], base);
  const b = paramsOf(SPEC[model], other);
  return Object.keys(a).filter((name) => a[name] !== b[name] && CONSTANTS[model][name].kind !== "bound")
    .map((name) => ({ name, constant: CONSTANTS[model][name], from: a[name], to: b[name] }));
}

/** The bounds in which module `other` differs from module `base`. */
export function boundChanges(model: Model, base: string, other: string): Difference[] {
  const a = paramsOf(SPEC[model], base);
  const b = paramsOf(SPEC[model], other);
  return Object.keys(a).filter((name) => a[name] !== b[name] && CONSTANTS[model][name].kind === "bound")
    .map((name) => ({ name, constant: CONSTANTS[model][name], from: a[name], to: b[name] }));
}

/** Whether two modules have the same bounds. */
export function sameBounds(model: Model, base: string, other: string): boolean {
  const a = paramsOf(SPEC[model], base);
  const b = paramsOf(SPEC[model], other);
  return Object.keys(a).every((name) => CONSTANTS[model][name].kind !== "bound" || a[name] === b[name]);
}

/**
 * What a control lacks or adds, compared with its design, in words: a rule switched off, or something more in the
 * world or in the attacker's hands. A control differs from its design in one constant. `changeOf` throws for any
 * other pair, and for one whose sense the register does not give (see `adds`).
 */
export type Change = Difference & {
  /** `without`: the design has the rule and the control does not. `with`: the control has something more. */
  sense: "without" | "with";
  text: string;
};
export function changeOf(model: Model, design: string, control: string): Change {
  const all = differences(model, design, control);
  if (all.length !== 1 || !sameBounds(model, design, control)) {
    throw new Error(
      `${control} is no control of ${design}: it differs in ${all.map((d) => d.name).join(", ") || "nothing"}` +
        (sameBounds(model, design, control) ? "" : " and in its bounds"),
    );
  }
  const d = all[0];
  const { kind, title } = d.constant;
  if (kind === "rule" || kind === "option") {
    // A rule with more than two values can have two controls in one family: the value tells them apart.
    const text = /^(true|false)$/.test(d.to) ? title : `${title} (${d.to} instead of ${d.from})`;
    if (isOn(model, d.name, d.from) && !isOn(model, d.name, d.to)) return { ...d, sense: "without", text };
    if (!isOn(model, d.name, d.from) && isOn(model, d.name, d.to)) return { ...d, sense: "with", text };
    throw new Error(`${control} and ${design} both have ${d.name} ${isOn(model, d.name, d.from) ? "on" : "off"}.`);
  }
  // Only a value that adds to the other counts: a swap (`Set(A0)` for `Set(B0)`) or a value with less says nothing
  // about what one more thing lets through.
  if (!adds(d.constant, d.from, d.to)) {
    throw new Error(`${control} does not add to ${design}: ${d.name} is ${d.to} instead of ${d.from}, which the register does not order.`);
  }
  return { ...d, sense: "with", text: `${title}: ${d.to} instead of ${d.from}` };
}

const members = (value: string): string[] | undefined =>
  /^Set\((.*)\)$/.exec(value)?.[1].split(",").map((m) => m.trim()).filter(Boolean);

/** Whether value `to` of constant `c` puts more in the world or in the attacker's hands than `from`. */
export function adds(c: Constant, from: string, to: string): boolean {
  if (c.more !== undefined) return to === c.more && from !== to;
  if (from === "false" && to === "true") return true;
  if (/^\d+$/.test(from) && /^\d+$/.test(to)) return Number(to) > Number(from);
  const [a, b] = [members(from), members(to)];
  return a !== undefined && b !== undefined && b.length > a.length && a.every((m) => b.includes(m));
}

// Self-check of `adds`: a larger set adds, a swap and a smaller set do not, and `more` orders a view.
const ADDS_CASES: [Constant, string, string, boolean][] = [
  [CONSTANTS.chain.Insiders, "Set()", "Set(B0)", true],
  [CONSTANTS.chain.Insiders, "Set(B0)", "Set(A0)", false],
  [CONSTANTS.keylog.Insiders, "Set(A1, A2)", "Set(A1)", false],
  [CONSTANTS.keylog.RecoveryHolders, "Set(R)", "Set(R1)", false],
  [CONSTANTS.chain.Verifier, "Current", "Fresh", true],
  [CONSTANTS.chain.Verifier, "Fresh", "Current", false],
];
for (const [c, from, to, want] of ADDS_CASES) if (adds(c, from, to) !== want) throw new Error(`adds(${c.title}, ${from}, ${to}) is not ${want}`);
