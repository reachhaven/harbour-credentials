/**
 * What the state charts and the generated tables say: the lines of a box (the model's `chart` value of a state), the
 * legend of those lines, a property's plain statement and kind, the word for a result, and the scenarios a family
 * draws. `charts.mts` and `check.mts` take their words from here, so the legend and the tables say the same.
 */

import { parseTla, type Tla } from "./graph.mts";
import { holdsShown, planOf, propertiesOf, type Family } from "./plans.mts";
import { SCENARIOS, type Role, type Scenario } from "./scenarios.mts";
import { docOf, modelOf, paramsOf, type Model } from "./spec.mts";

/**
 * `plain`: nothing to remark. `differs`: a verifier accepts something the honest parties did not write, within
 * what the design allows. `beyond`: a limit the design admits is reached. `broken`: a guarantee breaks.
 */
export type Box = { lines: string[]; kind: "plain" | "differs" | "beyond" | "broken"; broken: string[] };

const rec = (v: Tla): Record<string, Tla> => {
  if (typeof v === "object" && "rec" in v) return v.rec;
  // TLC prints an empty function as an empty sequence.
  if (typeof v === "object" && "seq" in v && v.seq.length === 0) return {};
  throw new Error(`not a record: ${JSON.stringify(v)}`);
};
const set = (v: Tla): Tla[] => {
  if (typeof v === "object" && "set" in v) return v.set;
  throw new Error(`not a set: ${JSON.stringify(v)}`);
};
/**
 * A passkey of the key log model: the person's first (gen 0), its replacement (1, A1'), their second (2, A1+), or a
 * new one after those (3 on, `freshGen` in keylog.qnt: A1'', A1''' and so on); `X` is the operator's.
 */
const passkey = (v: Tla): string => {
  const { who, gen } = rec(v);
  const n = gen as number;
  return who === "X" ? "X" : `${who}${n === 2 ? "+" : "'".repeat(n >= 3 ? n - 1 : n)}`;
};
const passkeys = (v: Tla): string => set(v).map(passkey).sort().join(", ") || "none";

/** The limits of the key log design (`beyond` in keylog.qnt's `chart`), as a box says them. */
const LIMITS: Record<string, string> = {
  loweredQuorumKeepsLogHonest: "the admins lowered m to what the operator can sign with",
  operatorRenewsNoSeat: "the operator renewed a seat",
  quorumCanBeRestored: "fewer admins than m cannot seat anyone",
};
export const limitPhrase = (name: string): string => {
  if (!LIMITS[name]) throw new Error(`boxes.mts has no phrase for the limit ${name}.`);
  return LIMITS[name];
};

function keylogBox(label: Tla): Box {
  const c = rec(label);
  const admins = rec(c.admins);
  const lines = Object.keys(admins).sort().map((p) => {
    const a = rec(admins[p]);
    return `${p}: ${a.standing}${a.standing === "active" ? ` with ${passkeys(a.passkeys)}` : ""}`;
  });
  lines.push(`m = ${c.m}`);
  const differs: string[] = [];
  if (c.verifier === "accepts") {
    const seen = rec(c.acceptedAdmins);
    for (const p of Object.keys(seen).sort()) {
      const honest = p in admins ? passkeys(rec(admins[p]).passkeys) : "none";
      if (passkeys(seen[p]) !== honest) differs.push(`${p} with ${passkeys(seen[p])}`);
    }
    if (c.acceptedM !== c.m) differs.push(`m = ${c.acceptedM}`);
  }
  lines.push(`verifier: ${c.verifier}${differs.length ? ` and sees ${differs.join("; ")}` : ""}`);
  if ((c.withheld as number) > 0) lines.push(`not served: ${c.withheld} honest ${c.withheld === 1 ? "entry" : "entries"}`);
  const beyond = (set(c.beyond) as string[]).sort();
  const broken = (set(c.broken) as string[]).sort();
  lines.push(...beyond.map((name) => `KNOWN LIMIT: ${limitPhrase(name)}`), ...broken.map((name) => `BREAKS: ${name}`));
  return { lines, broken, kind: broken.length ? "broken" : beyond.length ? "beyond" : differs.length ? "differs" : "plain" };
}

function chainBox(label: Tla): Box {
  const c = rec(label);
  const replaced = (flag: Tla) => (flag ? ", passkey replaced" : "");
  // Offboarding O1 retires its admins' passkeys by rule (c) and leaves their credentials as they are.
  const admin = (standing: Tla) => (standing === "removed" && c.organisation === "offboarded" ? "retired, O1 offboarded" : standing);
  const lines = [`trust anchor admin A: ${c.trustAnchorAdmin}`, `organisation O1: ${c.organisation}`];
  if (c.admin !== "none") lines.push(`admin B: ${admin(c.admin)}${replaced(c.adminPasskeyReplaced)}`);
  if (c.secondAdmin !== "none") lines.push(`admin E: ${admin(c.secondAdmin)}`);
  if (c.member !== "none") lines.push(`member C: ${c.member}${replaced(c.memberPasskeyReplaced)}`);
  const removals = set(c.removals).map(rec).map((r) => `removal accepted: ${r.of}, signed by ${r.by}`).sort();
  const gains = set(c.gains).map(rec).map((g) =>
    `verifies unchecked: ${g.sub}${g.role ? ` as ${g.role} of ${g.org}` : ""}${g.key ? ` with ${g.key}` : ""}, approved by ${g.by}` +
    (g.spoke ? "" : ", which spoke for nobody")).sort();
  const broken = (set(c.broken) as string[]).sort();
  return {
    lines: [...lines, ...removals, ...gains, ...broken.map((name) => `BREAKS: ${name}`)], broken,
    kind: broken.length ? "broken" : gains.length ? "differs" : "plain",
  };
}

export const boxOf = (model: Model, label: string): Box => (model === "keylog" ? keylogBox : chainBox)(parseTla(label));

// --- the legend ----------------------------------------------------------------------------------------------------

/** A kind of line a box can show: the line's form, an example and what it means. */
export type Entry = { line: RegExp; example: string; means: string };

/** The lines `charts.mts` adds to a box: its number, a control's difference, and the operator's moves inside it. */
const DRAWN: Entry[] = [
  { line: /^\d+( START)?$/, example: "1 START", means: "The box's number in reading order. START marks the box every run begins in: before the first entry." },
  { line: /^only (without|with): .+$/, example: "only without: …", means: "First line of a box only a control reaches: the control's one difference from the design." },
  {
    line: /^operator, no change: .+$/, example: "operator, no change: forges, colludes",
    means: "The operator's moves that stay inside this box: they change nothing the box shows, so no arrow is drawn for them. `forges` is the model action `operatorForges`.",
  },
  { line: /^BREAKS: \w+$/, example: "BREAKS: acceptedLogIsHonest", means: "This guarantee breaks in this state." },
];
const STANDING = "none (never seated), active (a passkey of theirs speaks for them), lapsed (seated, but no credential for them is in force), removed (every passkey of theirs is retired: their credential was revoked or they were removed)";

export const LEGEND: Record<Model, Entry[]> = {
  keylog: [
    DRAWN[0],
    { line: /^A\d: none$/, example: "A1: none", means: "Trust anchor admin A1 is not seated yet." },
    { line: /^A\d: active with .+$/, example: "A1: active with A1, A1+", means: "A1 is seated, and the honest log lists these passkeys for them." },
    { line: /^A\d: lapsed$/, example: "A1: lapsed", means: "A1's credential has passed its `exp`." },
    { line: /^A\d: no passkey$/, example: "A1: no passkey", means: "A1 is still seated, but every passkey of theirs is removed." },
    { line: /^A\d: removed$/, example: "A1: removed", means: "A1 was demoted or revoked." },
    { line: /^m = \d+$/, example: "m = 2", means: "The number of admins the honest log needs for an entry of the security layer." },
    { line: /^verifier: nothing served$/, example: "verifier: nothing served", means: "The operator has served no log yet." },
    { line: /^verifier: accepts$/, example: "verifier: accepts", means: "A verifier that pinned the first entry accepts the served log, and derives from it what the honest log gives." },
    {
      line: /^verifier: accepts and sees .+$/, example: "verifier: accepts and sees A1 with X",
      means: "It accepts, and derives something other than the honest log: here X as A1's only passkey. `with none` is no passkey, `m = 1` another m.",
    },
    { line: /^verifier: rejects( a fork)?$/, example: "verifier: rejects", means: "It refuses the served log, or refuses it as a fork of the log it pinned." },
    { line: /^not served: \d+ honest entr(y|ies)$/, example: "not served: 1 honest entry", means: "The served log leaves out this many entries of the honest log." },
    {
      line: /^KNOWN LIMIT: .+$/, example: "KNOWN LIMIT: the operator renewed a seat",
      means: `A limit the design admits is reached. It is no failure: the model shows the attack is real. The three: ${Object.entries(LIMITS).map(([name, phrase]) => `${phrase} (\`${name}\`)`).join(", ")}.`,
    },
    ...DRAWN.slice(1),
  ],
  // The example of a broken guarantee is one the chain's boxes can name.
  chain: [
    DRAWN[0],
    { line: /^trust anchor admin A: (none|active|lapsed|removed)$/, example: "trust anchor admin A: active", means: `Trust anchor admin A, with passkey A0: ${STANDING}.` },
    { line: /^organisation O1: (none|onboarded|offboarded)$/, example: "organisation O1: offboarded", means: "Organisation O1: not onboarded yet, onboarded, or offboarded (its organisation credential is revoked)." },
    { line: /^admin B: (active|lapsed|removed|retired, O1 offboarded)(, passkey replaced)?$/, example: "admin B: active, passkey replaced", means: "O1's admin B, with passkey B0, recovery passkey B2, and B1 once B0 is replaced. Standing as for A, or `retired, O1 offboarded`: offboarding O1 retired B's passkeys and left B's credential as it is." },
    { line: /^admin E: (active|lapsed|removed|retired, O1 offboarded)$/, example: "admin E: active", means: "O1's second admin E, with passkey E0. Standing as for B." },
    { line: /^member C: (active|lapsed|removed)(, passkey replaced)?$/, example: "member C: removed", means: "Member C of O1, with passkey C0, and C1 once C0 is replaced. Standing as for A." },
    { line: /^removal accepted: \w+, signed by \w+$/, example: "removal accepted: O1, signed by A0", means: "The verifier accepts a revocation instruction for the credential of this holder (O1: the organisation credential), signed with this passkey." },
    {
      line: /^verifies unchecked: .+$/, example: "verifies unchecked: X as admin of O1 with X0, approved by B0",
      means: "A credential the issuer did not check verifies: its holder, role, organisation and passkey, and the passkey that approved it. `which spoke for nobody`: that passkey spoke for no role when it signed.",
    },
    ...DRAWN.slice(1, 3),
    { ...DRAWN[3], example: "BREAKS: noMemberWithoutOrgAdminPasskey" },
  ],
};

// Each example the legend shows is a line its own pattern accepts.
for (const [model, entries] of Object.entries(LEGEND)) {
  for (const e of entries) if (!e.line.test(e.example)) throw new Error(`The ${model} legend example "${e.example}" does not match its line.`);
}

/** The entry of the legend that explains a line of a box, or an error: every line drawn is in the legend. */
export function legendOf(model: Model, line: string): Entry {
  const entry = LEGEND[model].find((e) => e.line.test(line));
  if (!entry) throw new Error(`The legend in boxes.mts does not explain the ${model} box line "${line}".`);
  return entry;
}

// --- properties and results ----------------------------------------------------------------------------------------

/**
 * How a property counts, in the words of the model page ("Words for results"). The scenario catalogue gives each
 * checked property one role, and a residual is a limit.
 */
export type Kind = "guarantee" | "limit" | "definitional" | "observation";
const ROLE: Record<Role, Kind> = { guarantee: "guarantee", residual: "limit", definitional: "definitional", observation: "observation" };

export function kindOf(model: Model, name: string): Kind {
  const kinds = new Set(SCENARIOS.flatMap((s) => s.covers.filter((c) => c.model === model && c.name === name).map((c) => ROLE[c.role])));
  if (kinds.size !== 1) throw new Error(`${model}:${name} has ${kinds.size ? `the roles ${[...kinds].join(", ")}` : "no role"} in scenarios.mts.`);
  return [...kinds][0];
}

/** The words for a result, as the model page defines them under "Words for results". */
export type Word = "holds" | "breaks" | "reached" | "never reached" | "no evidence" | "not run yet";

/** The result of property `name` of kind `kind` in a module with these verdicts. A limit breaks as planned. */
export function verdict(kind: Kind, verdicts: Record<string, boolean>, name: string): Word {
  if (kind === "observation") return verdicts[name] ? "reached" : "never reached";
  if (!verdicts[name]) return "breaks";
  return holdsShown(verdicts, name) ? "holds" : "no evidence";
}

/**
 * A property's meaning in plain words: its `///` comment in the model without the name or label it starts with,
 * only its first sentence when `short`. Pipes are escaped for a table cell.
 */
export function statement(spec: string, name: string, short = false, main?: string): string {
  const doc = (docOf(spec, name, main) ?? name).replace(/\s+/g, " ").replace(new RegExp(`^${name}(, a limit of the design)?: `), "").replace(/^Residual[^:]*: /, "");
  const text = short ? doc.replace(/(?<=\.)\s.*$/, "") : doc;
  return (text.charAt(0).toUpperCase() + text.slice(1)).replaceAll("|", "\\|");
}

/** The anchor Python-Markdown's `toc` gives a heading. The pages link to a family's section by its title's. */
export const slug = (title: string): string =>
  title.normalize("NFKD").replace(/[^\x00-\x7f]/g, "").replace(/[^\w\s-]/g, "").trim().toLowerCase().replace(/[-\s]+/g, "-");

// --- scenarios -----------------------------------------------------------------------------------------------------

/** Whether module `main` imports its model with the constants scenario `s` needs. */
const meets = (s: Scenario, spec: string, main: string): boolean => {
  const key = `${spec} ${main}`;
  // paramsOf cuts the module out of the whole model text on every call: once per module is enough.
  const params = PARAMS.get(key) ?? PARAMS.set(key, paramsOf(spec, main)).get(key)!;
  return Object.entries(s.needs ?? {}).every(([name, value]) => params[name] === value);
};
const PARAMS = new Map<string, Record<string, string>>();

/** The scenarios whose needs module `main` meets and which cover property `name`. */
export const scenariosOf = (spec: string, main: string, name: string): Scenario[] =>
  SCENARIOS.filter((s) => meets(s, spec, main) && s.covers.some((c) => c.model === modelOf(spec) && c.name === name));

/** The scenarios the register says a family's chart draws (`chart` in `scenarios.mts`). */
export const drawnScenarios = (family: Family): Scenario[] => SCENARIOS.filter((s) => s.chart?.includes(family.id));

/**
 * The scenarios a family can draw: those whose needs a module of the family meets and which cover a property that
 * module checks. A family that `chart` names must be able to draw the scenario.
 */
export const drawableScenarios = (family: Family): Scenario[] =>
  SCENARIOS.filter((s) => [family.design, ...family.controls].some((main) => {
    const checked = propertiesOf(planOf(main));
    return meets(s, family.spec, main) && s.covers.some((c) => c.model === modelOf(family.spec) && checked.includes(c.name));
  }));
