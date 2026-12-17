/**
 * Checks the passkey evidence models keylog.qnt and chain.qnt.
 *
 * Without arguments it runs no model checker. It checks the registers against the model text (every constant is
 * classified, every scenario names actions and properties the models declare, every checked property belongs to a
 * scenario), the results recorded in results.json against the plans and against the model text they were produced
 * from, that every rule has a pair of modules which differ in that rule alone and in which a property holds with
 * it and breaks without it, and that the generated parts of the documentation match all of this.
 *
 * `--run [module ...]` explores the named modules (every module without a name) exhaustively with TLC, one after
 * the other, and compares each verdict with the plan. With `MVES_UPDATE=1` it records the results in results.json
 * and graphs.json and rewrites the generated parts of the documentation.
 *
 * `--baseline <commit>` writes baseline.json from the results.json of that commit and checks nothing else.
 *
 * Usage: `corepack yarn node models/check.mts [--run [module ...] | --baseline <commit>]`.
 */

import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { updateDocument } from "@reachhaven/mves-check";

import { boxOf, drawableScenarios, kindOf, scenariosOf, slug, statement, verdict } from "./boxes.mts";
import { explore, stepActions } from "./graph.mts";
import { CHAIN_RESIDUALS, expected, FAMILIES, holdsShown, NO_PREMISE, OPERATOR_ALONE, planOf, PLANS, plansOf, PREMISES, propertiesOf, PUBLISHED, TA_ACTIVE, type Plan } from "./plans.mts";
import { loadBaseline, loadGraphs, loadResults, save, writeBaseline, type Recorded, type RecordedGraph } from "./recorded.mts";
import { boundChanges, changeOf, CONSTANTS, differences, unregistered, type Change } from "./rules.mts";
import { checkCatalogue, checkShown, CLAIMS, GROUPS, modelOfGroup, SCENARIOS, uncovered, type Group, type Scenario } from "./scenarios.mts";
import { actionsOf, fingerprint, here, modelOf, modulesOf, namesOf, observationsOf, paramsOf, SPEC, type Model } from "./spec.mts";
import { probe, tlcJar } from "./tlc.mts";

const README = here("README.md");
const PAGE = here("../../../../docs/specs/passkey-evidence-model.md");
const STATES = here("../../../../docs/specs/passkey-evidence-states.md");
const MODELS: Model[] = ["keylog", "chain"];
const update = Boolean(process.env.MVES_UPDATE);
// Runs side by side must not share a file: each one rewrites results.json from what it read at its start. With
// `MVES_RECORDS=<folder>`, `--run` writes each module's record to <folder>/<module>.json instead and leaves the
// documents as they are, and `--merge <folder>` records those files afterwards, in one step.
const recordsTo = process.env.MVES_RECORDS;

const problems: string[] = [];

const args = process.argv.slice(2);
if (args[0] === "--baseline") {
  if (!args[1]) throw new Error("Usage: check.mts --baseline <commit>");
  const written = writeBaseline(args[1]);
  console.log(`baseline.json: ${Object.keys(written.modules).length} modules recorded at ${written.commit}`);
  process.exit(0);
}

// --- the registers against the model text --------------------------------------------------------------------------

problems.push(...unregistered());
for (const model of MODELS) {
  const planned = new Set(plansOf(model).map((p) => p.main));
  for (const main of modulesOf(SPEC[model])) if (!planned.has(main)) problems.push(`${model}: module ${main} has no plan`);
  for (const plan of plansOf(model)) {
    if (!modulesOf(SPEC[model]).includes(plan.main)) problems.push(`${model}: the plans name ${plan.main}, which the model does not declare`);
    const names = namesOf(plan.spec);
    for (const name of plan.invariants) if (!names.has(name)) problems.push(`${plan.main}: the model does not declare ${name}`);
    for (const name of plan.violated) if (!plan.invariants.includes(name)) problems.push(`${plan.main}: ${name} must break and is not checked`);
    const observations = observationsOf(plan.spec, plan.main);
    for (const name of plan.unreached) if (!observations.includes(name)) problems.push(`${plan.main}: ${name} must stay out of reach and is no observation of the module`);
  }
}
for (const family of FAMILIES) {
  for (const control of family.controls) {
    try {
      changeOf(modelOf(family.spec), family.design, control);
    } catch (error) {
      problems.push(`${family.id}: ${(error as Error).message}`);
    }
  }
}
// A module with smaller bounds stands in for one that does not finish at its own: nothing but bounds differ, each
// is at most the original's, and it shows the same observations. Every module that does not finish has one.
for (const plan of PLANS) {
  if (plan.unfinished && !PLANS.some((p) => p.smallerThan === plan.main)) problems.push(`${plan.main} does not finish at its bounds, and no module with smaller bounds stands in for it (smallerThan)`);
  if (!plan.smallerThan) continue;
  const original = PLANS.find((p) => p.main === plan.smallerThan);
  if (!original?.unfinished || original.spec !== plan.spec) {
    problems.push(`${plan.main}: smallerThan names ${plan.smallerThan}, which is no module of its model registered as unfinished`);
    continue;
  }
  const model = modelOf(plan.spec);
  const other = differences(model, original.main, plan.main).map((d) => d.name);
  if (other.length) problems.push(`${plan.main} differs from ${original.main} in more than its bounds: ${other.join(", ")}`);
  const bounds = boundChanges(model, original.main, plan.main);
  if (!bounds.length || bounds.some((b) => !(Number(b.to) < Number(b.from)))) problems.push(`${plan.main}: each bound that differs from ${original.main} must be smaller, and at least one must differ`);
  if (observationsOf(plan.spec, plan.main).join() !== observationsOf(plan.spec, original.main).join()) problems.push(`${plan.main} must show the observations of ${original.main}`);
  if (plan.invariants.join() !== original.invariants.join()) problems.push(`${plan.main} must check the invariants of ${original.main}`);
}

// A guarantee "A implies B" is evidence only where A is reached: some module that checks it, and that finishes at
// its bounds, must plan the observation that shows A.
for (const [guarantee, premise] of Object.entries(PREMISES)) {
  const shows = PLANS.filter((p) => p.invariants.includes(guarantee) && !p.unfinished)
    .some((p) => observationsOf(p.spec, p.main).includes(premise) && !p.unreached.includes(premise));
  if (!shows) problems.push(`${guarantee}: no module that checks it plans ${premise}, which shows its premise, as reached`);
}
// Every checked invariant has a premise, or a reason in NO_PREMISE why it needs none.
const invariantsChecked = new Set(PLANS.flatMap((p) => p.invariants));
for (const name of invariantsChecked) {
  if (PREMISES[name] && NO_PREMISE[name]) problems.push(`${name} has a premise in PREMISES and a reason in NO_PREMISE to need none`);
  if (!PREMISES[name] && !NO_PREMISE[name]) problems.push(`${name}: no premise in PREMISES and no reason in NO_PREMISE`);
}
for (const name of [...Object.keys(PREMISES), ...Object.keys(NO_PREMISE)]) {
  if (!invariantsChecked.has(name)) problems.push(`plans.mts gives a premise or a reason for ${name}, which no plan checks`);
}
const checked: Record<Model, Set<string>> = { keylog: new Set(), chain: new Set() };
for (const plan of PLANS) for (const name of propertiesOf(plan)) checked[modelOf(plan.spec)].add(name);
// The rules a scenario or a claim names are rules, candidates or options of its model, and a claim's modules check its
// properties.
for (const s of SCENARIOS) {
  for (const entry of s.closedBy ?? []) {
    const [model, name] = entry.split(" ") as [Model, string];
    if (!["rule", "option"].includes(CONSTANTS[model]?.[name]?.kind ?? "")) problems.push(`scenarios.mts: ${s.id} is closed by ${entry}, which is no rule or option`);
  }
}
for (const claim of CLAIMS) {
  for (const name of claim.closedBy ?? []) if (CONSTANTS[claim.model][name]?.kind !== "rule") problems.push(`scenarios.mts: the claim "${claim.text}" names ${name}, which is no rule of ${claim.model}`);
  for (const main of claim.breaksIn ?? []) {
    for (const name of claim.names) if (!PLANS.find((p) => p.main === main)?.invariants.includes(name)) problems.push(`scenarios.mts: the claim "${claim.text}" expects ${name} to break in ${main}, which does not check it`);
  }
}
problems.push(...checkCatalogue(checked, { keylog: actionsOf(SPEC.keylog), chain: actionsOf(SPEC.chain) }));
problems.push(...uncovered({ keylog: stepActions(SPEC.keylog), chain: stepActions(SPEC.chain) }));
if (problems.length) {
  console.error(`The registers and the models disagree:\n${problems.join("\n")}`);
  process.exit(1);
}

// --- running -------------------------------------------------------------------------------------------------------

const results = loadResults();
const graphs = loadGraphs();

if (args[0] === "--run") {
  const named = args.slice(1);
  const unknown = named.filter((main) => !PLANS.some((p) => p.main === main));
  if (unknown.length) throw new Error(`No module ${unknown.join(", ")}.`);
  await tlcJar();
  for (const plan of PLANS.filter((p) => named.length === 0 || named.includes(p.main))) {
    const started = Date.now();
    const observations = observationsOf(plan.spec, plan.main);
    const print = fingerprint(plan.spec, plan.main, propertiesOf(plan));
    let found: Recorded;
    if (plan.chart) {
      const graph = await explore(plan.spec, plan.main, plan.invariants, observations);
      found = { fingerprint: print, states: graph.states, transitions: graph.transitions, depth: graph.depth, verdicts: graph.verdicts };
      graphs[plan.main] = {
        fingerprint: print, pairs: graph.pairs, labels: graph.labels, initial: graph.initial, edges: graph.edges,
        runs: Object.fromEntries(Object.entries(graph.runs).map(([name, steps]) => [name, steps.map(({ action, box }) => ({ action, box }))])),
      };
      if (process.env.MVES_STATES) {
        // A development aid: every run with the box and the full state after each step.
        for (const [name, steps] of Object.entries(graph.runs)) {
          writeFileSync(`${process.env.MVES_STATES}/${plan.main}.${name}.txt`, steps.map((s) =>
            `${s.action || "init"}\n${boxOf(modelOf(plan.spec), graph.labels[s.box]).lines.map((l) => `    ${l}`).join("\n")}\n  ${s.state}\n`).join(""));
        }
      }
      for (const [name, steps] of Object.entries(graph.runs)) {
        if (plan.invariants.includes(name)) console.log(`  ${name} breaks after: ${steps.slice(1).map((s) => s.action).join(" > ")}`);
      }
    } else {
      const probed = await probe(plan.spec, plan.main, plan.invariants, observations, Number(process.env.MVES_WORKERS ?? 2));
      found = { fingerprint: print, states: probed.states, transitions: probed.transitions, depth: probed.depth, verdicts: probed.verdicts };
    }
    const before = results[plan.main];
    const changed = before
      ? [
          ...(before.states !== found.states ? [`states ${before.states} -> ${found.states}`] : []),
          ...(before.transitions !== found.transitions ? [`transitions ${before.transitions} -> ${found.transitions}`] : []),
          ...Object.keys(found.verdicts).filter((n) => before.verdicts[n] !== undefined && before.verdicts[n] !== found.verdicts[n]).map((n) => `${n} ${before.verdicts[n]} -> ${found.verdicts[n]}`),
        ]
      : ["first record"];
    const off = Object.keys(found.verdicts).filter((name) => found.verdicts[name] !== expected(plan, name));
    console.log(
      `${off.length ? "UNEXPECTED" : "as planned"} ${plan.main}: ${found.states} states, ${found.transitions} transitions, depth ${found.depth}, ` +
        `${Math.round((Date.now() - started) / 1000)} s` + (changed.length ? `; against the record: ${changed.join(", ")}` : "; as recorded"),
    );
    for (const name of off) console.log(`  ${name} ${plan.invariants.includes(name) ? (found.verdicts[name] ? "holds" : "is violated") : found.verdicts[name] ? "is reached" : "is not reached"}`);
    results[plan.main] = found;
    if (recordsTo) writeFileSync(join(recordsTo, `${plan.main}.json`), JSON.stringify({ result: found, graph: plan.chart ? graphs[plan.main] : null }));
    else if (update) save(results, graphs);
  }
}
if (args[0] === "--merge") {
  if (!args[1]) throw new Error("Usage: check.mts --merge <folder>");
  for (const file of readdirSync(args[1]).filter((name) => name.endsWith(".json"))) {
    const main = file.slice(0, -".json".length);
    if (!PLANS.some((p) => p.main === main)) throw new Error(`${file}: there is no module ${main}.`);
    const { result, graph } = JSON.parse(readFileSync(join(args[1], file), "utf8")) as { result: Recorded; graph: RecordedGraph | null };
    results[main] = result;
    if (graph) graphs[main] = graph;
    console.log(`merged ${main}: ${result.states} states`);
  }
  if (update) save(results, graphs);
}

// --- the recorded results against the plans ------------------------------------------------------------------------

for (const plan of PLANS) {
  const recorded = results[plan.main];
  // The one state without a record the check accepts, for a module registered as not finishing at its bounds.
  if (plan.unfinished) {
    if (recorded) problems.push(`${plan.main} has a record, and plans.mts registers it as not finishing at its bounds`);
    continue;
  }
  if (!recorded) { problems.push(`${plan.main} has no recorded result`); continue; }
  if (recorded.fingerprint !== fingerprint(plan.spec, plan.main, propertiesOf(plan))) {
    problems.push(`${plan.main} was recorded for another model text or other properties: run it again`);
    continue;
  }
  if (plan.chart && graphs[plan.main]?.fingerprint !== recorded.fingerprint) problems.push(`${plan.main} has no recorded state chart of this model text`);
  for (const name of propertiesOf(plan)) {
    if (recorded.verdicts[name] === undefined) problems.push(`${plan.main}: ${name} has no recorded verdict`);
    else if (recorded.verdicts[name] !== expected(plan, name)) {
      problems.push(`${plan.main}: ${name} ${plan.invariants.includes(name) ? (recorded.verdicts[name] ? "holds, planned to break" : "is violated") : recorded.verdicts[name] ? "is reached, planned out of reach" : "is not reached"}`);
    }
  }
}
const current = (plan: Plan) => results[plan.main]?.fingerprint === fingerprint(plan.spec, plan.main, propertiesOf(plan));
const usable = PLANS.filter(current);

// The modules of baseline.json: a current record of one must give the states and every verdict `quint verify`
// recorded at the baseline commit. A module without a current record is a problem above already. Transitions are
// not compared: TLC counts one successor per enabled branch of a step, so its count follows how the guards are
// written. For `chainCombinedRules` the committed and the edited `chain.qnt` give the same states and different
// transitions (see Tooling on the model page).
const baseline = loadBaseline();
const atBase = `at ${baseline.commit.slice(0, 7)}`;
const say = (plan: Plan, name: string, value: boolean) =>
  plan.invariants.includes(name) ? (value ? "holds" : "is violated") : value ? "is reached" : "is not reached";
for (const [main, base] of Object.entries(baseline.modules)) {
  const plan = PLANS.find((p) => p.main === main);
  if (!plan) { problems.push(`${main} is in baseline.json and has no plan`); continue; }
  for (const [name, value] of Object.entries(base.verdicts)) {
    if (!propertiesOf(plan).includes(name)) problems.push(`${main}: ${name} is no longer checked; ${atBase} it ${say(plan, name, value)}`);
  }
  if (!current(plan)) continue;
  const r = results[main];
  if (r.states !== base.states) problems.push(`${main}: ${r.states} states, ${base.states} ${atBase}`);
  for (const [name, value] of Object.entries(base.verdicts)) {
    if (propertiesOf(plan).includes(name) && r.verdicts[name] !== value) {
      problems.push(`${main}: ${name} ${say(plan, name, r.verdicts[name])}, and ${atBase} it ${say(plan, name, value)}`);
    }
  }
}

// --- what the results show -----------------------------------------------------------------------------------------

/**
 * Two modules that differ in one constant and have the same bounds, and the invariants that hold in the first and
 * break in the second: what that one difference lets through. A hold whose premise (`PREMISES`) the first module does
 * not reach is vacuous and shows nothing, so it does not count. A pair whose sense the register does not give, such
 * as one insider swapped for another, is no pair (`changeOf` throws).
 */
type Pair = { model: Model; base: string; other: string; change: Change; breaks: string[] };
/**
 * Every such pair of modules, recorded or not, with the invariants the plans expect to hold in the first and break in
 * the second (`planned`). It names the pair that will show something once both modules have a current record; only
 * the records (`pairs`) say what a pair shows.
 */
type Planned = Omit<Pair, "breaks"> & { planned: string[] };
const planned: Planned[] = [];
for (const model of MODELS) {
  const plans = plansOf(model);
  const params = new Map(plans.map((p) => [p.main, paramsOf(p.spec, p.main)]));
  for (const a of plans) {
    for (const b of plans) {
      // A module that does not finish at its bounds never has a record; its stand-ins form the pair instead.
      if (a.unfinished || b.unfinished) continue;
      // One constant apart, a bound included, before `changeOf` checks the pair: it would throw for most of them.
      const [x, y] = [params.get(a.main)!, params.get(b.main)!];
      if (a === b || Object.keys(x).filter((name) => x[name] !== y[name]).length !== 1) continue;
      let change: Change;
      try { change = changeOf(model, a.main, b.main); } catch { continue; }
      planned.push({ model, base: a.main, other: b.main, change,
        planned: a.invariants.filter((name) => b.invariants.includes(name) && expected(a, name) && !expected(b, name)) });
    }
  }
}
const pairs: Pair[] = planned.filter((p) => current(planOf(p.base)) && current(planOf(p.other))).map((p) => ({
  model: p.model, base: p.base, other: p.other, change: p.change,
  breaks: planOf(p.base).invariants.filter((name) => planOf(p.other).invariants.includes(name) &&
    holdsShown(results[p.base].verdicts, name) && !results[p.other].verdicts[name]),
})).filter((p) => p.breaks.length);
/**
 * Whether a pair whose one difference is constant `name` may be credited with closing scenario `s`: a group of the
 * scenario names a rule shown by that constant (`GROUPS`), and an open scenario only by a candidate.
 */
const credits = (s: Scenario, model: Model, name: string) =>
  (s.closedBy ?? []).some((entry) => {
    const [m, rule] = entry.split(" ") as [Model, string];
    return m === model && (CONSTANTS[model][rule].shownBy ?? rule) === name && (!s.open || CONSTANTS[model][rule].status === "candidate");
  });
const same = (p: { base: string; other: string }) => (q: { base: string; other: string }) => q.base === p.base && q.other === p.other;
/**
 * What pair `p` shows of scenario `s`, in a module without the rule that meets the scenario's needs: the properties
 * covering it that the records break (`shown`) or the plans expect to break (`planned`), and the observations covering
 * it that the plans expect in reach with the rule and out of reach without it (`reached`).
 */
const flipsFor = (s: Scenario, p: Planned) => {
  const spec = planOf(p.other).spec;
  const covering = (name: string) => scenariosOf(spec, p.other, name).includes(s);
  const [a, b] = [planOf(p.base), planOf(p.other)];
  return {
    shown: (pairs.find(same(p))?.breaks ?? []).filter(covering),
    planned: p.planned.filter(covering),
    // Only an observation both modules declare: one the other module does not declare is unknown there, not out of reach.
    reached: a.unplanned || b.unplanned ? [] : observationsOf(spec, p.base).filter((name) => covering(name) && expected(a, name) &&
      observationsOf(spec, p.other).includes(name) && !expected(b, name)),
  };
};
/** The pairs of modules that differ in rule or option `rule` alone: with it in the first, without it in the second. */
const pairsOf = (model: Model, rule: string) =>
  planned.filter((p) => p.model === model && p.change.name === (CONSTANTS[model][rule].shownBy ?? rule) && p.change.sense === "without");
const entries = (s: Scenario) => (s.closedBy ?? []).map((entry) => entry.split(" ") as [Model, string]);

// The register of closing rules (`closedBy` in scenarios.mts), entered by hand, checked against the plans:
for (const s of SCENARIOS) {
  // an honest scenario is enabled, not closed;
  if (s.kind === "honest" && s.closedBy) problems.push(`scenarios.mts: ${s.id} is honest and names rules that close it`);
  for (const [model, rule] of entries(s)) {
    // a rule acts on the layer of its model, so a scenario of the other layer is not its to close;
    if (!(s.groups ?? []).some((group) => modelOfGroup(group) === model)) {
      problems.push(`scenarios.mts: ${s.id} is closed by ${model} ${rule}, but none of its groups is of ${model}`);
    }
    // a pair of modules that differ in the rule shows it: a covering property flips (planned or recorded) or a
    // covering observation goes out of reach, in a module that meets the needs. A pair without a planned verdict is
    // no evidence: the credit then waits for a module or a verdict in plans.mts, and the page says no pair shows it yet.
    // shortcut: this proves that a covered property flips, not that this scenario's attack flips it. A coarse property
    // that several attacks break lets a rule pass for any of them (S57 would accept QuorumByPerson, which breaks
    // acceptedLogIsHonest through S33). Telling them apart needs a property or observation per attack; until the
    // register has one for each, a credit through a shared property is checked by reading the pair's trace. Two more
    // limits: a scenario's needs are checked on one module of the pair only, the one without the rule (`flipsFor`);
    // and a planned flip that is wrong passes until a run of the pair contradicts it.
    const shows = pairsOf(model, rule).some((p) => {
      const f = flipsFor(s, p);
      return f.shown.length || f.planned.length || f.reached.length;
    });
    if (!shows) problems.push(`scenarios.mts: ${s.id} is closed by ${model} ${rule}, but no pair of modules shows this yet`);
  }
  // only candidates close it, or it needs m insiders or m recovery shares (the assumption is fewer): it stays open.
  const candidatesOnly = entries(s).length > 0 && entries(s).every(([model, rule]) => CONSTANTS[model][rule].status === "candidate");
  const beyond = ["Insiders", "RecoveryColluders"].some((name) => (s.needs?.[name]?.split(",").length ?? 0) >= 2);
  if ((candidatesOnly || beyond) && !s.open) {
    problems.push(`scenarios.mts: ${s.id} ${candidatesOnly ? "is closed by candidates only" : "needs m insiders or m recovery shares"}, but is not open`);
  }
}

/** The rules the scenarios of a group name, in the group's model. */
const rulesOf = (group: Group) => [...new Set(SCENARIOS.filter((s) => s.groups?.includes(group))
  .flatMap((s) => (s.closedBy ?? []).filter((entry) => entry.startsWith(`${modelOfGroup(group)} `)).map((entry) => entry.split(" ")[1])))];
/** The pairs that show what rule or option `name` is for: it is on in the first module and off in the second. */
const shows = (model: Model, name: string) =>
  pairs.filter((p) => p.model === model && p.change.name === name && p.change.sense === "without");

for (const model of MODELS) {
  for (const [name, constant] of Object.entries(CONSTANTS[model])) {
    if (constant.kind !== "rule") continue;
    if (!shows(model, constant.shownBy ?? name).length) {
      problems.push(`${model}: no two recorded modules differ in the rule ${name} alone with a property that holds with it and breaks without it`);
    }
  }
}
problems.push(...checkShown(usable.map((p) => ({ model: modelOf(p.spec), params: paramsOf(p.spec, p.main), verdicts: results[p.main].verdicts }))));

// --- the generated documentation -----------------------------------------------------------------------------------

// The documents show only records of the current model text. A record of another text counts as not run here, as a
// missing one does, so that no table presents it as a result. results.json keeps it until a run replaces it.
const stale = PLANS.filter((plan) => results[plan.main] && !current(plan));
for (const plan of stale) delete results[plan.main];

const code = (names: string[]) => names.map((name) => `\`${name}\``).join(", ");
const DNF = "does not finish at these bounds";
const unrun = (...mains: string[]) => mains.filter((main) => !results[main]);
/** The modules of `mains` without a record: not run yet, or registered as not finishing at their bounds. */
const missing = (...mains: string[]) => {
  const list = unrun(...mains);
  const stops = list.filter((main) => planOf(main).unfinished);
  const rest = list.filter((main) => !planOf(main).unfinished);
  return [...(rest.length ? [`not run yet: ${code(rest)}`] : []), ...(stops.length ? [`${DNF}: ${code(stops)}`] : [])].join(", ");
};
const pairText = (p: { base: string; other: string }) => `\`${p.base}\` against \`${p.other}\``;
// Not "nothing breaks": the second module may break properties the first does not check, or holds without its premise.
const keeps = (p: { base: string; other: string }) => `\`${p.other}\` breaks nothing that \`${p.base}\` keeps`;
/** A planned pair without a result: which of its modules has no record of the current model text. */
const notShown = (p: Planned, named = true) => {
  const pair = named ? `: ${pairText(p)}` : "";
  return unrun(p.base, p.other).length ? `not shown yet${pair}, ${missing(p.base, p.other)}`
    : `both recorded${pair}; ${keeps(p)}`;
};
/** The planned pairs of `list` that no record shows yet. */
const waiting = (list: Planned[]) => list.filter((p) => p.planned.length && !pairs.some(same(p)));

/** The combined modules without a state chart, their features, and the result of each listed property. */
function matrix(model: Model, columns: string[]): string {
  const rows = plansOf(model).filter((p) => p.features).map((p) => {
    const f = p.features!;
    const r = results[p.main];
    const cell = (name: string) => (r ? (r.verdicts[name] === undefined ? "not checked" : verdict(kindOf(model, name), r.verdicts, name)) : "not run yet");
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
    "",
    "A cell gives the result of the property in that module: holds, breaks or no evidence. \"not checked\": the module " +
      "does not check the property. \"not run yet\": the module has no record of the current model text.",
  ].join("\n");
}

/**
 * Every checked invariant, what it says, and its result in every module that checks it: where it breaks, where it
 * holds, where it holds without evidence because its premise (`PREMISES`) is not reached, and which modules have no
 * record of the current model text. Each row carries the anchor `property-<name>` that the state chart page links to.
 */
function evidence(): string {
  const rows: string[] = [];
  const anchored = new Set<string>();
  for (const model of MODELS) {
    for (const name of [...new Set(plansOf(model).flatMap((p) => p.invariants))]) {
      if (anchored.has(name)) problems.push(`${name} is an invariant of both models, so its anchor on the model page is not unique.`);
      anchored.add(name);
      const checking = plansOf(model).filter((p) => p.invariants.includes(name));
      rows.push(`| ${statement(SPEC[model], name, true)} | <a id="property-${name}"></a>\`${name}\` | ${kindOf(model, name)} | ${model} | ` +
        `${outcome(model, name, checking)} |`);
    }
  }
  return ["| What it says | Property | Kind | Model | Result |", "| --- | --- | --- | --- | --- |", ...rows].join("\n");
}

/**
 * The result of property `name` across `modules`, in the words of the model page, one line per word: where it breaks,
 * holds (with the premise that makes the hold evidence), has no evidence, is reached or never reached, and which of
 * the modules have no record of the current model text.
 */
function outcome(model: Model, name: string, modules: Plan[]): string {
  if (!modules.length) return "no module checks it with the constants these scenarios need";
  const kind = kindOf(model, name);
  const by = new Map<string, string[]>();
  const premise = PREMISES[name];
  for (const p of modules) {
    const r = results[p.main];
    let word: string = r?.verdicts[name] === undefined ? (p.unfinished ? DNF : "not run yet") : verdict(kind, r.verdicts, name);
    // A module that does not declare the premise never checks it: that is not "never reached".
    if (word === "no evidence" && r.verdicts[premise] === undefined) word = "no evidence, premise not checked";
    by.set(word, [...(by.get(word) ?? []), p.main]);
  }
  const lines = {
    breaks: (list: string[]) => `breaks in ${code(list)}`,
    holds: (list: string[]) => `holds in ${code(list)}${premise ? `, where \`${premise}\` is reached` : ""}`,
    "no evidence": (list: string[]) => `no evidence in ${code(list)}: \`${premise}\` is never reached there`,
    "no evidence, premise not checked": (list: string[]) => `no evidence in ${code(list)}: they do not check \`${premise}\``,
    reached: (list: string[]) => `reached in ${code(list)}`,
    "never reached": (list: string[]) => `never reached in ${code(list)}`,
    "not run yet": (list: string[]) => `not run yet: ${code(list)}`,
    [DNF]: (list: string[]) => `${DNF}: ${code(list)}`,
  };
  return Object.entries(lines).filter(([word]) => by.has(word)).map(([word, line]) => line(by.get(word)!)).join("<br>");
}

/**
 * Every rule (or option) of a model: what carries it, where the specification stands, and the modules that show what
 * it is for. A rule no record shows yet names the pairs of modules that will.
 */
function rulesTable(models: Model[], kind: "rule" | "option"): string {
  const rows: string[] = [];
  for (const model of models) {
    for (const [name, c] of Object.entries(CONSTANTS[model])) {
      if (c.kind !== kind) continue;
      const shown = shows(model, c.shownBy ?? name);
      const later = waiting(planned.filter((p) => p.model === model && p.change.name === (c.shownBy ?? name) && p.change.sense === "without"));
      const breaks = [...new Set(shown.flatMap((p) => p.breaks))];
      const where = [...shown.map(pairText), ...later.map((p) => notShown(p))].join("<br>") || "no pair of modules is planned to break a property without it";
      const recorded = planned.filter((p) => shown.some(same(p)));
      const closes = SCENARIOS.filter((s) => s.kind !== "honest" && credits(s, model, c.shownBy ?? name) && recorded.some((p) => flipsFor(s, p).shown.length));
      // Only what covers a scenario the rule is credited with, in a module that meets its needs; the rest flips in the
      // same pair as a side effect.
      const credited = breaks.filter((b) => closes.some((s) => recorded.some((p) => flipsFor(s, p).shown.includes(b))));
      const aside = breaks.filter((b) => !credited.includes(b));
      const broken = [...(credited.length ? [code(credited)] : []), ...(aside.length ? [`also breaks in the pair, not credited to it: ${code(aside)}`] : [])];
      rows.push(`| <a id="rule-${model}-${name}"></a>${c.title} (\`${model}\` \`${name}\`) | ${c.carriedBy} | ${c.status ?? "option"} | ` +
        `${closes.map((s) => `[${s.id}](#${s.id.toLowerCase()})`).join(", ") || "not shown yet"} | ${broken.join("<br>") || "not shown yet"} | ${where} |`);
    }
  }
  return [
    `| ${kind === "rule" ? "Rule" : "Option"} | What carries it in the credential model | Status | Scenarios it closes | Without it these break | Shown by |`,
    "| --- | --- | --- | --- | --- | --- |",
    ...rows,
  ].join("\n");
}

/** What the design does not withstand: one more thing in the world or in the attacker's hands, and what then breaks. */
function limitsTable(): string {
  const limit = (p: { change: Change }) => p.change.constant.kind !== "rule" && p.change.constant.kind !== "option";
  const rows = [
    ...pairs.filter(limit).map((p) => `| ${p.change.text} | ${pairText(p)} | ${code(p.breaks)} |`),
    ...waiting(planned.filter(limit)).map((p) => `| ${p.change.text} | ${notShown(p)} | not shown yet |`),
  ];
  return ["| One difference | Shown by | These then break |", "| --- | --- | --- |", ...rows].join("\n");
}

/**
 * Every attack and failure, with the rules and options the register names to close it (`closedBy`) and what their
 * pairs of modules show, in modules that meet the scenario's needs: the recorded pairs that break a property of it,
 * the planned pairs that wait for a record, and the pairs without a planned verdict. An open scenario says so first.
 */
function resolvedTable(): string {
  const rows = SCENARIOS.filter((s) => s.kind !== "honest").map((s) => {
    const cells = entries(s).filter(([model, rule]) => credits(s, model, CONSTANTS[model][rule].shownBy ?? rule)).map(([model, rule]) => {
      const c = CONSTANTS[model][rule];
      const name = `[${c.title}](#rule-${model}-${rule}) (\`${rule}\`${c.status === "candidate" ? ", a candidate, not in the design" : c.kind === "option" ? ", an option" : ""})`;
      const list = pairsOf(model, rule);
      const shown = list.filter((p) => flipsFor(s, p).shown.length);
      if (shown.length) return { text: name, breaks: shown.flatMap((p) => flipsFor(s, p).shown) };
      const later = list.filter((p) => !pairs.some(same(p)) && (flipsFor(s, p).planned.length || flipsFor(s, p).reached.length));
      if (later.length) return { text: `${name}: ${later.map((p) => notShown(p)).join("; ")}`, breaks: [] };
      return { text: `${name}: no pair shows this yet`, breaks: [] };
    });
    const closedBy = [...(s.open ? [`open: ${s.open}`] : []), ...cells.map((cell) => cell.text)].join("<br>") ||
      "no rule constant of the models: its group says which check closes it";
    const broken = [...new Set(cells.flatMap((cell) => cell.breaks))];
    return `| [${s.id}](#${s.id.toLowerCase()}) | ${s.title} | ${closedBy} | ${code(broken) || (cells.length ? "not shown yet" : "none")} |`;
  });
  return ["| ID | Scenario | Closed by | The property that breaks without it |", "| --- | --- | --- | --- |", ...rows].join("\n");
}

/**
 * The block of a group of the model page: its scenarios and the charts that draw them, the rules and options whose
 * pairs of modules break a property of them, and the result of each such property in every module that checks it
 * with the constants a scenario of the group needs. A group shows the properties of its own model only.
 */
function groupBlock(group: Group): string {
  const model: Model = group.startsWith("kl-") ? "keylog" : "chain";
  const list = SCENARIOS.filter((s) => s.groups?.includes(group));
  if (!list.length) problems.push(`The group ${group} has no scenario in scenarios.mts.`);
  const names = [...new Set(list.flatMap((s) => s.covers.filter((c) => c.model === model).map((c) => c.name)))];
  const families = FAMILIES.filter((f) => list.some((s) => s.chart?.includes(f.id)));
  const rows = rulesOf(group).flatMap((rule) => {
    const c = CONSTANTS[model][rule];
    const credited = list.filter((s) => credits(s, model, c.shownBy ?? rule));
    const head = `| [\`${rule}\`](#rule-${model}-${rule}) | ${c.status ?? "option"} |`;
    const found = planned.filter((p) => p.model === model && p.change.name === (c.shownBy ?? rule) && p.change.sense === "without").flatMap((p) => {
      // What the pair shows of the scenarios the register closes by this rule, in a module that meets their needs.
      const of = (key: "shown" | "planned" | "reached") => [...new Set(credited.flatMap((s) => flipsFor(s, p)[key]))];
      const [shown, plannedHere, reached] = [of("shown"), of("planned"), of("reached")];
      if (shown.length || plannedHere.length || reached.length) {
        const plan = [...(plannedHere.length ? [`planned to break ${code(plannedHere)}`] : []),
          ...(reached.length ? [`planned to reach ${code(reached)} only with it`] : [])].join(", ");
        return [`${head} ${pairText(p)} | ${shown.length ? `breaks without it: ${code(shown)}` : `${plan}; ${notShown(p, false)}`} |`];
      }
      const unplanned = [p.base, p.other].filter((main) => planOf(main).unplanned);
      const run = unrun(p.base, p.other).length ? missing(p.base, p.other) : "both recorded";
      // A pair planned to break only properties of other scenarios is named, and credited to none of these.
      if (p.planned.length || pairs.some(same(p))) {
        const breaks = pairs.find(same(p))?.breaks ?? [];
        const text = unrun(p.base, p.other).length ? `planned to break ${code(p.planned)}; ${run}`
          : breaks.length ? `breaks ${code(breaks)}` : `planned to break ${code(p.planned)}; ${run}, and ${keeps(p)}`;
        return [`${head} ${pairText(p)} | not for these scenarios (other properties, or constants they do not need): ${text} |`];
      }
      return [`${head} ${pairText(p)} | ` + (unplanned.length
        ? `no planned verdict: \`plans.mts\` plans none for ${code(unplanned)}, so no result is claimed for this pair |`
        : unrun(p.base, p.other).length
          ? `no effect planned: \`plans.mts\` expects \`${p.other}\` to break nothing that \`${p.base}\` keeps; ${run} |`
          : `no shown effect at these bounds: ${keeps(p)}; ${run} |`)];
    });
    return found.length ? found : [`${head} no pair | no pair of modules that differ in it alone is planned to break a property of these scenarios |`];
  });
  const properties = names.map((name) => {
    const modules = plansOf(model).filter((p) => propertiesOf(p).includes(name) && scenariosOf(p.spec, p.main, name).some((s) => list.includes(s)));
    // The evidence table anchors the invariants; an observation has no row there.
    const property = plansOf(model).some((p) => p.invariants.includes(name)) ? `[\`${name}\`](#property-${name})` : `\`${name}\``;
    return `| ${statement(SPEC[model], name, true)} | ${property} | ${kindOf(model, name)} | ${outcome(model, name, modules)} |`;
  });
  return [
    `Scenarios of this group, in \`${model}\`:`,
    "",
    ...list.map((s) => `- [${s.id}](#${s.id.toLowerCase()}), ${s.kind}${s.open ? ", open" : ""}: ${s.title}.`),
    "",
    families.length
      ? `Drawn in: ${families.map((f) => `[${f.title}](passkey-evidence-states.md#${slug(f.title)})`).join(", ")}.`
      : "No chart draws these scenarios.",
    "",
    ...(rows.length
      ? ["The rules and options that close them, as the register names them, with every pair of modules that differ in one of them " +
        "alone: the pairs planned to break a property of these scenarios, the controls planned to show no effect, and the " +
        "pairs without a planned verdict:", "",
        "| Rule | Status | Pair (with, without) | Result |", "| --- | --- | --- | --- |", ...rows]
      : ["The register names no rule that closes these scenarios."]),
    "",
    "Each property of these scenarios, in the modules that check it with the constants a scenario needs:",
    "",
    "| What it says | Property | Kind | Result |",
    "| --- | --- | --- | --- |",
    ...properties,
  ].join("\n");
}

/**
 * For the first screen of the model page: how many modules have a record of the current model text, and what the
 * records show of each claim of the verdict (`CLAIMS`): where its properties break, or which of them a pair of
 * modules that differ in one of its rules shows.
 */
function statusBlock(): string {
  const rows = CLAIMS.map((claim) => {
    if (claim.breaksIn) {
      return claim.breaksIn.map((main) => {
        const r = results[main];
        if (!r) return missing(main);
        const word = (name: string) => verdict(kindOf(claim.model, name), r.verdicts, name);
        return [...new Set(claim.names.map(word))].map((w) => `${w} in \`${main}\`: ${code(claim.names.filter((name) => word(name) === w))}` +
          `${w === "breaks" ? "" : ", against the claim"}`).join("<br>");
      }).join("<br>");
    }
    const rules = claim.closedBy!.map((rule) => CONSTANTS[claim.model][rule].shownBy ?? rule);
    // A claim about the design rests on pairs without its options (`OrgLogs`, `Crset`, `CrsetPinning`), which it leaves out.
    const options = Object.keys(CONSTANTS[claim.model]).filter((name) => CONSTANTS[claim.model][name].kind === "option");
    const plain = (main: string) => options.every((name) => paramsOf(planOf(main).spec, main)[name] !== "true");
    const ofRules = (p: { model: Model; base: string; change: Change }) =>
      p.model === claim.model && p.change.sense === "without" && rules.includes(p.change.name) && plain(p.base);
    const shown = claim.names.filter((name) => pairs.some((p) => ofRules(p) && p.breaks.includes(name)));
    const rest = claim.names.filter((name) => !shown.includes(name));
    const later = waiting(planned.filter((p) => ofRules(p) && p.planned.some((name) => rest.includes(name))));
    return [
      ...(shown.length ? [`shown for ${code(shown)}`] : []),
      ...(rest.length ? [`not shown yet for ${code(rest)}: ${later.length} ${later.length === 1 ? "pair of modules waits" : "pairs of modules wait"} for a record`] : []),
    ].join("<br>");
  }).map((cell, i) => `| ${CLAIMS[i].text} | ${cell} |`);
  // The limits and the decisions left open come from the register, not from a number in the prose.
  const open = SCENARIOS.filter((s) => s.open);
  rows.push(`| What the design leaves open, by the register: ${open.length} scenarios | ` +
    `${open.map((s) => `[${s.id}](#${s.id.toLowerCase()})`).join(", ")}: each says why in [Scenario by scenario](#scenario-by-scenario) |`);
  return [
    `${PLANS.filter((p) => results[p.main]).length} of ${PLANS.length} modules have a record of the current model text` +
      `${PLANS.some((p) => p.unfinished) ? `; ${PLANS.filter((p) => p.unfinished).length} do not finish at their bounds within the run limit ` +
        `(${code(PLANS.filter((p) => p.unfinished).map((p) => p.main))})` : ""}. What the ` +
      "records show of each claim above (details in the [evidence tables](#evidence-tables)):",
    "",
    "| Claim | What the records show |",
    "| --- | --- |",
    ...rows,
  ].join("\n");
}

/** The scenario catalogue: each scenario anchored by its ID, with the chart sections that draw it. */
function catalogue(): string {
  const drawable = new Map(FAMILIES.map((f) => [f.id, drawableScenarios(f)]));
  const rows = SCENARIOS.map((s) => {
    for (const id of s.chart ?? []) {
      if (!drawable.has(id)) problems.push(`${s.id}: chart ${id} is no family in plans.mts.`);
      else if (!drawable.get(id)!.includes(s)) problems.push(`${s.id}: no module of ${id} meets its needs and checks a property that covers it.`);
    }
    const charts = FAMILIES.filter((f) => s.chart?.includes(f.id)).map((f) => `[${f.title}](passkey-evidence-states.md#${slug(f.title)})`);
    const covers = s.covers.map((c) => `\`${c.name}\` (${c.model}, ${kindOf(c.model, c.name)})`).join("<br>");
    const needs = Object.entries(s.needs ?? {}).map(([k, v]) => `\`${k} = ${v}\``).join(", ");
    return `| <a id="${s.id.toLowerCase()}"></a>${s.id} | ${s.kind} | ${s.title}${needs ? ` (shown with ${needs})` : ""} | ${charts.join("<br>") || "none"} | ` +
      `${s.actions.map((a) => `\`${a}\``).join(", ")} | ${covers} |`;
  });
  return ["| ID | Kind | Scenario | Drawn in | Model actions | Checked by |", "| --- | --- | --- | --- | --- | --- |", ...rows].join("\n");
}

/** What a module with smaller bounds says of them. */
const smaller = (plan: Plan) =>
  `Its bounds are smaller than those of \`${plan.smallerThan}\`, which ${DNF}: ` +
  `${boundChanges(modelOf(plan.spec), plan.smallerThan!, plan.main).map((b) => `\`${b.name}\` is ${b.to} instead of ${b.from}`).join("; ")}.`;

/** Every property of a module: what it says first, then its name, its kind and its result. */
function table(plan: Plan): string {
  const r = results[plan.main];
  const model = modelOf(plan.spec);
  const rows = propertiesOf(plan).filter((name) => r.verdicts[name] !== undefined).map((name) => {
    const kind = kindOf(model, name);
    const word = verdict(kind, r.verdicts, name);
    // A guarantee whose premise the module does not reach holds vacuously: the table says so instead of "holds".
    const why = word === "no evidence" ? `: \`${PREMISES[name]}\` ${r.verdicts[PREMISES[name]] === false ? "never reached" : "not in this record"}` : "";
    const says = statement(plan.spec, name, false, plan.main);
    const claimed = /\b(never|not) reached\b/i.test(says) ? "never reached" : /\breached\b/i.test(says) ? "reached" : undefined;
    if (kind === "observation" && claimed && claimed !== word) problems.push(`${plan.main}: the comment of ${name} says ${claimed}, the record ${word}`);
    return `| ${says} | \`${name}\` | ${kind} | ${word}${why} |`;
  });
  return [
    `Module \`${plan.main}\`: ${r.states} reachable states${r.transitions === undefined ? "" : ` and ${r.transitions} transitions`}. ` +
      "Every property is checked in every one of these states." +
      (plan.tooLarge ? ` It is recorded without a state chart, because the chart would be too large to follow: ${plan.tooLarge}.` : "") +
      (plan.smallerThan ? ` ${smaller(plan)}` : ""),
    "",
    "| What it says | Property | Kind | Result |",
    "| --- | --- | --- | --- |",
    ...rows,
  ].join("\n");
}

const blocks: Record<string, string> = {};
// A module too large to draw keeps its table on the chart page, under its family, which says why it has no chart.
const onChartPage = (plan: Plan) => plan.chart || Boolean(plan.tooLarge);
// Only the chart page holds a block for every module, run or not; the README and the model page only for those run.
for (const plan of PLANS) if (results[plan.main] || onChartPage(plan)) blocks[plan.main] = results[plan.main] ? table(plan) : notRun(plan);
// A stale module of the README and the model page: without this its block would keep the table of the old record.
for (const plan of stale) blocks[plan.main] ??= notRun(plan);

/** The block of a module not run yet, so that its heading is never left bare: and how it differs from its design. */
function notRun(plan: Plan): string {
  if (plan.unfinished) {
    const standIns = PLANS.filter((p) => p.smallerThan === plan.main).map((p) => p.main);
    return `Module \`${plan.main}\`: ${DNF}, so it has no record. ${plan.unfinished} ` +
      `${code(standIns)} ${standIns.length === 1 ? "stands" : "stand"} in for it with smaller bounds.`;
  }
  const family = FAMILIES.find((f) => f.controls.includes(plan.main));
  if (!family) return `Module \`${plan.main}\`: not run yet, no record of the current model text.`;
  const differs = differences(modelOf(plan.spec), family.design, plan.main).map((d) => `\`${d.name}\` is ${d.to} instead of ${d.from}`);
  return `Module \`${plan.main}\`: not run yet, no record of the current model text. It differs from its design \`${family.design}\` in this: ${differs.join("; ")}.`;
}
blocks.logMatrix = matrix("keylog", [...PLANS.find((p) => p.main === "logCombinedWitness")!.invariants]);
blocks.chainMatrix = matrix("chain", [...OPERATOR_ALONE, TA_ACTIVE, PUBLISHED, ...CHAIN_RESIDUALS]);
blocks.evidence = evidence();
blocks.numbers = [
  "| Module | States | Transitions | Depth |",
  "| --- | --- | --- | --- |",
  ...PLANS.map((p) => {
    const r = results[p.main];
    const none = p.unfinished ? DNF : "not run yet";
    return r ? `| \`${p.main}\` | ${r.states} | ${r.transitions ?? "not recorded"} | ${r.depth ?? "not recorded"} |` : `| \`${p.main}\` | ${none} | ${none} | ${none} |`;
  }),
  "",
  "\"not run yet\": the module has no record of the current model text. \"not recorded\": its record holds no such number. " +
    `"${DNF}": the search was stopped at the run limit, so the module has no record (its table says what was measured).`,
].join("\n");
blocks.scenarios = catalogue();
blocks["rules-keylog"] = rulesTable(["keylog"], "rule");
blocks["rules-chain"] = rulesTable(["chain"], "rule");
blocks.options = rulesTable(MODELS, "option");
blocks.limits = limitsTable();
blocks.resolved = resolvedTable();
for (const group of GROUPS) blocks[`group-${group}`] = groupBlock(group);
blocks.status = statusBlock();

// The modules without a state chart have their tables in the README, those with one on the page of the state charts.
// The matrices, the evidence and the numbers, the catalogue and what the results show are on the model page only.
const tables = (chart: boolean) => Object.fromEntries(PLANS.filter((p) => onChartPage(p) === chart && blocks[p.main]).map((p) => [p.main, blocks[p.main]]));
const onPage = ["status", "logMatrix", "chainMatrix", "evidence", "numbers", "scenarios", "rules-keylog", "rules-chain", "options", "limits", "resolved",
  ...GROUPS.map((group) => `group-${group}`)];
const documents: [string, Record<string, string>][] = [
  [README, tables(false)],
  [PAGE, Object.fromEntries(onPage.map((name) => [name, blocks[name]]))],
  [STATES, tables(true)],
];
for (const [file, content] of documents) {
  try {
    await updateDocument(file, content, { check: !update || Boolean(recordsTo) });
  } catch (error) {
    problems.push((error as Error).message);
  }
}

// The documents as they stand against the records: a module with a record of the current model text shows its
// result, and no other module shows one. This catches blocks written from records that changed since.
const blockOf = (text: string, name: string) =>
  new RegExp(`<!-- mves:begin ${name} -->\n([\\s\\S]*?)<!-- mves:end ${name} -->`).exec(text)?.[1];
for (const [file] of documents) {
  const text = readFileSync(file, "utf8");
  // A module's row in the numbers and the matrices shows a result exactly when it does not say "not run yet".
  const rows = ["numbers", "logMatrix", "chainMatrix"].map((name) => blockOf(text, name)).filter((block) => block !== undefined);
  // A module the generated text names after "not run yet:" has no current record; one named after "holds in",
  // "breaks in", "reached in" or "no evidence in" has one.
  const generated = [...text.matchAll(/<!-- mves:begin (\S+) -->\n([\s\S]*?)<!-- mves:end \1 -->/g)].map((m) => m[2]).join("\n");
  const named = [...generated.matchAll(new RegExp(`(not run yet:|${DNF}:|(?:holds|breaks|reached|no evidence) in) ((?:\`\\w+\`(?:, )?)+)`, "g"))]
    .flatMap((m) => [...m[2].matchAll(/`(\w+)`/g)].map((n) => ({ main: n[1], shown: !["not run yet:", `${DNF}:`].includes(m[1]) })));
  for (const plan of PLANS) {
    const block = blockOf(text, plan.main);
    const row = rows.map((rowsOf) => new RegExp(`^\\| \`${plan.main}\` \\|.*$`, "m").exec(rowsOf!)?.[0]).filter((r) => r !== undefined);
    const shown = [
      ...(block === undefined ? [] : [block.includes("reachable states")]),
      ...row.map((r) => !r.includes("not run yet") && !r.includes(DNF)),
      ...named.filter((n) => n.main === plan.main).map((n) => n.shown),
    ];
    if (current(plan) && shown.includes(false)) problems.push(`${file}: ${plan.main} has a record of the current model text, but the document shows none`);
    if (!current(plan) && shown.includes(true)) problems.push(`${file}: ${plan.main} has no record of the current model text, but the document shows one`);
  }
}

// No generated table credits a scenario to a rule its register entry does not name (`closedBy`), or shows an open
// scenario closed by more than a candidate (`credits`): the resolved table, the rule tables, and the rules of each group block.
{
  const text = readFileSync(PAGE, "utf8");
  const wrong = (s: Scenario | undefined, model: string, name: string, where: string) => {
    if (s && !credits(s, model as Model, name)) problems.push(`${PAGE}: ${where} credits ${s.id} to ${model} ${name}, which ${s.open ? "is no candidate and the scenario is open" : "its closedBy does not name"}`);
  };
  const scenario = (id: string) => SCENARIOS.find((s) => s.id === id);
  for (const row of blockOf(text, "resolved")?.split("\n") ?? []) {
    const id = /^\| \[(S\d+)\]/.exec(row)?.[1];
    if (id) for (const [, model, name] of row.matchAll(/#rule-(\w+)-(\w+)\)/g)) wrong(scenario(id), model, name, "the resolved table");
  }
  for (const block of ["rules-keylog", "rules-chain", "options"]) {
    for (const row of blockOf(text, block)?.split("\n") ?? []) {
      const rule = /<a id="rule-(\w+)-(\w+)">/.exec(row);
      if (!rule) continue;
      const shownBy = CONSTANTS[rule[1] as Model][rule[2]].shownBy ?? rule[2];
      for (const [, id] of row.split(/(?<!\\)\|/)[4].matchAll(/\[(S\d+)\]/g)) wrong(scenario(id), rule[1], shownBy, `the rule table (${rule[2]})`);
    }
  }
  for (const group of GROUPS) {
    for (const [, name] of blockOf(text, `group-${group}`)?.matchAll(/\(#rule-\w+-(\w+)\)/g) ?? []) {
      if (!rulesOf(group).includes(name)) problems.push(`${PAGE}: the block of ${group} shows ${name}, which no scenario of the group names`);
    }
  }
}

if (problems.length) console.error(`\n${problems.length} problems:\n${problems.join("\n")}`);
process.exit(problems.length ? 1 : 0);
