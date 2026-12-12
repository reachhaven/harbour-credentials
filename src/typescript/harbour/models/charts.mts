/**
 * Draws the state charts of the passkey evidence models into docs/specs/state-charts/ and writes the generated
 * parts of docs/specs/passkey-evidence-states.md. It explores nothing: it draws what `check.mts --run` recorded in
 * graphs.json.gz and results.json, and refuses a record of another model text.
 *
 * A chart shows a family: one module, the design, and its controls, each of which differs from the design in one
 * constant (`rules.mts`). The boxes are the states of the design, merged by what the model's `chart` shows of them.
 * The solid arrows are the design's transitions. A dashed arrow is a transition only a control has: what the rule
 * the control lacks stops, or what the one more thing in the attacker's hands allows. Under each chart, every
 * recorded shortest run is drawn again as a strip of boxes, step by step.
 *
 * Usage: `corepack yarn node models/charts.mts`. With `MVES_UPDATE=1` it rewrites the drawings and the page.
 * Without, it fails when one of them no longer matches the records.
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { instance } from "@viz-js/viz";
import { updateDocument } from "@reachhaven/mves-check";

import { boxOf, drawnScenarios, kindOf, LEGEND, legendOf, limitPhrase, scenariosOf, slug, statement, verdict } from "./boxes.mts";
import { FAMILIES, holdsShown, planOf, PREMISES, propertiesOf, type Family } from "./plans.mts";
import { loadGraphs, loadResults, type RecordedGraph } from "./recorded.mts";
import { changeOf, type Change } from "./rules.mts";
import { SCENARIOS, type Scenario } from "./scenarios.mts";
import { docOf, fingerprint, here, modelOf, observationsOf, paramsOf, type Model } from "./spec.mts";

const PAGE = here("../../../../docs/specs/passkey-evidence-states.md");
const DRAWINGS = "state-charts";
/** The model page, which holds the scenario catalogue, the rules and the glossary of properties. */
const MODEL_PAGE = "passkey-evidence-model.md";
const update = Boolean(process.env.MVES_UPDATE);

const results = loadResults();
const graphs = loadGraphs();

/** What a control has in one step from the boxes it shares with the design, and the design has not. */
type Added = {
  /** The chart values the control reaches in that step and the design does not have. */
  labels: string[];
  /** [from, action, to]: `from` indexes the design's labels, `to` the design's and then this control's. */
  edges: [number, string, number][];
};
function added(design: RecordedGraph, control: RecordedGraph): Added {
  const inDesign = new Map(design.labels.map((label, i) => [label, i]));
  const has = new Set(design.edges.map((edge) => edge.join(" ")));
  const labels: string[] = [];
  const edges: [number, string, number][] = [];
  for (const [from, action, to] of control.edges) {
    const source = inDesign.get(control.labels[from]);
    // A step that stays inside a box is not drawn, the control's no more than the design's.
    if (source === undefined || from === to) continue;
    let target = inDesign.get(control.labels[to]);
    if (target !== undefined && has.has(`${source} ${action} ${target}`)) continue;
    if (target === undefined) {
      if (!labels.includes(control.labels[to])) labels.push(control.labels[to]);
      target = design.labels.length + labels.indexOf(control.labels[to]);
    }
    edges.push([source, action, target]);
  }
  return { labels, edges };
}
/** The dashed lines a control adds to the chart: its steps between the same two boxes share one line. */
const dashedLines = (more: Added) => new Set(more.edges.map(([from, , to]) => `${from} ${to}`)).size;

/** Whether the operator takes the action. The honest parties, the clock and the verifier take the others. */
const byOperator = (action: string) => /^(operator|formerAdmin)/.test(action);
/** An operator move as a box lists it: `operatorForges` is `forges`. */
const move = (action: string) => action.replace(/^operator(\w)/, (_, first: string) => first.toLowerCase());
const escape = (text: string) => text.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
/** A box label: its lines left-justified, each ended by DOT's `\l`. */
const boxLabel = (lines: string[]) => `"${lines.map((line) => `${escape(line)}\\l`).join("")}"`;
/** An arrow label: its lines centred, between DOT's `\n`. */
const arrowLabel = (lines: string[]) => `"${lines.map(escape).join("\\n")}"`;
const only = (change: Change) => `only ${change.sense}: ${change.text}`;
/**
 * The controls of a family that the chart draws. One too large to draw (`tooLarge`) has a record without a chart; one
 * that does not finish at its bounds (`unfinished`) has no record at all.
 */
const drawnControls = (family: Family) => family.controls.filter((control) => planOf(control).chart && !planOf(control).unfinished);
/** Why the page draws no chart of a module of a family. */
const notDrawn = (main: string) => planOf(main).unfinished
  ? `\`${main}\` does not finish at these bounds, so it has no record and no chart. ${planOf(main).unfinished}`
  : `\`${main}\` is too large to draw (${planOf(main).tooLarge}), so it is recorded without a chart: its verdicts come from ` +
    `that record, in its [table](#${main.toLowerCase()}) below, and no run of it is drawn.`;

/** The boxes in reading order: breadth-first from the initial ones, along the arrows in the order of their text. */
function order(design: RecordedGraph): number[] {
  const out = [...design.initial];
  const next = new Map<number, number[]>();
  for (const [from, , to] of design.edges) next.set(from, [...(next.get(from) ?? []), to]);
  for (let i = 0; i < out.length; i++) for (const to of next.get(out[i]) ?? []) if (!out.includes(to)) out.push(to);
  if (out.length !== design.labels.length) throw new Error("A box of the design is not reachable from its initial boxes.");
  return out;
}

type Drawn = {
  dot: string; table: string; boxes: number; arrows: number; more: Record<string, Added>;
  /** The number of each box, by the chart value it stands for. */
  numbered: Map<string, number>;
  /** The operator's moves of the design when none of them leaves a box, else none. */
  staying: string[];
};

function draw(family: Family): Drawn {
  const model = modelOf(family.spec);
  const design = graphs[family.design];
  const sequence = order(design);
  const number = new Map(sequence.map((label, i) => [label, i + 1]));
  const fill = { plain: "#ffffff", differs: "#fff3cd", beyond: "#e7e0f5", broken: "#f8d7da" };
  const dot: string[] = [
    "digraph chart {",
    '  graph [rankdir=TB, bgcolor="#ffffff", nodesep=0.35, ranksep=0.7, fontname="Helvetica"];',
    '  node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=10, margin="0.12,0.08"];',
    '  edge [fontname="Helvetica", fontsize=9];',
  ];
  const rows: string[] = [];
  // Every line a box shows is one the legend on the page explains.
  const checked = (lines: string[]) => {
    for (const line of lines) legendOf(model, line);
    return lines;
  };

  // Arrows between the same two boxes share one line per kind: honest, operator, and each control.
  const arrows = new Map<string, { from: string; to: string; kind: string; actions: string[] }>();
  const add = (from: string, to: string, kind: string, action: string) => {
    const key = `${from} ${to} ${kind}`;
    const arrow = arrows.get(key) ?? arrows.set(key, { from, to, kind, actions: [] }).get(key)!;
    if (!arrow.actions.includes(action)) arrow.actions.push(action);
  };

  const stays = new Map<number, string[]>();
  for (const [from, action, to] of design.edges) {
    if (from === to) stays.set(from, [...(stays.get(from) ?? []), action]);
    else add(`n${number.get(from)}`, `n${number.get(to)}`, byOperator(action) ? "operator" : "honest", action);
  }
  for (const label of sequence) {
    const n = number.get(label)!;
    const box = boxOf(model, design.labels[label]);
    const noEffect = (stays.get(label) ?? []).filter(byOperator).sort();
    const start = design.initial.includes(label);
    const lines = checked([start ? `${n} START` : `${n}`, ...box.lines, ...(noEffect.length ? [`operator, no change: ${noEffect.map(move).join(", ")}`] : [])]);
    dot.push(`  n${n} [id="box${n}", label=${boxLabel(lines)}, fillcolor="${fill[box.kind]}"${start ? ", penwidth=2.5" : ""}];`);
    rows.push(`| ${n} | ${box.lines.join("<br>")} | ${noEffect.map((a) => `\`${a}\``).join(", ")} |`);
  }

  const more: Record<string, Added> = {};
  let extra = 0;
  for (const control of drawnControls(family)) {
    more[control] = added(design, graphs[control]);
    const change = changeOf(model, family.design, control);
    const names = new Map<number, string>();
    more[control].labels.forEach((label, i) => {
      const box = boxOf(model, label);
      const id = `x${++extra}`;
      names.set(design.labels.length + i, id);
      dot.push(`  ${id} [label=${boxLabel(checked([only(change), ...box.lines]))}, fillcolor="${fill[box.kind]}", color="#c00000", style="rounded,filled,dashed"];`);
    });
    for (const [from, action, to] of more[control].edges) add(`n${number.get(from)}`, names.get(to) ?? `n${number.get(to)}`, control, action);
  }
  for (const arrow of arrows.values()) {
    const actions = arrow.actions.sort();
    if (arrow.kind === "honest") dot.push(`  ${arrow.from} -> ${arrow.to} [label=${arrowLabel(actions)}, color="#1a4b8c", fontcolor="#1a4b8c"];`);
    else if (arrow.kind === "operator") dot.push(`  ${arrow.from} -> ${arrow.to} [label=${arrowLabel(actions)}, color="#b35900", fontcolor="#b35900"];`);
    else {
      const change = changeOf(model, family.design, arrow.kind);
      dot.push(`  ${arrow.from} -> ${arrow.to} [label=${arrowLabel([...actions, only(change)])}, color="#c00000", fontcolor="#c00000", style=dashed];`);
    }
  }
  dot.push("}");
  const moves = [...new Set(design.edges.filter(([, action]) => byOperator(action)).map(([, action]) => action))].sort();
  return {
    dot: dot.join("\n"),
    table: ["| Box | What it shows | Operator moves that change nothing here |", "| --- | --- | --- |", ...rows].join("\n"),
    boxes: sequence.length,
    arrows: [...arrows.values()].filter((a) => a.kind === "honest" || a.kind === "operator").length,
    more,
    numbered: numbering(design),
    staying: [...arrows.values()].some((a) => a.kind === "operator") ? [] : moves,
  };
}

/** A recorded run as text: the actions in order. */
const runText = (main: string, name: string): string => {
  const steps = graphs[main].runs[name];
  return steps ? steps.slice(1).map((s) => `\`${s.action}\``).join(", ") : "";
};

const link = {
  scenarios: (list: Scenario[]) => list.map((s) => `[${s.id}](${MODEL_PAGE}#${s.id.toLowerCase()})`).join(", "),
  property: (name: string) => `[\`${name}\`](${MODEL_PAGE}#property-${name})`,
  /** The anchor of the strip of module `main`'s run to `name` under family `id`'s chart. */
  run: (id: string, main: string, name: string) => `${id}-${main}-${name}`,
  /** A family's section: its heading's anchor, as the `toc` extension of MkDocs makes it from the title. */
  family: (f: Family) => `[${f.title}](#${slug(f.title)})`,
};

/**
 * A collapsible block whose content is Markdown, through `md_in_html`. An admonition's indented content would read
 * as an indented code block to markdownlint.
 */
const details = (summary: string, content: string[], open = false) =>
  [`<details class="runs"${open ? " open" : ""} markdown>`, `<summary>${summary}</summary>`, "", ...content, "", "</details>"];

/** The number of each box of a design, by the chart value it stands for. */
const numbering = (design: RecordedGraph) => new Map(order(design).map((label, i) => [design.labels[label], i + 1]));

/**
 * A recorded run as a strip: its boxes left to right with every step between them, as one Markdown table. A step
 * that stays inside a box is shown too, so a `tick`, which no box shows, is never hidden. Both models start the
 * clock at 0 and only `tick` advances it, by one, so the strip says the time each tick reaches.
 * It checks itself: the run starts in an initial box, and every step is a transition the graph records.
 */
function strip(model: Model, main: string, name: string, numbered: Map<string, number>): string {
  const graph = graphs[main];
  const steps = graph.runs[name];
  const recorded = new Set(graph.edges.map((edge) => edge.join(" ")));
  if (!graph.initial.includes(steps[0].box)) throw new Error(`${main}: the run to ${name} starts outside the initial boxes.`);
  let time = 0;
  const head: string[] = [];
  const body: string[] = [];
  steps.forEach((step, i) => {
    if (i > 0 && !recorded.has(`${steps[i - 1].box} ${step.action} ${step.box}`)) throw new Error(`${main}: step ${i} of the run to ${name} is no recorded transition.`);
    const n = numbered.get(graph.labels[step.box]);
    const to = n === undefined ? "only this control" : i === 0 ? `box ${n} START` : `box ${n}`;
    head.push(i === 0 ? to : `${step.action === "tick" ? `\`tick\` to time ${++time}` : `\`${step.action}\``} → ${to}`);
    body.push(i > 0 && step.box === steps[i - 1].box ? "unchanged" : boxOf(model, graph.labels[step.box]).lines.join("<br>"));
  });
  return [`| ${head.join(" | ")} |`, `| ${head.map(() => "---").join(" | ")} |`, `| ${body.join(" | ")} |`].join("\n");
}

/**
 * The strips of module `main` for the properties `names`, one per distinct run: an anchor for every property it
 * shows, a line for each saying what it shows, and the strip.
 */
function strips(family: Family, main: string, names: string[], numbered: Map<string, number>, says: (name: string) => string): string[] {
  const runs = new Map<string, string[]>();
  for (const name of names) {
    const key = JSON.stringify(graphs[main].runs[name]);
    runs.set(key, [...(runs.get(key) ?? []), name]);
  }
  return [...runs.values()].flatMap((shown, i) => [
    ...(i ? [""] : []),
    shown.map((name) => `<a id="${link.run(family.id, main, name)}"></a>`).join(""),
    "",
    ...shown.map((name) => `- ${says(name)}`),
    "",
    strip(modelOf(family.spec), main, shown[0], numbered),
  ]);
}

const members = (value = "") => /^Set\((.*)\)$/.exec(value)?.[1].split(",").map((m) => m.trim()).filter(Boolean) ?? [];

/** Who the design's insiders are, and the recovery shares the operator holds, from the module's constants. */
function who(family: Family): string {
  const params = paramsOf(family.spec, family.design);
  const insiders = members(params.Insiders);
  if (modelOf(family.spec) === "chain") {
    return insiders.length ? `Insider passkey: ${insiders.join(", ")}. It signs what the operator shows it.` : "No insider: no passkey signs what the operator shows it.";
  }
  const shares = members(params.RecoveryColluders);
  return `${insiders.length ? `Insider: ${insiders.join(", ")}, whose passkeys sign what the operator shows them.` : "No insider."} ` +
    `Recovery shares the operator holds: ${shares.join(", ") || "none"}.`;
}

/** The generated part of the page for one family. */
function section(family: Family, drawn: Drawn): string {
  const model = modelOf(family.spec);
  const design = planOf(family.design);
  const found = results[family.design];
  const run = (main: string, name: string) => `[shortest run](#${link.run(family.id, main, name)})`;
  /** A property's statement, short, without its full stop, so that its name can follow it. */
  const plain = (name: string) => statement(family.spec, name, true).replace(/\.$/, "");
  const isLimit = (name: string) => kindOf(model, name) === "limit";
  const byWord = (word: string, limit = false) =>
    design.invariants.filter((name) => verdict(kindOf(model, name), found.verdicts, name) === word && isLimit(name) === limit);
  const limit = (name: string) => (model === "keylog" ? limitPhrase(name).replace(/^./, (c) => c.toUpperCase()) : plain(name));
  const lists: [string, string[]][] = [
    [`In every one of these states these ${byWord("holds").length} guarantees hold:`, byWord("holds").map((name) => `- ${plain(name)} (${link.property(name)}).`)],
    ["These limits are closed here, and hold:", byWord("holds", true).map((name) => `- ${plain(name)} (${link.property(name)}).`)],
    ["The design admits these limits, and the model reaches each:",
      byWord("breaks", true).map((name) => `- ${limit(name)} (${link.property(name)}): ${run(family.design, name)}.`)],
    ["These guarantees break:", byWord("breaks").map((name) => `- ${plain(name)} (${link.property(name)}): ${run(family.design, name)}.`)],
    ["No evidence: these hold, but the module never reaches the situation they are about:",
      [...byWord("no evidence"), ...byWord("no evidence", true)].map((name) => `- ${plain(name)} (${link.property(name)}). The situation, \`${PREMISES[name]}\`, is never reached.`)],
  ];

  // The design reaches a limit; a family whose design is the same with one more rule may close it, if the register
  // names that rule for a scenario the limit covers (`closedBy` in scenarios.mts), not as a side effect of the pair.
  const named = (name: string, rule: string) =>
    SCENARIOS.some((s) => s.covers.some((c) => c.model === model && c.name === name) && (s.closedBy ?? []).includes(`${model} ${rule}`));
  const closedBy = (name: string) => FAMILIES.filter((f) => isLimit(name) && f.controls.includes(family.design) && results[f.design] &&
    changeOf(model, f.design, family.design).sense === "without" && holdsShown(results[f.design].verdicts, name) &&
    named(name, changeOf(model, f.design, family.design).name))
    .map((f) => {
      const change = changeOf(model, f.design, family.design);
      return ` Closed by the candidate rule [${change.text}](${MODEL_PAGE}#rule-${model}-${change.name}), drawn in ${link.family(f)}.`;
    }).join("");
  const scenarios = (main: string, name: string) => {
    const list = scenariosOf(family.spec, main, name);
    return list.length ? ` Scenarios: ${link.scenarios(list)}.` : "";
  };
  const shown = (name: string) => {
    const said = kindOf(model, name) === "observation" ? `Reached: ${plain(name)}` : isLimit(name) ? `A limit the design admits: ${limit(name)}` : `Breaks: ${plain(name)}`;
    // An observation has no row in the evidence table, so only a property links there.
    const named = kindOf(model, name) === "observation" ? `\`${name}\`` : link.property(name);
    return `${said} (${named}).${scenarios(family.design, name)}${closedBy(name)}`;
  };
  const designRuns = [...design.invariants, ...observationsOf(family.spec, family.design)].filter((name) => graphs[family.design].runs[name]);

  const breaksIn = (control: string) =>
    design.invariants.filter((name) => holdsShown(found.verdicts, name) && results[control].verdicts[name] === false);
  const difference = (change: Change) => {
    const text = `${change.sense === "without" ? "Without" : "With"}: ${change.text}`;
    if (change.constant.kind !== "rule") return text;
    return `[${text}](${MODEL_PAGE}#rule-${model}-${change.name}) (${change.constant.status})`;
  };
  const controls = family.controls.map((control) => {
    const change = changeOf(model, family.design, control);
    if (planOf(control).unfinished) return `| ${difference(change)} | \`${control}\` | ${change.constant.carriedBy ?? ""} | does not finish at these bounds |`;
    const runs = breaksIn(control).map((name) => `${plain(name)} (\`${name}\`${planOf(control).chart ? `, ${run(control, name)}` : ""})`);
    return `| ${difference(change)} | \`${control}\` | ${change.constant.carriedBy ?? ""} | ${runs.join("<br>") || "nothing"} |`;
  });
  const controlStrips = family.controls.flatMap((control, i) => {
    const change = changeOf(model, family.design, control);
    if (!drawnControls(family).includes(control)) return [...(i ? [""] : []), `**\`${control}\`**, ${change.sense} ${change.text}: ${notDrawn(control)}`];
    const breaks = breaksIn(control);
    return [...(i ? [""] : []), `**\`${control}\`**, ${change.sense} ${change.text}:${breaks.length ? "" : " nothing breaks."}`,
      ...(breaks.length ? ["", ...strips(family, control, breaks, drawn.numbered, (name) => `Breaks: ${plain(name)} (${link.property(name)}).${scenarios(control, name)}`)] : [])];
  });
  /** What to look at in the chart, and what the results mean for the design. */
  const lead = () => {
    const [holds, breaks, limits] = [byWord("holds").length, byWord("breaks").length, byWord("breaks", true).length];
    const recorded = family.controls.filter((control) => !planOf(control).unfinished);
    const costly = recorded.filter((control) => breaksIn(control).length).length;
    const look = [
      drawn.staying.length ? "There are no orange arrows: no move of the operator changes what a verifier accepts."
        : "Follow the orange arrows, the operator's moves.",
      breaks ? "A red box is a state where a guarantee breaks." : "",
      limits ? "A purple box is a state where a limit the design admits is reached." : "",
      drawnControls(family).length ? "A dashed red arrow is a step only a control takes." : "",
    ].filter(Boolean).join(" ");
    const many = (n: number, one: string, more: string) => `${n} ${n === 1 ? one : more}`;
    const means = `In the design, ${many(holds, "guarantee holds", "guarantees hold")} in every state${breaks ? `, ${many(breaks, "breaks", "break")}` : ""}` +
      `${limits ? `, and the model reaches ${many(limits, "limit", "limits")} the design admits` : ""}.` +
      (recorded.length ? ` In ${costly} of the ${recorded.length} recorded controls the one difference breaks a guarantee that holds in the design.` : "");
    return `**What to look at.** ${look} **What it means.** ${means}`;
  };
  const end = (name: string) => drawn.numbered.get(graphs[family.design].labels[graphs[family.design].runs[name].at(-1)!.box]);
  const observed = observationsOf(family.spec, family.design).filter((name) => found.verdicts[name])
    .map((name) => `| ${plain(name)} | \`${name}\` | ${runText(family.design, name)} (${run(family.design, name)}) | ${end(name)} |`);
  return [
    lead(),
    "",
    family.about,
    "",
    `Scenarios drawn here: ${link.scenarios(drawnScenarios(family))}.`,
    "",
    who(family),
    "",
    `Module \`${family.design}\` has ${found.states} reachable states and ${found.transitions} transitions, and every property is ` +
      `checked in each state. The chart draws them as ${drawn.boxes} boxes and ${drawn.arrows} arrows.`,
    ...family.controls.filter((control) => !drawnControls(family).includes(control)).flatMap((control) => ["", `Not drawn: ${notDrawn(control)}`]),
    ...lists.filter(([, items]) => items.length).flatMap(([title, items]) => ["", title, "", ...items]),
    ...(drawn.staying.length
      ? ["", "No move of the operator leaves its box, so none changes what a verifier accepts, and every arrow below is an honest step. " +
          "Each box lists the moves made in it in its line `operator, no change:`.", "",
        ...drawn.staying.map((action) => `- ${(docOf(family.spec, action) ?? action).replace(/(?<=\.)\s.*$/, "").replace(/\.$/, "")} (\`${move(action)}\`).`)]
      : []),
    "",
    // An image shrinks to the column, and the browser's find skips its text. A frame keeps the chart at its natural
    // size, scrolls both ways and stays searchable. It opens scrolled to box 1, which Graphviz centres over the
    // widest row, far from the left edge. MkDocs leaves raw HTML links alone, so `src` is relative to the built
    // page's folder (use_directory_urls).
    `<iframe src="../${DRAWINGS}/${family.id}.svg" title="${family.title}" loading="lazy" ` +
      `onload="const w = this.contentWindow, b = this.contentDocument.getElementById('box1').getBoundingClientRect(); ` +
      `w.scrollTo(b.left + w.scrollX - (w.innerWidth - b.width) / 2, b.top + w.scrollY - 16)" ` +
      `style="width: 100%; height: 80vh; border: 1px solid #ccc; background: #fff"></iframe>`,
    "",
    `[open full size](${DRAWINGS}/${family.id}.svg){target=_blank}`,
    "",
    ...details(`The shortest runs of ${family.design}, box by box`, strips(family, family.design, designRuns, drawn.numbered, shown)),
    ...(family.controls.length
      ? [
          "",
          "| The one difference from the design | Control | What carries it in the credential model | What then breaks |",
          "| --- | --- | --- | --- |",
          ...controls,
          "",
          ...details("The shortest runs of each control, box by box", controlStrips),
        ]
      : []),
    "",
    ...details("What the design shows, and the shortest run to it", [
      "| What is reached | Observation | Shortest run | Ends in box |",
      "| --- | --- | --- | --- |",
      ...observed,
      "",
      "Several runs end in the same box: a box hides the clock and the length of the log.",
    ]),
    "",
    ...details(`The ${drawn.boxes} boxes as text`, drawn.table.split("\n")),
  ].join("\n");
}

/** The legend of the page: every line a box can show. */
function legend(): string {
  const table = (head: string, rows: [string, string][]) =>
    [`| ${head} | Meaning |`, "| --- | --- |", ...rows.map(([shows, means]) => `| ${shows} | ${means} |`)].join("\n");
  const lines = (model: Model) => LEGEND[model].map((e): [string, string] => [`\`${e.example}\``, e.means]);
  return [
    "**In a key log box**, one line per trust anchor admin, then m, then what the verifier makes of the served log:",
    "",
    table("Line", lines("keylog")),
    "",
    "**In a credential chain box**, one line per party that is seated, then what the verifier accepts:",
    "",
    table("Line", lines("chain")),
    "",
    `The people and passkeys a line names are in the [names table](${MODEL_PAGE}#names-of-people-and-passkeys) of the model page.`,
  ].join("\n");
}

/** The example on top of the page: the same move of the operator without and with a tick before it. */
function example(numbered?: Map<string, number>): string {
  const main = "logAll";
  if (!numbered) return "No example: there is no chart of `logAll`.";
  return details("Two runs of logAll, box by box", [
    "The operator changes insider A1's passkeys (`theOperatorChangesAnInsidersPasskeys`):",
    "",
    strip("keylog", main, "theOperatorChangesAnInsidersPasskeys", numbered),
    "",
    "The same move one tick later (`operatorRenewsNoSeat`):",
    "",
    strip("keylog", main, "operatorRenewsNoSeat", numbered),
  ], true).join("\n");
}

const problems: string[] = [];
// The links to a family's section use the anchor of its heading, which the page must keep as the family's title.
for (const family of FAMILIES) {
  if (!readFileSync(PAGE, "utf8").includes(`\n## ${family.title}\n`)) problems.push(`${PAGE} has no heading "## ${family.title}".`);
}
const viz = await instance();
const blocks: Record<string, string> = { legend: legend() };
if (update) mkdirSync(here(`../../../../docs/specs/${DRAWINGS}`), { recursive: true });
for (const family of FAMILIES) {
  const stale = [family.design, ...family.controls].filter((main) => {
    const plan = planOf(main);
    if (plan.unfinished) return false;
    const print = fingerprint(plan.spec, main, propertiesOf(plan));
    return results[main]?.fingerprint !== print || (plan.chart && graphs[main]?.fingerprint !== print);
  });
  if (!planOf(family.design).chart || planOf(family.design).unfinished) {
    if (stale.length) problems.push(`${family.id}: no record of this model text for ${stale.join(", ")}. Run check.mts --run with MVES_UPDATE=1.`);
    blocks[`chart-${family.id}`] = `${family.about}\n\nScenarios of this family: ${link.scenarios(drawnScenarios(family))}.\n\n` +
      `No chart: ${notDrawn(family.design)} The same holds for its controls, which a chart would draw against it: ` +
      `${family.controls.map((m) => `[\`${m}\`](#${m.toLowerCase()})`).join(", ")}.`;
    continue;
  }
  if (stale.length) {
    problems.push(`${family.id}: no record of this model text for ${stale.join(", ")}. Run check.mts --run with MVES_UPDATE=1.`);
    // Until every run is done the page says what is missing instead of leaving the heading bare.
    blocks[`chart-${family.id}`] = `${family.about}\n\nScenarios this chart draws: ${link.scenarios(drawnScenarios(family))}.\n\n` +
      `No chart: there is no recorded check of this model text for ${stale.map((m) => `\`${m}\``).join(", ")}.`;
    continue;
  }
  const drawn = draw(family);
  const svg = viz.renderString(drawn.dot, { format: "svg", engine: "dot" });
  const file = here(`../../../../docs/specs/${DRAWINGS}/${family.id}.svg`);
  if (!existsSync(file) || readFileSync(file, "utf8") !== svg) {
    if (update) writeFileSync(file, svg);
    else problems.push(`${file} is out of date with the records.`);
  }
  blocks[`chart-${family.id}`] = section(family, drawn);
  if (family.design === "logAll") blocks.example = example(drawn.numbered);
  console.log(`${family.id}: ${drawn.boxes} boxes, ${drawn.arrows} arrows, ${Object.values(drawn.more).reduce((n, m) => n + dashedLines(m), 0)} dashed`);
}
blocks.example ??= example();
if (update || !problems.length) {
  try {
    await updateDocument(PAGE, blocks, { check: !update });
  } catch (error) {
    problems.push((error as Error).message);
  }
}
if (problems.length) console.error(problems.join("\n"));
process.exit(problems.length ? 1 : 0);
