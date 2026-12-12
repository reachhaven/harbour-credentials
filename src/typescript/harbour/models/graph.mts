/**
 * Explores a module of keylog.qnt or chain.qnt exhaustively with TLC and returns its state chart: the reachable
 * states merged by the value of the model's `chart`, every transition between them with the action that takes it,
 * whether each named property holds, and a shortest run to a state that breaks it or shows it.
 *
 * Quint has no command that writes the state graph, so this translates the module to TLA+ (`quint compile`), wraps
 * every action so that TLC prints the state before, the action and the state after for each transition it takes,
 * has TLC print every state it finds with its chart value and the properties it breaks or shows, and runs TLC as
 * Quint runs it. The run checks itself: TLC must report one printed transition per state it generated and one
 * printed state per distinct state.
 */

import { createHash } from "node:crypto";

import { actionsOf } from "./spec.mts";
import { exploreWithTlc, inTempDir, operator, translate } from "./tlc.mts";

/** A value as TLC prints it. */
export type Tla = string | number | boolean | { seq: Tla[] } | { set: Tla[] } | { rec: Record<string, Tla> } | { fn: [Tla, Tla][] };

const FIELD = /[A-Za-z_]\w*/y;
const QUOTED = /"((?:[^"\\]|\\.)*)"/y;
const ATOM = /-?\d+|TRUE|FALSE/y;

/** Parses a value TLC printed: a string, number, boolean, sequence, set, record or function. */
export function parseTla(text: string): Tla {
  let i = 0;
  const ws = () => { while (i < text.length && /\s/.test(text[i])) i++; };
  const peek = (s: string) => { ws(); return text.startsWith(s, i); };
  const eat = (s: string) => {
    if (!peek(s)) throw new Error(`expected ${s} at ${i}: ${text.slice(i, i + 40)}`);
    i += s.length;
  };
  /** Matches a sticky pattern at the next character that is not blank space. */
  const match = (pattern: RegExp) => {
    ws();
    pattern.lastIndex = i;
    const found = pattern.exec(text);
    if (found) i += found[0].length;
    return found;
  };
  const list = (close: string): Tla[] => {
    const out: Tla[] = [];
    if (peek(close)) { eat(close); return out; }
    for (;;) {
      out.push(value());
      if (peek(",")) { eat(","); continue; }
      eat(close);
      return out;
    }
  };
  function value(): Tla {
    if (peek("<<")) { eat("<<"); return { seq: list(">>") }; }
    if (peek("{")) { eat("{"); return { set: list("}") }; }
    if (peek("[")) {
      eat("[");
      const rec: Record<string, Tla> = {};
      for (;;) {
        const field = match(FIELD);
        if (!field) throw new Error(`expected a field at ${i}: ${text.slice(i, i + 40)}`);
        eat("|->");
        rec[field[0]] = value();
        if (peek(",")) { eat(","); continue; }
        eat("]");
        return { rec };
      }
    }
    if (peek("(")) {
      eat("(");
      const fn: [Tla, Tla][] = [];
      for (;;) {
        const key = value();
        eat(":>");
        fn.push([key, value()]);
        if (peek("@@")) { eat("@@"); continue; }
        eat(")");
        return { fn };
      }
    }
    const quoted = match(QUOTED);
    if (quoted) return quoted[1];
    const atom = match(ATOM);
    if (!atom) throw new Error(`expected a value at ${i}: ${text.slice(i, i + 40)}`);
    return atom[0] === "TRUE" ? true : atom[0] === "FALSE" ? false : Number(atom[0]);
  }
  const parsed = value();
  ws();
  if (i !== text.length) throw new Error(`text after the value at ${i}: ${text.slice(i, i + 40)}`);
  return parsed;
}

/**
 * A value in one text, however TLC printed it. TLC prints the elements of a set and the keys of a function in the
 * order it holds them in, which for a value it has just computed is the order it was built in. So one state, and
 * one chart value, can print in several ways. Here the elements of a set and the keys of a function are sorted,
 * and a function prints as a record when its keys are names and as a sequence when they are 1 to n, as TLC prints
 * one it has stored. `parseTla` reads the result.
 */
export function canonical(value: Tla): string {
  if (typeof value === "string") return `"${value}"`;
  if (typeof value === "number") return String(value);
  if (typeof value === "boolean") return value ? "TRUE" : "FALSE";
  if ("seq" in value) return `<<${value.seq.map(canonical).join(", ")}>>`;
  if ("set" in value) return `{${[...new Set(value.set.map(canonical))].sort().join(", ")}}`;
  const pairs: [Tla, string][] = "rec" in value
    ? Object.entries(value.rec).map(([field, inner]) => [field, canonical(inner)])
    : value.fn.map(([key, inner]) => [key, canonical(inner)]);
  if (pairs.every(([key]) => typeof key === "string" && /^[A-Za-z_]\w*$/.test(key))) {
    return `[${pairs.map(([key, inner]) => `${key} |-> ${inner}`).sort().join(", ")}]`;
  }
  const byNumber = new Map(pairs.map(([key, inner]) => [key, inner]));
  if (pairs.every(([key]) => typeof key === "number") && pairs.every((_, n) => byNumber.has(n + 1))) {
    return `<<${pairs.map((_, n) => byNumber.get(n + 1)).join(", ")}>>`;
  }
  return `(${pairs.map(([key, inner]) => `${canonical(key)} :> ${inner}`).sort().join(" @@ ")})`;
}

/** Where the first value of `text` ends: a record, set, sequence or function, with whatever it holds. */
export function endOfValue(text: string): number {
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"') { i = text.indexOf('"', i + 1); continue; }
    if (c === "[" || c === "{" || c === "(") depth++;
    else if (c === "<" && text[i + 1] === "<") { depth++; i++; }
    else if (c === "]" || c === "}" || c === ")") depth--;
    else if (c === ">" && text[i + 1] === ">") { depth--; i++; }
    else continue;
    if (depth === 0) return i + 1;
  }
  throw new Error(`No complete value in ${text.slice(0, 80)}`);
}

/**
 * One step of a run: the action taken (none for the first state), the box of the state it leads to and, when
 * `MVES_STATES` is set, that state as TLC prints it.
 */
export type Step = { action: string; box: number; state?: string };

/** A module's state chart. `labels` holds the chart values as TLC prints them; edges and `initial` index it. */
export type Graph = {
  states: number;
  /** As TLC counts them: one per enabled instance of an action, so two ways to the same state count twice. */
  transitions: number;
  /** The distinct pairs of a state and a successor of it, whatever the action and however the guards are written. */
  pairs: number;
  depth: number;
  labels: string[];
  initial: number[];
  /** [from, action, to]; a transition that stays within a label has `from === to`. */
  edges: [number, string, number][];
  /** For an invariant, whether it holds in every state; for an observation, whether some state shows it. */
  verdicts: Record<string, boolean>;
  /** For a broken invariant and a shown observation: a shortest run from an initial state to such a state. */
  runs: Record<string, Step[]>;
};

/**
 * The actions TLC prints a line for: those of the shared module that take a step themselves. An action that only
 * calls others, and a helper every step goes through, would print a second line for the same transition.
 */
const NOT_A_STEP = new Set([
  "init", "step", "honestStep", "operatorStep", "secondPasskeyStep", "attackerStep",
  "becomes", "honestly", "appendHonest", "operatorServes", "operatorLogs", "addCreds",
]);
export const stepActions = (spec: string): string[] => actionsOf(spec).filter((name) => !NOT_A_STEP.has(name));

/**
 * Rewrites a translated module so that TLC prints one line for every initial state (`"I"`, the state), one for
 * every transition (`"E"`, the action, the state before, the state after) and one for every distinct state (`"S"`,
 * the state, its chart value, the names in `marks`). A state is the tuple of the variables. `marks` is a TLA+
 * expression for the set of property names to report in a state. TLC evaluates `ChartState` as an invariant, which
 * it does once per distinct state, so the chart value costs one evaluation per state and none per transition.
 */
export function instrument(tla: string, actions: string[], marks: string): string {
  const prefix = /^(\w+_)chart ==/m.exec(tla)?.[1];
  if (!prefix) throw new Error("The translated module does not define `chart`.");
  const variables = [...tla.matchAll(/^VARIABLE\n\s*\(\*[^]*?\*\)\n\s*(\w+)/gm)].map((m) => m[1]);
  if (!variables.length) throw new Error("The translated module declares no variable.");
  const lines = tla.split("\n");
  const out: string[] = [];
  const todo = new Set(actions);
  let wrapper: string | undefined;
  let declared = false;
  for (let i = 0; i < lines.length; i++) {
    let line = lines[i];
    const starts = /^(\w+)(\(| ==\s*$)/.exec(line);
    if (wrapper && (line.startsWith("(*") || starts)) { out.push(wrapper, ""); wrapper = undefined; }
    if (starts && starts[1].startsWith(prefix) && todo.has(starts[1].slice(prefix.length))) {
      while (!/==\s*$/.test(line)) line += ` ${lines[++i].trim()}`;
      const head = /^(\w+)(\(.*\))? ==\s*$/.exec(line)!;
      const name = head[1].slice(prefix.length);
      const args = head[2] ?? "";
      if (!declared) { out.push("RECURSIVE ChartEdge(_)", ""); declared = true; }
      out.push(`${head[1]}__body${args} ==`);
      wrapper = `${head[1]}${args} == ${head[1]}__body${args} /\\ ChartEdge("${name}")`;
      todo.delete(name);
      continue;
    }
    out.push(line);
  }
  if (wrapper) out.push(wrapper, "");
  // A module with a switch off may leave an action out of the translation. An action it keeps and this misses
  // shows as a missing line in the count `explore` makes.
  out.push(
    `ChartVars == <<${variables.join(", ")}>>`,
    // Not `PrintT(ToString(...))`: TLC interns every string `ToString` makes for as long as it runs, so the printed
    // text of every state and transition stays on its heap. `exploreWithTlc` keeps `PrintT` to one line.
    `ChartEdge(n) == PrintT(<<"E", n, ChartVars, ChartVars'>>)`,
    `ChartInit == q_init /\\ PrintT(<<"I", ChartVars>>)`,
    `ChartState == PrintT(<<"S", ChartVars, ${prefix}chart, ${marks}>>)`,
  );
  return out.join("\n");
}

/**
 * Explores module `main` of `spec` and returns its state chart, with the verdict on every named property: the
 * invariants that hold in every reachable state and the observations some reachable state shows.
 */
export async function explore(spec: string, main: string, invariants: string[], observations: string[]): Promise<Graph> {
  const names = [...invariants, ...observations];
  if (new Set(names).size !== names.length) throw new Error(`${main}: a property is named twice.`);
  return inTempDir(async (dir) => {
    const translated = await translate(spec, main, [...names, "chartIsNamed"], dir);
    // The names a state is reported with: the invariants it breaks and the observations it shows.
    const marks = [
      "{}",
      ...invariants.map((name) => `(IF ${operator(translated, name)} THEN {} ELSE {"${name}"})`),
      ...observations.map((name) => `(IF ${operator(translated, name)} THEN {"${name}"} ELSE {})`),
    ].join(" \\cup ");
    const tla = instrument(translated, stepActions(spec), marks);
    // A state is known by the hash of its canonical text; its number is the order TLC first printed it in.
    // `printed` remembers every text as TLC printed it, so that a text is parsed once.
    const hash = (text: string) => createHash("sha1").update(text).digest("base64");
    const numbers = new Map<string, number>();
    const printed = new Map<string, number>();
    const state = (text: string): number => {
      const raw = hash(text);
      let n = printed.get(raw);
      if (n === undefined) {
        const key = hash(canonical(parseTla(text)));
        n = numbers.get(key) ?? numbers.set(key, numbers.size).get(key)!;
        printed.set(raw, n);
      }
      return n;
    };
    const index = new Map<string, number>();
    const printedLabels = new Map<string, number>();
    const box = (text: string): number => {
      let n = printedLabels.get(text);
      if (n === undefined) {
        const label = canonical(parseTla(text));
        n = index.get(label) ?? index.set(label, index.size).get(label)!;
        printedLabels.set(text, n);
      }
      return n;
    };
    const labelOf: number[] = [];
    const textOf: string[] = [];
    const marked = new Map<string, number[]>(names.map((name) => [name, []]));
    const initial = new Set<number>();
    const actions: string[] = [];
    // Transitions as (state before, action, state after), three numbers each.
    let taken = new Int32Array(3 << 16);
    let transitions = 0;
    let charted = 0;
    const line = /^<<"([EIS])", (.*)>>$/;
    const explored = await exploreWithTlc(dir, main, tla, "INIT ChartInit\nNEXT q_step\nINVARIANT ChartState\n", 1, (text) => {
      const match = line.exec(text);
      if (!match) return false;
      const body = match[2];
      if (match[1] === "I") {
        initial.add(state(body));
      } else if (match[1] === "S") {
        const end = endOfValue(body);
        const rest = body.slice(end + 2);
        const labelEnd = endOfValue(rest);
        const n = state(body.slice(0, end));
        labelOf[n] = box(rest.slice(0, labelEnd));
        // The text of every state is several times the size of everything else kept here.
        if (process.env.MVES_STATES) textOf[n] = body.slice(0, end);
        for (const name of rest.slice(labelEnd + 2).match(/\w+/g) ?? []) {
          const states = marked.get(name);
          if (!states) throw new Error(`${main}: TLC reported the unknown property ${name}.`);
          states.push(n);
        }
        charted++;
      } else {
        const action = /^"(\w+)", /.exec(body);
        if (!action) throw new Error(`Cannot read the transition ${body.slice(0, 200)}`);
        const rest = body.slice(action[0].length);
        const end = endOfValue(rest);
        if (transitions * 3 === taken.length) {
          const grown = new Int32Array(taken.length * 2);
          grown.set(taken);
          taken = grown;
        }
        if (!actions.includes(action[1])) actions.push(action[1]);
        taken.set([state(rest.slice(0, end)), actions.indexOf(action[1]), state(rest.slice(end + 2))], transitions++ * 3);
      }
      return true;
    });
    if (transitions !== explored.transitions) {
      throw new Error(
        `${main}: TLC took ${explored.transitions} transitions and printed ${transitions}. An action is missing ` +
          "from the wrapped ones, or one of them calls another.",
      );
    }
    if (charted !== explored.states || numbers.size !== charted) {
      throw new Error(`${main}: TLC found ${explored.states} distinct states, charted ${charted} and printed ${numbers.size}.`);
    }
    const labels = [...index.keys()];
    const edges = new Map<string, [number, string, number]>();
    for (let i = 0; i < transitions; i++) {
      const edge: [number, string, number] = [labelOf[taken[i * 3]], actions[taken[i * 3 + 1]], labelOf[taken[i * 3 + 2]]];
      edges.set(edge.join(" "), edge);
    }

    // Breadth-first from the initial states, over the transitions TLC took: `via[n]` is the transition that first
    // reaches state n, so walking it back from a state gives a shortest run to it.
    const first = new Int32Array(charted + 1);
    for (let i = 0; i < transitions; i++) first[taken[i * 3] + 1]++;
    for (let n = 0; n < charted; n++) first[n + 1] += first[n];
    const fill = first.slice(0, charted);
    const out = new Int32Array(transitions);
    for (let i = 0; i < transitions; i++) out[fill[taken[i * 3]]++] = i;
    const distance = new Int32Array(charted).fill(-1);
    const via = new Int32Array(charted).fill(-1);
    const queue = [...initial].sort((a, b) => a - b);
    for (const n of queue) distance[n] = 0;
    for (let head = 0; head < queue.length; head++) {
      const n = queue[head];
      for (let k = first[n]; k < first[n + 1]; k++) {
        const to = taken[out[k] * 3 + 2];
        if (distance[to] >= 0) continue;
        distance[to] = distance[n] + 1;
        via[to] = out[k];
        queue.push(to);
      }
    }
    if (queue.length !== charted) throw new Error(`${main}: ${charted - queue.length} states are not reachable over the printed transitions.`);
    const runs: Record<string, Step[]> = {};
    for (const [name, states] of marked) {
      if (!states.length) continue;
      let n = states.reduce((best, s) => (distance[s] < distance[best] ? s : best));
      const steps: Step[] = [];
      for (; via[n] >= 0; n = taken[via[n] * 3]) steps.unshift({ action: actions[taken[via[n] * 3 + 1]], box: labelOf[n], state: textOf[n] });
      steps.unshift({ action: "", box: labelOf[n], state: textOf[n] });
      runs[name] = steps;
    }
    const pairs = new Set<number>();
    for (let i = 0; i < transitions; i++) pairs.add(taken[i * 3] * charted + taken[i * 3 + 2]);
    return {
      states: charted,
      transitions,
      pairs: pairs.size,
      depth: explored.depth,
      labels,
      initial: [...new Set([...initial].map((n) => labelOf[n]))].sort((a, b) => a - b),
      edges: [...edges.values()].sort((a, b) => a[0] - b[0] || a[1].localeCompare(b[1]) || a[2] - b[2]),
      verdicts: Object.fromEntries([
        ...invariants.map((name) => [name, marked.get(name)!.length === 0]),
        ...observations.map((name) => [name, marked.get(name)!.length > 0]),
      ]),
      runs,
    };
  });
}
