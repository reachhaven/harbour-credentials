/** What the last runs of `check.mts --run` recorded: results.json and graphs.json.gz. */

import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { gunzipSync, gzipSync } from "node:zlib";

import type { Graph } from "./graph.mts";
import { PLANS } from "./plans.mts";
import { here } from "./spec.mts";

const RESULTS = here("results.json");
const GRAPHS = here("graphs.json.gz");
const BASELINE = here("baseline.json");

/**
 * The states and verdicts `quint verify` recorded for every module of results.json at a commit. `check.mts` holds
 * the current records of those modules to them. Written by `check.mts --baseline <commit>`, never by hand.
 */
export type Baseline = { commit: string; modules: Record<string, { states: number; verdicts: Record<string, boolean> }> };

export const loadBaseline = (): Baseline => JSON.parse(readFileSync(BASELINE, "utf8"));

/** Writes baseline.json from the results.json of `commit`. */
export function writeBaseline(commit: string): Baseline {
  const git = (...args: string[]) => execFileSync("git", args, { cwd: here("."), encoding: "utf8" });
  const full = git("rev-parse", "--verify", `${commit}^{commit}`).trim();
  const old: Record<string, { states: number; verdicts: Record<string, boolean> }> = JSON.parse(git("show", `${full}:./results.json`));
  const baseline: Baseline = {
    commit: full,
    modules: Object.fromEntries(Object.entries(old).map(([main, r]) => {
      if (typeof r.states !== "number") throw new Error(`${main} has no state count at ${full}.`);
      return [main, { states: r.states, verdicts: r.verdicts }];
    })),
  };
  writeFileSync(BASELINE, `${JSON.stringify(baseline, null, 2)}\n`);
  return baseline;
}

/** What results.json records of a module. `fingerprint` names the model text and the properties it was run with. */
export type Recorded = { fingerprint: string; states: number; transitions: number; depth: number; verdicts: Record<string, boolean> };

/** What graphs.json.gz records of a module whose state chart is drawn: its chart, and the runs without their states. */
export type RecordedGraph = Pick<Graph, "pairs" | "labels" | "initial" | "edges"> & {
  fingerprint: string;
  /** For a broken invariant and a shown observation: the actions of a shortest run, and the box each leads to. */
  runs: Record<string, { action: string; box: number }[]>;
};

/** The recorded results of the modules that still have a plan. */
export function loadResults(): Record<string, Recorded> {
  const all: Record<string, Recorded> = existsSync(RESULTS) ? JSON.parse(readFileSync(RESULTS, "utf8")) : {};
  return Object.fromEntries(Object.entries(all).filter(([main]) => PLANS.some((p) => p.main === main)));
}

/** The recorded state charts of the modules whose plan still asks for one. */
export function loadGraphs(): Record<string, RecordedGraph> {
  const all: Record<string, RecordedGraph> = existsSync(GRAPHS) ? JSON.parse(gunzipSync(readFileSync(GRAPHS)).toString("utf8")) : {};
  return Object.fromEntries(Object.entries(all).filter(([main]) => PLANS.some((p) => p.main === main && p.chart)));
}

export function save(results: Record<string, Recorded>, graphs: Record<string, RecordedGraph>): void {
  const inPlanOrder = <T,>(all: Record<string, T>) => Object.fromEntries(PLANS.filter((p) => all[p.main]).map((p) => [p.main, all[p.main]]));
  writeFileSync(RESULTS, `${JSON.stringify(inPlanOrder(results), null, 2)}\n`);
  // No timestamp in the gzip header, so the same charts give the same bytes.
  writeFileSync(GRAPHS, gzipSync(JSON.stringify(inPlanOrder(graphs)), { level: 9 }));
}
