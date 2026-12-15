/**
 * Runs TLC on a module of keylog.qnt or chain.qnt the way `quint verify --backend tlc` does, and reads every
 * property in one exploration.
 *
 * `quint verify` stops at the first violated invariant, so a module with several expected violations takes one
 * exploration per property. `probe` translates the module once (`quint compile`) and gives TLC each property as an
 * invariant that never fails and prints a line when the property does not hold (an invariant) or holds (an
 * observation). One run explores every state and tells which properties hold. `check.mts` compares the states and
 * verdicts of the modules that existed at cf34e9c with what `quint verify` recorded for them then (`baseline.json`).
 */

import { spawn } from "node:child_process";
import { mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { createServer, type AddressInfo } from "node:net";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { createInterface } from "node:readline";

import { alone } from "./spec.mts";

type Run = { code: number; output: string };
/** Runs a command. A line of its output that `onLine` takes is not kept. */
function run(command: string, args: string[], cwd: string, onLine?: (line: string) => boolean): Promise<Run> {
  return new Promise((resolve, reject) => {
    // Apalache, which Quint starts for the translation, takes a 4 GB heap unless JVM_ARGS says otherwise.
    const child = spawn(command, args, { cwd, env: { JVM_ARGS: "-Xmx1g", ...process.env, NO_COLOR: "1" } });
    let output = "";
    child.stderr.on("data", (chunk) => (output += chunk));
    const lines = createInterface({ input: child.stdout });
    lines.on("line", (line) => { if (!onLine?.(line)) output += `${line}\n`; });
    // The last lines can arrive after the process has ended, and the output can end before the process does.
    const read = new Promise<void>((done) => lines.once("close", done));
    child.on("error", reject);
    child.on("close", (code) => void read.then(() => resolve({ code: code ?? 1, output })));
  });
}

/** The Quint CLI this package pins. */
function quintCli(): string {
  const require = createRequire(import.meta.url);
  const manifest = require.resolve("@informalsystems/quint/package.json");
  return join(dirname(manifest), (require(manifest) as { bin: Record<string, string> }).bin.quint);
}

/**
 * The Apalache distribution whose TLC every run uses, as Quint downloads it on its first `quint verify`. It is part of
 * the fingerprint of every record (`spec.mts` hashes this file), so a record made with another TLC is stale.
 */
export const TLC_DIST = "apalache-dist-0.62.4";

/** The TLC jar of `TLC_DIST`. Fails, before anything runs, when Quint holds another distribution or none. */
export async function tlcJar(): Promise<string> {
  const root = join(homedir(), ".quint");
  const found = (await readdir(root).catch(() => [])).filter((name) => name.startsWith("apalache-dist-"));
  if (!found.includes(TLC_DIST)) {
    throw new Error(`The runs use TLC from ${TLC_DIST} (TLC_DIST in tlc.mts), and ${root} holds ${found.join(", ") || "none"}. ` +
      "Run `quint verify` on any model once to download it, or change TLC_DIST, which makes every record stale.");
  }
  return join(root, TLC_DIST, "apalache", "lib", "apalache.jar");
}

const freePort = (): Promise<number> =>
  new Promise((resolve, reject) => {
    const server = createServer();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address() as AddressInfo;
      server.close(() => resolve(port));
    });
  });

/** Runs `work` in a fresh temporary directory and removes it afterwards. */
export async function inTempDir<T>(work: (dir: string) => Promise<T>): Promise<T> {
  const dir = await mkdtemp(join(tmpdir(), "mves-tlc-"));
  try {
    return await work(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

/**
 * Module `main` of `spec` as TLA+, without the line that closes the module, so that a caller appends definitions.
 * The translation holds what `init`, `step` and the named properties read.
 */
export async function translate(spec: string, main: string, properties: string[], dir: string): Promise<string> {
  // Quint flattens every module of the file it is given, which for a file of forty instances takes gigabytes.
  // It gets the shared module and the one instance instead.
  const file = join(dir, basename(spec));
  await writeFile(file, alone(spec, main));
  const compiled = await run(process.execPath, [
    quintCli(), "compile", "--target", "tlaplus", "--main", main, "--invariant", properties.join(","),
    "--server-endpoint", `localhost:${await freePort()}`, file,
  ], dir);
  const at = compiled.output.search(/^-+ MODULE /m);
  if (compiled.code !== 0 || at < 0) {
    throw new Error(`Cannot translate ${main}:\n${compiled.output.split("\n").slice(-20).join("\n")}`);
  }
  return compiled.output.slice(at).replace(/^={20,}\s*$/m, "");
}

/** The TLA+ operator the translation gives the Quint definition `name`: prefixed with the modules it lives in. */
export function operator(tla: string, name: string): string {
  const found = new RegExp(`^((?:\\w+_)?${name}) ==`, "m").exec(tla);
  if (!found) throw new Error(`The translation does not define ${name}.`);
  return found[1];
}

export type Explored = { states: number; transitions: number; depth: number };

/**
 * Explores `main.tla` in `dir` with the given configuration, to the end. `onLine` takes the lines the model
 * prints. TLC keeps going past a state that breaks an invariant only when the invariant never fails, so the
 * invariants of the configuration must print instead of failing.
 */
export async function exploreWithTlc(
  dir: string, main: string, tla: string, cfg: string, workers: number, onLine: (line: string) => boolean,
): Promise<Explored> {
  await writeFile(join(dir, `${main}.tla`), `${tla}\n${"=".repeat(80)}\n`);
  await writeFile(join(dir, `${main}.cfg`), cfg);
  // `PrintT` pretty-prints a value at 80 columns unless `tlc2.value.Values.width` says otherwise. At the largest width
  // it prints the value on one line, as TLC writes it, which is what `onLine` reads.
  const tlc = await run("java", [
    "-Xmx2g", "-Xss515m", "-XX:+UseParallelGC", "-Dtlc2.value.Values.width=2147483647", "-cp", await tlcJar(), "tlc2.TLC", "-deadlock",
    "-workers", String(workers), "-metadir", join(dir, "meta"), `${main}.tla`,
  ], dir, onLine);
  const summary = /([\d,]+) states generated, ([\d,]+) distinct states found, 0 states left on queue/.exec(tlc.output);
  const depth = /The depth of the complete state graph search is (\d+)/.exec(tlc.output);
  const first = /Finished computing initial states: (\d+) distinct state/.exec(tlc.output);
  if (!summary || !depth || !first || /^Error:/m.test(tlc.output)) {
    throw new Error(`TLC did not finish ${main}:\n${tlc.output.split("\n").slice(-25).join("\n")}`);
  }
  const count = (text: string) => Number(text.replace(/,/g, ""));
  return { states: count(summary[2]), transitions: count(summary[1]) - Number(first[1]), depth: Number(depth[1]) };
}

export type Probed = Explored & {
  /** For an invariant, whether it holds in every state; for an observation, whether some state shows it. */
  verdicts: Record<string, boolean>;
};

/**
 * Explores module `main` once and reads every named property: the invariants that hold in every reachable state
 * and the observations some reachable state shows.
 */
export async function probe(
  spec: string, main: string, invariants: string[], observations: string[], workers = 1,
): Promise<Probed> {
  const names = [...invariants, ...observations];
  if (new Set(names).size !== names.length) throw new Error(`${main}: a property is named twice.`);
  return inTempDir(async (dir) => {
    const tla = await translate(spec, main, names, dir);
    const probes = [
      ...invariants.map((name, i) => `Probe_${i} == ${operator(tla, name)} \\/ PrintT("PROBE ${name}")`),
      ...observations.map((name, i) => `Probe_${invariants.length + i} == ~(${operator(tla, name)}) \\/ PrintT("PROBE ${name}")`),
    ];
    const cfg = ["INIT q_init", "NEXT q_step", ...probes.map((_, i) => `INVARIANT Probe_${i}`), ""].join("\n");
    const printed = new Set<string>();
    const explored = await exploreWithTlc(dir, main, `${tla}\n${probes.join("\n")}`, cfg, workers, (line) => {
      const match = /^"PROBE (\w+)"$/.exec(line);
      if (match) printed.add(match[1]);
      return match !== null;
    });
    for (const name of printed) if (!names.includes(name)) throw new Error(`${main}: TLC printed the unknown property ${name}.`);
    return {
      ...explored,
      verdicts: Object.fromEntries([
        ...invariants.map((name) => [name, !printed.has(name)]),
        ...observations.map((name) => [name, printed.has(name)]),
      ]),
    };
  });
}
