/** What the model files declare, read from their text: modules, their constants, and the names they define. */

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

export type Model = "keylog" | "chain";
export const SPEC: Record<Model, string> = { keylog: "keylog.qnt", chain: "chain.qnt" };
export const modelOf = (spec: string): Model => (spec === SPEC.keylog ? "keylog" : "chain");

export const here = (name: string) => fileURLToPath(new URL(name, import.meta.url));
// LF line endings, as Git on Windows may check the files out with CRLF: the fingerprints and the module boundaries
// (`\n}\n`) must not depend on the checkout.
const text = (spec: string) => readFileSync(here(spec), "utf8").replace(/\r\n/g, "\n");

/** The shared module of a model file: everything before its second `module`. */
const shared = (spec: string) => {
  const all = text(spec);
  return all.slice(0, all.indexOf("\nmodule ", all.indexOf("\nmodule ") + 1));
};
/** The text of module `main`, up to its closing brace. */
const moduleText = (spec: string, main: string) => {
  const all = text(spec);
  const at = all.indexOf(`\nmodule ${main} {`);
  if (at < 0) throw new Error(`${spec} has no module ${main}`);
  return all.slice(at).split("\n}\n")[0];
};

/** A model file with its shared module and module `main` only. */
export const alone = (spec: string, main: string): string => `${shared(spec)}\n${moduleText(spec, main)}\n}\n`;

/** Every module of a model file after its shared module, which comes first (see `shared`), in file order. */
export const modulesOf = (spec: string): string[] =>
  [...text(spec).matchAll(/^module (\w+) \{/gm)].map((m) => m[1]).slice(1);

/** The observations a module declares: those of the shared module and its own. */
export const observationsOf = (spec: string, main: string): string[] =>
  [...`${shared(spec)}\n${moduleText(spec, main)}`.matchAll(/^\s*observation (\w+)/gm)].map((m) => m[1]);

/** The constants a module imports its model with, by name. */
export const paramsOf = (spec: string, main: string): Record<string, string> => {
  const args = moduleText(spec, main).match(/import \w+\(([^]*?)\)\.\*/)![1];
  return Object.fromEntries([...args.matchAll(/(\w+) = ("[^"]*"|Set\([^)]*\)|\w+)/g)].map((m) => [m[1], m[2].replace(/"/g, "")]));
};

/** The constants the shared module of a model file declares. */
export const constsOf = (spec: string): string[] => [...shared(spec).matchAll(/^\s*const (\w+):/gm)].map((m) => m[1]);

/** The actions, definitions, values, invariants and observations a model's text declares. */
export const namesOf = (spec: string) =>
  new Set([...text(spec).matchAll(/^\s*(?:pure )?(?:action|def|val|invariant|observation) (\w+)/gm)].map((m) => m[1]));

/** The actions the shared module declares. */
export const actionsOf = (spec: string): string[] => [...shared(spec).matchAll(/^\s*action (\w+)/gm)].map((m) => m[1]);

/**
 * The `///` comment above the definition of `name`, as one line: the one in module `main` when it defines `name`, as
 * modules give their own observations their own comment, else the first in the file.
 */
export const docOf = (spec: string, name: string, main?: string): string | undefined => {
  const definition = new RegExp(`((?:^[ \\t]*///.*\\n)+)[ \\t]*(?:pure )?(?:invariant|observation|val|def|action) ${name}\\b`, "m");
  const found = (main === undefined ? null : definition.exec(`${moduleText(spec, main)}\n`)) ?? definition.exec(text(spec));
  return found?.[1].split("\n").map((line) => line.replace(/^\s*\/\/\/ ?/, "").trim()).filter(Boolean).join(" ");
};

const QUINT_VERSION = (createRequire(import.meta.url)("@informalsystems/quint/package.json") as { version: string }).version;

/**
 * The code that explores a module and reads its verdicts, without its comment lines and blank space: `tlc.mts`,
 * which also names the TLC distribution a run must use (`TLC_DIST`), and `graph.mts`. Neither file has a comment
 * after code on a line, nor `//` or `/*` inside a string, so a line that starts with `//`, `/*` or `*` is a comment.
 */
const EXPLORER = ["tlc.mts", "graph.mts"]
  .map((name) => text(name).split("\n").filter((line) => !/^\s*(\/\/|\/\*|\*)/.test(line)).map((line) => line.replace(/\s+/g, " ").trim()).filter(Boolean).join("\n"))
  .join("\n");

/**
 * What a recorded result of module `main` depends on: the Quint version, the code that explores it (`EXPLORER`), the
 * properties checked, and the text of the shared module and of `main` without comments and blank space. A recorded
 * result with another fingerprint was produced from another model or by other tooling.
 */
export function fingerprint(spec: string, main: string, properties: string[]): string {
  // No string of the models holds `//`, so everything after it on a line is a comment.
  const bare = alone(spec, main).split("\n").map((line) => line.replace(/\/\/.*$/, "").replace(/\s+/g, " ").trim()).filter(Boolean).join("\n");
  return createHash("sha256").update(`${QUINT_VERSION}\n${EXPLORER}\n${properties.join(",")}\n${bare}`).digest("hex").slice(0, 16);
}
