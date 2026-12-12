/**
 * The state explorer of the passkey evidence models (`src/typescript/harbour/models/graph.mts`) knows a state by
 * the text TLC prints for it. TLC prints one value in several ways, so the explorer brings every text to one form.
 */

import { describe, expect, it } from "vitest";

import { canonical, endOfValue, parseTla } from "../../../src/typescript/harbour/models/graph.mts";

const form = (text: string) => canonical(parseTla(text));

describe("the canonical text of a value TLC printed", () => {
  it("does not depend on the order of a set's elements or a record's fields", () => {
    expect(form("{3, 1, 2}")).toBe(form("{1, 2, 3}"));
    expect(form('[b |-> 1, a |-> {"y", "x"}]')).toBe('[a |-> {"x", "y"}, b |-> 1]');
    expect(form('<<{[x |-> 2], [x |-> 1]}, ("k 1" :> 1)>>')).toBe(form('<<{[x |-> 1], [x |-> 2]}, ("k 1" :> 1)>>'));
  });

  it("gives a function the form TLC gives it once stored: a record over names, a sequence over 1 to n", () => {
    expect(form('("b" :> 1 @@ "a" :> 2)')).toBe("[a |-> 2, b |-> 1]");
    expect(form('(2 :> "q" @@ 1 :> "p")')).toBe('<<"p", "q">>');
    expect(form("(<<1, 2>> :> TRUE @@ <<0, 1>> :> FALSE)")).toBe("(<<0, 1>> :> FALSE @@ <<1, 2>> :> TRUE)");
  });

  it("keeps the order of a sequence and reads its own output", () => {
    const text = '<<[who |-> "A1", gen |-> 0], {}, <<>>, -4, "a b">>';
    expect(form(text)).toBe('<<[gen |-> 0, who |-> "A1"], {}, <<>>, -4, "a b">>');
    expect(form(form(text))).toBe(form(text));
  });

  it("finds where the first of two printed values ends", () => {
    const first = '<<[a |-> "x, y"], {1}>>';
    expect(endOfValue(`${first}, <<2>>`)).toBe(first.length);
  });
});
