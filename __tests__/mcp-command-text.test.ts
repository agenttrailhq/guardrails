/**
 * `mcpCommandText`: the text a `command` condition reads on an MCP call.
 *
 * Two paths: a whole input is parsed; a capped one is scanned. The scan must read what
 * `JSON.parse` would have read, decoded the same way, or a capped call reaches the rules in a
 * different form from an uncapped one. The property test at the bottom checks that.
 */
import { describe, expect, it } from "vitest";
import { MCP_COMMAND_FIELDS, MCP_CUT_MARKER, mcpCommandText } from "../src/mcp.js";

const RUN = "mcp__server__run";
const PG = "mcp__postgres__query";
const SEND = "mcp__chat__send_message";
const START = "mcp__desktop-commander__start_process";

const json = (value: unknown) => JSON.stringify(value);

/** Cap `text` the way the hooks cap an MCP input: head, the marker, tail. */
function capMiddle(text: string, max = 8192): string {
  if (text.length <= max) return text;
  const budget = max - MCP_CUT_MARKER.length;
  const head = Math.ceil(budget / 2);
  return `${text.slice(0, head)}${MCP_CUT_MARKER}${text.slice(text.length - (budget - head))}`;
}

const pad = (n: number) => "x".repeat(n);

describe("a whole input", () => {
  it("reads a mapped tool's listed fields only", () => {
    expect(mcpCommandText(PG, json({ sql: "DROP TABLE users;", note: "rm -rf /" }))).toBe(
      "DROP TABLE users;",
    );
    expect(mcpCommandText(START, json({ command: "ls", timeout_ms: 5 }))).toBe("ls");
  });

  it("never reads a generic field on a mapped tool", () => {
    expect(mcpCommandText("mcp__sqlite__write_query", json({ command: "rm -rf /" }))).toBe(
      undefined,
    );
  });

  it("reads the generic fields on an unmapped tool, in table order, joined by a newline", () => {
    expect(mcpCommandText(RUN, json({ script: "c", sql: "b", cmd: "a2", command: "a1" }))).toBe(
      "a1\na2\nb\nc",
    );
  });

  it("has no command text on a message tool", () => {
    expect(mcpCommandText(SEND, json({ to: "s1", message: "do not run rm -rf /" }))).toBe(
      undefined,
    );
  });

  it("ignores non-string and empty fields, and nested keys", () => {
    expect(mcpCommandText(RUN, json({ command: ["rm", "-rf", "/"] }))).toBe(undefined);
    expect(mcpCommandText(RUN, json({ command: "" }))).toBe(undefined);
    expect(mcpCommandText(RUN, json({ meta: { command: "rm -rf /" } }))).toBe(undefined);
  });

  it("decodes the value, so a line break is a real line break", () => {
    expect(mcpCommandText(PG, json({ sql: "BEGIN;\nDROP TABLE users;" }))).toBe(
      "BEGIN;\nDROP TABLE users;",
    );
  });

  it("maps by the tool segment, under any server name, with Object members not mapped", () => {
    expect(mcpCommandText("mcp__cursor__query", json({ sql: "x" }))).toBe("x");
    expect(mcpCommandText("mcp__a__b__query", json({ command: "y" }))).toBe("y");
    expect(mcpCommandText("mcp__x__constructor", json({ command: "z" }))).toBe("z");
    expect(mcpCommandText("mcp__x__toString", json({ command: "z" }))).toBe("z");
    expect(mcpCommandText("mcp__x__hasOwnProperty", json({ command: "z" }))).toBe("z");
  });

  it("reads a JSON input that is not an object as the whole text only on a mapped tool", () => {
    expect(mcpCommandText(PG, json(["DROP TABLE users;"]))).toBe('["DROP TABLE users;"]');
    expect(mcpCommandText(RUN, json(["rm -rf /"]))).toBe(undefined);
    expect(mcpCommandText(RUN, json("rm -rf /"))).toBe(undefined);
    expect(mcpCommandText(RUN, "null")).toBe(undefined);
  });

  it("does not read an inherited key", () => {
    expect(mcpCommandText(RUN, '{"__proto__":{"command":"rm -rf /"}}')).toBe(undefined);
  });
});

describe("an input that does not parse", () => {
  it("reads a field complete before the cut, on a mapped and an unmapped tool", () => {
    const mapped = capMiddle(json({ command: "rm -rf $DIR", env: pad(9000) }));
    expect(mcpCommandText(START, mapped)).toBe("rm -rf $DIR");
    const unmapped = capMiddle(json({ command: "rm -rf $DIR", env: pad(9000) }));
    expect(mcpCommandText(RUN, unmapped)).toBe("rm -rf $DIR");
  });

  it("falls back to the whole text on a mapped tool whose field the cut runs through", () => {
    const cut = capMiddle(json({ command: `echo ${pad(9000)}; rm -rf /` }));
    expect(mcpCommandText(START, cut)).toBe(cut);
  });

  it("reads a field after a cut that fell inside another string: the capped text parses", () => {
    const cut = capMiddle(json({ env: pad(9000), command: "rm -rf /" }));
    expect(() => JSON.parse(cut)).not.toThrow();
    expect(mcpCommandText(START, cut)).toBe("rm -rf /");
    expect(mcpCommandText(RUN, cut)).toBe("rm -rf /");
  });

  it("falls back to the whole text on a mapped tool with no field before a cut it cannot parse", () => {
    // The cut lands between members, so the marker is outside any string and nothing parses.
    const members = Object.fromEntries(Array.from({ length: 2000 }, (_, k) => [`k${k}`, k]));
    const cut = capMiddle(json({ ...members, command: "rm -rf /" }));
    expect(() => JSON.parse(cut)).toThrow();
    expect(mcpCommandText(START, cut)).toBe(cut);
  });

  it("reads a field after a cut it cannot parse on an unmapped tool, but not on a mapped one", () => {
    // `{"k":"x…[truncated]…5,"command":"rm -rf /"}`: the tail resumes outside a string, the scan
    // reads on as if it had not, and still finds `command`. A mapped tool reads the whole text instead.
    const text = `{"k":"x${MCP_CUT_MARKER}x","n":5,"command":"rm -rf /"`;
    expect(mcpCommandText(RUN, text)).toBe("rm -rf /");
    expect(mcpCommandText(START, text)).toBe(text);
  });

  it("reads the part of an unmapped tool's field before the cut, and never the whole text", () => {
    const cut = capMiddle(json({ command: `rm -rf / ${pad(9000)}` }));
    const text = mcpCommandText(RUN, cut);
    expect(text?.startsWith("rm -rf / x")).toBe(true);
    expect(text).not.toBe(cut);
    expect(mcpCommandText(RUN, capMiddle(json({ message: `rm -rf / ${pad(9000)}` })))).toBe(
      undefined,
    );
  });

  it("does not read a nested command key as one", () => {
    const cut = capMiddle(json({ meta: { command: "rm -rf /" }, message: pad(9000) }));
    expect(mcpCommandText(RUN, cut)).toBe(undefined);
  });

  it("decodes an escaped newline inside a destructive statement", () => {
    const cut = capMiddle(json({ sql: "BEGIN;\nDROP TABLE users;", note: pad(9000) }));
    expect(cut).toContain("BEGIN;\\nDROP");
    expect(mcpCommandText(PG, cut)).toBe("BEGIN;\nDROP TABLE users;");
  });

  it("decodes \\u escapes in values and keys, as JSON.parse does", () => {
    const vt = capMiddle(json({ sql: "DROP\u000bTABLE users", note: pad(9000) }));
    expect(vt).toContain("DROP\\u000bTABLE");
    expect(mcpCommandText(PG, vt)).toBe("DROP\u000bTABLE users");

    const letter = `{"sql":"DR\\u004FP TABLE users","note":"${pad(9000)}"`;
    expect(mcpCommandText(PG, letter)).toBe("DROP TABLE users");
    const key = `{"s\\u0071l":"DROP TABLE users","note":"${pad(9000)}"`;
    expect(mcpCommandText(PG, key)).toBe("DROP TABLE users");
  });

  it("keeps surrogate pairs and lone surrogates as JSON.parse does", () => {
    const head = `{"command":"a\\ud83d\\ude00b\\ud800c"`;
    expect(mcpCommandText(RUN, `${head},"x":"${pad(10)}`)).toBe(
      (JSON.parse(`${head}}`) as { command: string }).command,
    );
  });

  it("decodes escaped quotes and backslashes without ending the string early", () => {
    const cut = capMiddle(json({ command: 'echo "a\\" b" \\\\ ; rm -rf /', note: pad(9000) }));
    expect(mcpCommandText(RUN, cut)).toBe('echo "a\\" b" \\\\ ; rm -rf /');
  });

  it("keeps the last of a repeated key, as JSON.parse does", () => {
    const text = `{"command":"one","command":"two","x":"${pad(10)}`;
    expect(mcpCommandText(RUN, text)).toBe("two");
    const overwritten = `{"command":"one","command":5,"x":"${pad(10)}`;
    expect(mcpCommandText(RUN, overwritten)).toBe(undefined);
  });

  it("stops at a raw control character or a bad escape, as JSON.parse would refuse them", () => {
    expect(mcpCommandText(RUN, '{"command":"a\u0001b","x":1')).toBe("a");
    expect(mcpCommandText(RUN, '{"command":"a\\qb","x":1')).toBe("a");
    expect(mcpCommandText(RUN, '{"command":"a\\u12","x":1')).toBe("a");
  });

  it("treats a value holding the cut marker as cut through on a mapped tool", () => {
    const text = `{"command":"rm ${MCP_CUT_MARKER} -rf /","x":"${pad(10)}`;
    expect(mcpCommandText(START, text)).toBe(text);
  });

  it("refuses a bracket that closes the wrong container", () => {
    const text = `{"a":{"b":[1}],"command":"rm -rf /","x":"${pad(10)}`;
    expect(mcpCommandText(RUN, text)).toBe(undefined);
    expect(mcpCommandText(START, text)).toBe(text);
  });

  it("is not an object when the text does not open one", () => {
    expect(mcpCommandText(PG, `["DROP TABLE users;", "${pad(10)}`)).toBe(
      `["DROP TABLE users;", "${pad(10)}`,
    );
    expect(mcpCommandText(RUN, "rm -rf /")).toBe(undefined);
    expect(mcpCommandText(RUN, "")).toBe(undefined);
  });
});

describe("review cases", () => {
  it("reads the whole text when a parsed, capped input lost a mapped tool's field", () => {
    const cut = capMiddle(json({ a: pad(5000), sql: `${"y".repeat(5000)}; DROP TABLE users;` }));
    expect(() => JSON.parse(cut)).not.toThrow();
    expect(mcpCommandText(PG, cut)).toBe(cut);
  });

  it("reads a mapped tool's fields after a server name holding __ or ending in _", () => {
    const write = json({ query: "DROP TABLE users;" });
    expect(mcpCommandText("mcp__pg___write_query", write)).toBe("DROP TABLE users;");
    expect(mcpCommandText("mcp__my__db__write_query", write)).toBe("DROP TABLE users;");
    expect(mcpCommandText("mcp__dc___run_process", json({ command_line: "rm -rf /" }))).toBe(
      "rm -rf /",
    );
    // Still unmapped: the generic fields are read too, and a cut never reads the whole text.
    expect(mcpCommandText("mcp__my__db__write_query", json({ command: "rm -rf /" }))).toBe(
      "rm -rf /",
    );
  });

  it("reads both values of a repeated key when the cut runs through the later one", () => {
    expect(mcpCommandText(RUN, '{"command":"one","command":"rm -rf /')).toBe("one\nrm -rf /");
  });

  it("does not see an unmapped field after a tail it reads out of step (a stated limit)", () => {
    const members = Object.fromEntries(Array.from({ length: 1500 }, (_, k) => [`k${k}`, 1]));
    const cut = capMiddle(json({ a: pad(6000), ...members, command: "rm -rf /" }));
    expect(mcpCommandText(RUN, cut)).toBe(undefined);
  });
});

/** A small seeded generator, so a failure names a reproducible seed. */
function prng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const ALPHABET = [
  "a",
  "Z",
  " ",
  '"',
  "\\",
  "/",
  "\n",
  "\r",
  "\t",
  "\b",
  "\f",
  "\u0000",
  "\u001f",
  "\u000b",
  "\u2028",
  "é",
  "😀",
  "\ud800",
  "\udfff",
  MCP_CUT_MARKER,
  "{",
  "}",
  "[",
  "]",
  ",",
  ":",
];

describe("the scan reads what JSON.parse reads", () => {
  it("on 2,000 random objects, with junk appended so the input no longer parses", () => {
    const fields = [
      ...new Set([...Object.values(MCP_COMMAND_FIELDS).flat(), "command", "cmd", "script"]),
    ];
    const tools = [RUN, SEND, PG, START, "mcp__sqlite__write_query", "mcp__x__run_process"];
    for (let seed = 1; seed <= 2000; seed++) {
      const rand = prng(seed);
      const pick = <T>(items: readonly T[]): T => items[Math.floor(rand() * items.length)] as T;
      const str = () =>
        Array.from({ length: Math.floor(rand() * 12) }, () => pick(ALPHABET)).join("");
      const value = (depth: number): unknown => {
        const roll = rand();
        if (roll < 0.5) return str();
        if (roll < 0.6) return Math.floor(rand() * 1000) - 500;
        if (roll < 0.65) return rand() < 0.5;
        if (roll < 0.7) return null;
        if (depth > 2) return str();
        if (roll < 0.85)
          return Array.from({ length: Math.floor(rand() * 3) }, () => value(depth + 1));
        return Object.fromEntries(
          Array.from({ length: Math.floor(rand() * 3) }, () => [pick(fields), value(depth + 1)]),
        );
      };
      const input: Record<string, unknown> = {};
      for (let k = 0; k < 1 + Math.floor(rand() * 5); k++)
        input[pick([...fields, "note"])] = value(0);
      const whole = json(input);
      const tool = pick(tools);
      const expected = mcpCommandText(tool, whole);
      // A mapped tool with none of its fields falls back to the whole text when cut, by design.
      if (expected === undefined && tool !== RUN && tool !== SEND) continue;
      const read = mcpCommandText(tool, `${whole}${pick(["x", MCP_CUT_MARKER, "]", ","])}`);
      // A mapped tool reads the whole text once a field ends after a cut marker, by design.
      if (whole.includes(MCP_CUT_MARKER) && tool !== RUN && tool !== SEND) continue;
      expect(read, `seed ${seed}: ${whole}`).toBe(expected);
    }
  });
});

describe("linear time", () => {
  const time = (f: () => void) => {
    const start = performance.now();
    f();
    return performance.now() - start;
  };
  const ratio = (build: (n: number) => string, tool: string) => {
    const small = build(256 * 1024);
    const large = build(4 * 1024 * 1024);
    mcpCommandText(tool, small);
    const a = Math.max(
      time(() => mcpCommandText(tool, small)),
      0.5,
    );
    const b = time(() => mcpCommandText(tool, large));
    return b / a;
  };

  it.each([
    ["a cut message of escapes", (n: number) => `{"message":"${"\\u0041".repeat(n / 6)}`, SEND],
    ["a cut command of escapes", (n: number) => `{"command":"${"\\n".repeat(n / 2)}`, RUN],
    ["deep nesting before the field", (n: number) => `{"a":${"[".repeat(n)}`, RUN],
    ["many members", (n: number) => `{${'"k":1,'.repeat(n / 6)}`, START],
  ] as const)("%s grows linearly from 256 KiB to 4 MiB", (_name, build, tool) => {
    // 16x the input; a quadratic scan would take ~256x. The bound leaves room for a noisy runner.
    expect(ratio(build, tool)).toBeLessThan(16 * 8);
  });
});
