// cspell:words motherduck
/**
 * `mcpCommandText`: the text a `command` condition reads on an MCP call.
 *
 * Three paths: an input capped in the middle (it holds the cut marker) is read whole; a whole
 * input is parsed; an input cut at the end, which does not parse, is scanned. The scan must read
 * what `JSON.parse` would have read, decoded the same way, or a cut call reaches the rules in a
 * different form from a whole one. The property test at the bottom checks that.
 */
import { describe, expect, it } from "vitest";
import {
  MCP_COMMAND_FIELDS,
  MCP_CUT_MARKER,
  MCP_MAX_FIELD_TEXTS,
  MCP_OVERFLOW_TEXT_LENGTH,
  mcpCommandText,
  mcpCommandTexts,
} from "../src/mcp.js";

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

/** Cap `text` at the end, with no marker, as a client that keeps only the head does. */
const capHead = (text: string, max = 8192) => text.slice(0, max);

const pad = (n: number) => "x".repeat(n);

describe("a whole input", () => {
  it("reads a mapped tool's listed field, and no other argument", () => {
    expect(mcpCommandText(PG, json({ sql: "DROP TABLE users;", note: "rm -rf /" }))).toBe(
      "DROP TABLE users;",
    );
    expect(mcpCommandText(START, json({ command: "ls", timeout_ms: 5 }))).toBe("ls");
  });

  it("reads the generic fields on a mapped tool too, since servers name tools alike", () => {
    expect(mcpCommandText("mcp__sqlite__write_query", json({ command: "rm -rf /" }))).toBe(
      "rm -rf /",
    );
    expect(mcpCommandText("mcp__postgres__execute_sql", json({ sql: "DROP TABLE users;" }))).toBe(
      "DROP TABLE users;",
    );
    expect(mcpCommandText("mcp__motherduck__query", json({ query: "DROP TABLE users;" }))).toBe(
      "DROP TABLE users;",
    );
  });

  it("reads the whole input when two or more fields hold text, on any tool", () => {
    const two = json({ command: 'echo "', script: 'rm -rf / #"' });
    expect(mcpCommandText(RUN, two)).toBe(two);
    const mapped = json({ query: "SELECT 1", command: "rm -rf /" });
    expect(mcpCommandText("mcp__sqlite__write_query", mapped)).toBe(mapped);
    // An empty or non-string field does not count.
    expect(mcpCommandText(RUN, json({ command: "ls", cmd: "", script: 5 }))).toBe("ls");
  });

  it("has no command text on a message tool", () => {
    expect(mcpCommandText(SEND, json({ to: "s1", message: "do not run rm -rf /" }))).toBe(
      undefined,
    );
  });

  it("ignores scalar and empty fields, and nested keys", () => {
    expect(mcpCommandText(RUN, json({ command: 42 }))).toBe(undefined);
    expect(mcpCommandText(RUN, json({ command: "" }))).toBe(undefined);
    expect(mcpCommandText(RUN, json({ meta: { command: "rm -rf /" } }))).toBe(undefined);
  });

  it("reads a field that gives several texts whole", () => {
    const argv = json({ command: ["sh", "-c", "rm -rf /"] });
    expect(mcpCommandText(RUN, argv)).toBe(argv);
    // Words that need no quoting give one text, their join; so does one string in an object.
    expect(mcpCommandText(RUN, json({ command: ["rm", "-rf", "/"] }))).toBe("rm -rf /");
    expect(mcpCommandText(RUN, json({ command: { line: "rm -rf /" } }))).toBe("rm -rf /");
  });

  it("decodes the value, so a line break is a real line break", () => {
    expect(mcpCommandText(PG, json({ sql: "BEGIN;\nDROP TABLE users;" }))).toBe(
      "BEGIN;\nDROP TABLE users;",
    );
  });

  it("maps a tool name in any case", () => {
    expect(mcpCommandText("mcp__pg__EXECUTE_SQL", json({ query: "DROP TABLE t;" }))).toBe(
      "DROP TABLE t;",
    );
    expect(mcpCommandText("MCP__my__db__Write_Query", json({ query: "DROP TABLE t;" }))).toBe(
      "DROP TABLE t;",
    );
  });

  it("maps by the tool segment, under any server name, with Object members not mapped", () => {
    expect(mcpCommandText("mcp__cursor__query", json({ sql: "x" }))).toBe("x");
    expect(mcpCommandText("mcp__a__b__query", json({ command: "y" }))).toBe("y");
    expect(mcpCommandText("mcp__x__constructor", json({ command: "z" }))).toBe("z");
    expect(mcpCommandText("mcp__x__toString", json({ command: "z" }))).toBe("z");
    expect(mcpCommandText("mcp__x__hasOwnProperty", json({ command: "z" }))).toBe("z");
  });

  it("reads a mapped tool's fields after a server name holding __ or ending in _", () => {
    const write = json({ query: "DROP TABLE users;" });
    expect(mcpCommandText("mcp__pg___write_query", write)).toBe("DROP TABLE users;");
    expect(mcpCommandText("mcp__my__db__write_query", write)).toBe("DROP TABLE users;");
    expect(mcpCommandText("mcp__dc___run_process", json({ command_line: "rm -rf /" }))).toBe(
      "rm -rf /",
    );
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

describe("an input capped in the middle", () => {
  it("is read whole on every tool, whether or not it still parses", () => {
    const parses = capMiddle(json({ env: pad(9000), command: "rm -rf /" }));
    expect(() => JSON.parse(parses)).not.toThrow();
    const lost = json({ desc: `x${MCP_CUT_MARKER}y; rm -rf /` });
    const members = Object.fromEntries(Array.from({ length: 2000 }, (_, k) => [`k${k}`, k]));
    const broken = capMiddle(json({ ...members, command: "rm -rf /" }));
    expect(() => JSON.parse(broken)).toThrow();
    for (const text of [parses, lost, broken]) {
      for (const tool of [RUN, SEND, PG, START]) expect(mcpCommandText(tool, text)).toBe(text);
    }
  });

  it("is read whole when a parsed value joins the head of one field to the tail of another", () => {
    const cut = capMiddle(json({ a: pad(5000), sql: `${"y".repeat(5000)}; DROP TABLE users;` }));
    expect(() => JSON.parse(cut)).not.toThrow();
    expect(mcpCommandText(PG, cut)).toBe(cut);
  });
});

describe("an input cut at the end, which does not parse", () => {
  it("is read whole on every tool, wherever the cut falls", () => {
    for (const whole of [
      json({ command: "rm -rf $DIR", env: pad(9000) }),
      json({ command: `rm -rf / ${pad(9000)}` }),
      json({ note: pad(9000), command: "ls" }),
      json({ meta: { command: "rm -rf /" }, message: pad(9000) }),
    ]) {
      const cut = capHead(whole);
      for (const tool of [RUN, START, PG]) expect(mcpCommandText(tool, cut)).toBe(cut);
    }
  });

  it("does not read a quoted mention the cut left open as one", () => {
    const cut = JSON.stringify({
      command: `echo "rm -rf /"${" ".repeat(8300)}; rm -rf /home`,
    }).slice(0, 8192);
    expect(mcpCommandText(RUN, cut)).toBe(cut);
  });

  it("does not read one complete field as the only one when the cut drops the next", () => {
    const whole = json({ command: "rm -rf /tmp/a", cmd: "rm -rf /home" });
    for (let at = 26; at <= 33; at++) {
      const cut = whole.slice(0, at);
      expect(mcpCommandText(RUN, cut), cut).toBe(cut);
    }
    const padded = capHead(
      json({ command: "rm -rf /tmp/a", note: pad(9000), cmd: "rm -rf /home" }),
    );
    expect(mcpCommandText(RUN, padded)).toBe(padded);
  });

  it("is read whole when the text breaks: a raw control character, a bad escape, a wrong bracket", () => {
    for (const text of [
      '{"command":"a\u0001b","x":1}',
      '{"command":"a\\qb","x":1}',
      '{"command":"a\\u12","x":1}',
      `{"a":{"b":[1}],"command":"rm -rf /","x":"${pad(10)}"}`,
    ]) {
      expect(mcpCommandText(RUN, text)).toBe(text);
      expect(mcpCommandText(START, text)).toBe(text);
    }
  });

  it("is not an object when the text does not open one", () => {
    expect(mcpCommandText(PG, `["DROP TABLE users;", "${pad(10)}`)).toBe(
      `["DROP TABLE users;", "${pad(10)}`,
    );
    expect(mcpCommandText(RUN, "rm -rf /")).toBe(undefined);
    expect(mcpCommandText(RUN, "")).toBe(undefined);
  });
});

describe("a closed object followed by more text, which does not parse", () => {
  /** A whole object with text after it: the scan reads every member, decoded. */
  const trailing = (value: unknown) => `${json(value)} x`;

  it("reads the field, on a mapped and an unmapped tool", () => {
    const text = trailing({ command: "rm -rf $DIR", env: pad(10) });
    expect(mcpCommandText(START, text)).toBe("rm -rf $DIR");
    expect(mcpCommandText(RUN, text)).toBe("rm -rf $DIR");
    expect(mcpCommandText(RUN, trailing({ message: "rm -rf /" }))).toBe(undefined);
    expect(mcpCommandText(START, trailing({ message: "rm -rf /" }))).toBe(
      trailing({ message: "rm -rf /" }),
    );
  });

  it("does not read a nested command key as one", () => {
    expect(mcpCommandText(RUN, trailing({ meta: { command: "rm -rf /" } }))).toBe(undefined);
  });

  it("decodes an escaped newline inside a destructive statement", () => {
    const text = trailing({ sql: "BEGIN;\nDROP TABLE users;", note: pad(10) });
    expect(text).toContain("BEGIN;\\nDROP");
    expect(mcpCommandText(PG, text)).toBe("BEGIN;\nDROP TABLE users;");
  });

  it("decodes \\u escapes in values and keys, as JSON.parse does", () => {
    const vt = trailing({ sql: "DROP\u000bTABLE users" });
    expect(vt).toContain("DROP\\u000bTABLE");
    expect(mcpCommandText(PG, vt)).toBe("DROP\u000bTABLE users");
    expect(mcpCommandText(PG, '{"sql":"DR\\u004FP TABLE users"} x')).toBe("DROP TABLE users");
    expect(mcpCommandText(PG, '{"s\\u0071l":"DROP TABLE users"} x')).toBe("DROP TABLE users");
  });

  it("keeps surrogate pairs and lone surrogates as JSON.parse does", () => {
    const head = `{"command":"a\\ud83d\\ude00b\\ud800c"}`;
    expect(mcpCommandText(RUN, `${head} x`)).toBe(
      (JSON.parse(head) as { command: string }).command,
    );
  });

  it("decodes escaped quotes and backslashes without ending the string early", () => {
    const text = trailing({ command: 'echo "a\\" b" \\\\ ; rm -rf /', note: pad(10) });
    expect(mcpCommandText(RUN, text)).toBe('echo "a\\" b" \\\\ ; rm -rf /');
  });

  it("keeps the last of a repeated key, as JSON.parse does", () => {
    expect(mcpCommandText(RUN, '{"command":"one","command":"two"} x')).toBe("two");
    expect(mcpCommandText(RUN, '{"command":"one","command":5} x')).toBe(undefined);
  });
});

describe("mcpCommandTexts", () => {
  const field = (text: string, name: string) => ({ text, whole: false, field: name });

  describe("an executing field that does not hold a string", () => {
    interface Row {
      readonly name: string;
      readonly input: unknown;
      /** Each text the call gives, with the field it is read from. */
      readonly texts: readonly (readonly [string, string])[];
      /** Read on an unmapped tool unless one is named. */
      readonly tool?: string;
    }
    const rows: readonly Row[] = [
      { name: "a string", input: { command: "rm -rf /" }, texts: [["rm -rf /", "command"]] },
      {
        name: "an argv array: shell-quoted and joined, then each item that needs quoting",
        input: { cmd: ["sh", "-c", "rm -rf /"] },
        texts: [
          ["sh -c 'rm -rf /'", "cmd"],
          ["rm -rf /", "cmd"],
        ],
      },
      {
        name: "an argv array of plain words: their join",
        input: { cmd: ["rm", "-rf", "/srv/data"] },
        texts: [["rm -rf /srv/data", "cmd"]],
      },
      {
        name: "a single quote inside an item, quoted as shlex.join does",
        input: { cmd: ["echo", "it's"] },
        texts: [
          [`echo 'it'"'"'s'`, "cmd"],
          ["it's", "cmd"],
        ],
      },
      {
        name: "an object's members: each run of adjacent ones joined, shortest first",
        input: { command: { pre: 'echo "', program: "rm", args: ["-rf", "/"], post: '"' } },
        texts: [
          [`'echo "' rm -rf / '"'`, "command"],
          ["-rf /", "command"],
          [`'echo "' rm`, "command"],
          ["rm -rf /", "command"],
          [`-rf / '"'`, "command"],
          [`'echo "' rm -rf /`, "command"],
          [`rm -rf / '"'`, "command"],
          ['echo "', "command"],
          ['"', "command"],
        ],
      },
      {
        name: "a lone quote member cannot quote the members after it",
        input: { command: { a: "echo", b: '"', program: "rm", args: ["-rf", "/"] } },
        texts: [
          [`echo '"' rm -rf /`, "command"],
          ["-rf /", "command"],
          [`echo '"'`, "command"],
          [`'"' rm`, "command"],
          ["rm -rf /", "command"],
          [`echo '"' rm`, "command"],
          [`'"' rm -rf /`, "command"],
          ['"', "command"],
        ],
      },
      {
        name: "a letter or dash outside ASCII, a glob and a variable are left bare",
        input: { cmd: ["pwsh", "\u2013EncodedCommand", "ZQBjAGgAbwA=", "/tmp/.[.]", "$HOME", "!"] },
        texts: [["pwsh \u2013EncodedCommand ZQBjAGgAbwA= /tmp/.[.] $HOME !", "cmd"]],
      },
      {
        name: "a curly quote is quoted, as PowerShell reads it as a quote",
        input: { cmd: ["echo", "\u201c", "x"] },
        texts: [
          ["echo '\u201c' x", "cmd"],
          ["\u201c", "cmd"],
        ],
      },
      {
        name: "an argv-shaped object at any depth gives member lines, a wrapper does not",
        input: { command: { a: "x", b: { c: "y", d: { e: "rm", f: "-rf", g: "/" } } } },
        texts: [
          ["x y rm -rf /", "command"],
          ["rm -rf", "command"],
          ["-rf /", "command"],
          ["rm -rf /", "command"],
        ],
      },
      {
        name: "a long member gives a member line its first and last 48 characters",
        input: { command: { a: "echo", b: '"', program: "rm", t: `/${"a".repeat(200)}/x.json` } },
        texts: [
          [`echo '"' rm /${"a".repeat(200)}/x.json`, "command"],
          [`echo '"'`, "command"],
          [`'"' rm`, "command"],
          [`rm /${"a".repeat(47)} ${"a".repeat(41)}/x.json`, "command"],
          [`echo '"' rm`, "command"],
          [`'"' rm /${"a".repeat(47)} ${"a".repeat(41)}/x.json`, "command"],
          [`echo '"' rm /${"a".repeat(47)} ${"a".repeat(41)}/x.json`, "command"],
          ['"', "command"],
        ],
      },
      {
        name: "an object holding one string: the string",
        input: { command: { line: "rm -rf /" } },
        texts: [["rm -rf /", "command"]],
      },
      {
        name: "a line break inside an object's string: decoded",
        input: { command: { line: "cd r\nrm -rf /" } },
        texts: [["cd r\nrm -rf /", "command"]],
      },
      {
        name: "an array inside an object: its items joined",
        input: { command: { args: ["rm", "-rf", "/"] } },
        texts: [["rm -rf /", "command"]],
      },
      {
        name: "a program and its args: every string joined, then the array's own join",
        input: { command: { program: "rm", args: ["-rf", "/"] } },
        texts: [
          ["rm -rf /", "command"],
          ["-rf /", "command"],
        ],
      },
      {
        name: "a nested argv array",
        input: { cmd: [["rm", "-rf", "/"]] },
        texts: [["rm -rf /", "cmd"]],
      },
      {
        name: "an argv array with a number or null: skipped in the join",
        input: { cmd: ["rm", "-rf", "/", 1, null, true] },
        texts: [["rm -rf /", "cmd"]],
      },
      {
        name: "a mixed argv array with a line break",
        input: { cmd: ["sh", "-c", "cd r\nrm -rf /", 0] },
        texts: [
          ["sh -c 'cd r\nrm -rf /'", "cmd"],
          ["cd r\nrm -rf /", "cmd"],
        ],
      },
      {
        name: "an object nested in an array: all strings joined, then the one that needs quoting",
        input: { cmd: ["sh", 1, { run: "rm -rf /" }] },
        texts: [
          ["sh 'rm -rf /'", "cmd"],
          ["rm -rf /", "cmd"],
        ],
      },
      {
        name: "a quoted target in an object's string",
        input: { command: { line: 'rm -rf "/srv"' } },
        texts: [['rm -rf "/srv"', "command"]],
      },
      { name: "a number", input: { command: 42 }, texts: [] },
      { name: "a boolean", input: { command: true }, texts: [] },
      { name: "null", input: { command: null }, texts: [] },
      { name: "an empty array", input: { command: [] }, texts: [] },
      { name: "an empty object", input: { command: {} }, texts: [] },
      { name: "an array of blank strings", input: { cmd: ["", " "] }, texts: [] },
      { name: "object keys are not read", input: { command: { "rm -rf /": 1 } }, texts: [] },
      {
        name: "a repeated string is read once",
        input: { cmd: ["ls", "ls"] },
        texts: [["ls ls", "cmd"]],
      },
      {
        name: "an array beside a string: both, in table order",
        input: { cmd: ["rm", "-rf", "/"], script: "ls" },
        texts: [
          ["rm -rf /", "cmd"],
          ["ls", "script"],
        ],
      },
      {
        name: "an object in a mapped tool's field",
        input: { sql: { text: "DROP TABLE users" } },
        texts: [["DROP TABLE users", "sql"]],
        tool: PG,
      },
      {
        name: "run_process reads its argv array",
        input: { argv: ["rm", "-rf", "/"] },
        texts: [["rm -rf /", "argv"]],
        tool: "mcp__commands__run_process",
      },
      {
        name: "a structured argument that is not an executing field: nothing",
        input: { blocks: [{ type: "section", text: "rm -rf /" }], to: "s1" },
        texts: [],
        tool: SEND,
      },
    ];
    const fields = (row: Row) => row.texts.map(([text, name]) => field(text, name));

    it.each(rows)("$name, parsed", (row) => {
      expect(mcpCommandTexts(row.tool ?? RUN, json(row.input))).toEqual(fields(row));
    });

    it.each(rows)("$name, scanned after junk stops it parsing", (row) => {
      const broken = `${json(row.input)} x`;
      // A mapped tool with none of its fields read reads the whole text when the scan is used.
      const expected =
        row.texts.length === 0 && row.tool === PG ? [{ text: broken, whole: true }] : fields(row);
      expect(mcpCommandTexts(row.tool ?? RUN, broken)).toEqual(expected);
    });

    it("keeps the last of a repeated key, a scalar dropping the container before it", () => {
      expect(mcpCommandTexts(RUN, '{"command":{"line":"rm -rf /"},"command":5} x')).toEqual([]);
      expect(mcpCommandTexts(RUN, '{"command":5,"command":{"line":"ls"}} x')).toEqual([
        field("ls", "command"),
      ]);
      expect(mcpCommandTexts(RUN, '{"command":"ls","command":["a","b"]} x')).toEqual([
        field("a b", "command"),
      ]);
    });

    it("gives the same texts whether the input parses or is scanned", () => {
      const spaced = '{ "command" : { "line" : "rm -rf /" , "n" : [ 1 , "x" ] } }';
      expect(mcpCommandTexts(RUN, spaced)).toEqual(mcpCommandTexts(RUN, `${spaced} x`));
      expect(mcpCommandTexts(RUN, spaced)).toEqual([
        field("'rm -rf /' x", "command"),
        field("rm -rf /", "command"),
      ]);
    });

    it("reads nesting of any depth without recursion, parsed or scanned", () => {
      const depth = 100_000;
      const deep = `{"command":${"[".repeat(depth)}"rm -rf /"${"]".repeat(depth)}}`;
      expect(mcpCommandTexts(RUN, deep)).toEqual([field("rm -rf /", "command")]);
      expect(mcpCommandTexts(RUN, `${deep} x`)).toEqual([field("rm -rf /", "command")]);
      const objects = `{"command":${'{"a":'.repeat(depth)}"ls"${"}".repeat(depth)}}`;
      expect(mcpCommandTexts(RUN, objects)).toEqual([field("ls", "command")]);
      // The same nesting in a field that is not executing is never walked.
      const message = `{"blocks":${"[".repeat(depth)}${"]".repeat(depth)}}`;
      expect(mcpCommandTexts(SEND, message)).toEqual([]);
    });

    it(`keeps ${MCP_MAX_FIELD_TEXTS} texts per field as built, then packs the rest`, () => {
      // Each string here needs quoting, so n strings give n + 1 texts: the join, then each.
      const words = (n: number) => Array.from({ length: n }, (_, i) => `w${i} "x"`);
      const most = mcpCommandTexts(RUN, json({ cmd: words(MCP_MAX_FIELD_TEXTS - 1) }));
      expect(most).toHaveLength(MCP_MAX_FIELD_TEXTS);
      expect(most.at(-1)).toEqual(field(`w14 "x"`, "cmd"));
      const over = json({ cmd: words(MCP_MAX_FIELD_TEXTS + 1), script: "ls" });
      const texts = mcpCommandTexts(RUN, over);
      expect(texts).toHaveLength(MCP_MAX_FIELD_TEXTS + 1);
      expect(texts.every(({ whole }) => !whole)).toBe(true);
      expect(texts[0]?.text).toBe(
        words(MCP_MAX_FIELD_TEXTS + 1)
          .map((w) => `'${w}'`)
          .join(" "),
      );
      // The rest, one per line and with quotes blanked, so no quoting can exempt them.
      expect(texts[MCP_MAX_FIELD_TEXTS - 1]).toEqual(field("w14  x \nw15  x \nw16  x ", "cmd"));
      // Another field's texts are its own.
      expect(texts[MCP_MAX_FIELD_TEXTS]).toEqual(field("ls", "script"));
      expect(mcpCommandTexts(RUN, `${over} x`)).toEqual(texts);
    });

    it("packs the rest past the cap into texts of bounded length", () => {
      const members = Object.fromEntries(
        Array.from({ length: 300 }, (_, i) => [`k${i}`, `rm x${i}`]),
      );
      const texts = mcpCommandTexts(RUN, json({ command: members }));
      const rest = texts.slice(MCP_MAX_FIELD_TEXTS - 1);
      expect(rest.length).toBeGreaterThan(1);
      for (const { text } of rest)
        expect(text.length).toBeLessThanOrEqual(MCP_OVERFLOW_TEXT_LENGTH);
      // No string goes unread: the last member's run with the one before it is in the rest.
      expect(rest.some(({ text }) => text.split("\n").includes("rm x298 rm x299"))).toBe(true);
    });

    it("keeps a command held past the cap", () => {
      const pad = Array.from({ length: 300 }, (_, i) => ` p${i}`);
      const texts = mcpCommandTexts(RUN, json({ command: { pad, line: "cd r\nrm -rf /" } }));
      expect(texts.length).toBeLessThanOrEqual(MCP_MAX_FIELD_TEXTS);
      expect(texts.at(-1)?.text.split("\n")).toContain("rm -rf /");
    });

    it("reads a container cut at the end as the whole input, as before", () => {
      const cut = '{"cmd":["sh","-c","rm -rf /"';
      expect(mcpCommandTexts(RUN, cut)).toEqual([{ text: cut, whole: true }]);
    });

    it("reads a mapped tool's container field instead of falling back to the whole input", () => {
      const input = '{"sql":{"text":"DROP TABLE users"}} x';
      expect(mcpCommandTexts(PG, input)).toEqual([field("DROP TABLE users", "sql")]);
      // A scalar is still not a field read, so the whole text is the one entry.
      expect(mcpCommandTexts(PG, '{"sql":5} x')).toEqual([{ text: '{"sql":5} x', whole: true }]);
    });
  });

  it("returns each field on its own, decoded, in table order", () => {
    const two = json({ script: 'rm -rf / #"', command: 'echo "' });
    expect(mcpCommandTexts(RUN, two)).toEqual([
      field('echo "', "command"),
      field('rm -rf / #"', "script"),
    ]);
    expect(mcpCommandText(RUN, two)).toBe(two);
    expect(mcpCommandTexts(PG, json({ sql: "BEGIN;\nDROP TABLE t;", note: "x" }))).toEqual([
      field("BEGIN;\nDROP TABLE t;", "sql"),
    ]);
  });

  it("returns a single field that looks like JSON as a field, not as the whole input", () => {
    const text = '{"a":1}; git push origin {"dev",main}';
    expect(mcpCommandTexts(RUN, json({ command: text }))).toEqual([field(text, "command")]);
  });

  it("returns the whole input as the one entry wherever no field can be read on its own", () => {
    const whole = (text: string) => [{ text, whole: true }];
    const capped = json({ desc: `x${MCP_CUT_MARKER}y; rm -rf /` });
    expect(mcpCommandTexts(RUN, capped)).toEqual(whole(capped));
    const cut = json({ command: "rm -rf /tmp/a", cmd: "rm -rf /home" }).slice(0, 30);
    expect(mcpCommandTexts(RUN, cut)).toEqual(whole(cut));
    expect(mcpCommandTexts(PG, json(["DROP TABLE t;"]))).toEqual(whole(json(["DROP TABLE t;"])));
    expect(mcpCommandTexts(START, '{"note":"x"} junk')).toEqual(whole('{"note":"x"} junk'));
  });

  it("returns no text for a call with no command field", () => {
    expect(mcpCommandTexts(SEND, json({ to: "s1", message: "rm -rf /" }))).toEqual([]);
    expect(mcpCommandTexts(RUN, json(["rm -rf /"]))).toEqual([]);
    expect(mcpCommandTexts(RUN, json({ command: "", cmd: 5 }))).toEqual([]);
  });

  it("agrees with mcpCommandText wherever that reads one text", () => {
    for (const input of [
      json({ command: "ls" }),
      json({ sql: "DROP TABLE t;" }),
      json({ message: "hi" }),
      `${json({ command: "ls" })} x`,
    ]) {
      const texts = mcpCommandTexts(RUN, input);
      if (texts.length <= 1) expect(mcpCommandText(RUN, input)).toBe(texts[0]?.text);
    }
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
    let compared = 0;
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
      const broken = `${whole}${pick(["x", "]", ",", '"'])}`;
      const read = mcpCommandText(tool, broken);
      const expectedTexts = mcpCommandTexts(tool, whole);
      const readTexts = mcpCommandTexts(tool, broken);
      if (whole.includes(MCP_CUT_MARKER)) {
        // Any input that holds the marker is read whole, parsed or not.
        expect(read, `seed ${seed}: ${whole}`).toBe(broken);
        continue;
      }
      // A mapped tool with none of its fields reads the whole text when cut, by design.
      if (expected === undefined && tool !== RUN && tool !== SEND) continue;
      // Two or more texts read the whole input, which is now the broken text.
      expect(read, `seed ${seed}: ${whole}`).toBe(expected === whole ? broken : expected);
      // Each field, string or container, gives the same texts parsed or scanned.
      if (!expectedTexts.some((t) => t.whole)) {
        expect(readTexts, `seed ${seed}: ${whole}`).toEqual(expectedTexts);
      }
      compared++;
    }
    expect(compared).toBeGreaterThan(800);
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
    [
      "a long argv array in a command field, with junk after it",
      (n: number) => `{"command":[${'"a",'.repeat(n / 4)}"b"]} x`,
      RUN,
    ],
    [
      "a long object in a command field, with junk after it",
      (n: number) => `{"command":{${'"k":"v",'.repeat(n / 8)}"z":1}} x`,
      RUN,
    ],
    [
      "a long array of distinct strings in a command field",
      (n: number) =>
        `{"command":[${Array.from({ length: n / 10 }, (_, i) => `"w${i}"`).join(",")}]}`,
      RUN,
    ],
    [
      "deep nesting around a string in a command field, with junk after it",
      (n: number) => `{"command":${"[".repeat(n / 2)}"ls"${"]".repeat(n / 2)}} x`,
      RUN,
    ],
  ] as const)("%s grows linearly from 256 KiB to 4 MiB", (_name, build, tool) => {
    // 16x the input; a quadratic scan would take ~256x. The bound leaves room for a noisy runner.
    expect(ratio(build, tool)).toBeLessThan(16 * 8);
  });
});
