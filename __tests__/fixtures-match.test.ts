// cspell:words mgmt nocase
/**
 * Every guardrail's own fixtures, run through its `match`.
 *
 * A block fixture must match and an allow fixture must not. Without this a pattern that matches
 * nothing passes every other test: the schema only proves it compiles.
 *
 * The matcher below follows the engine that evaluates these guardrails (in `@agenttrail/guard`):
 * `detail_matches` is compiled with the `i` flag, `detail_contains` is case-sensitive, label and
 * file globs are picomatch with `dot` and `nocase`, and a file path is also matched with its `.`
 * and `..` segments resolved. On an MCP call a condition on the `content` channel reads the
 * serialized input, and the guardrail is evaluated once per text `mcpCommandTexts` returns, its
 * `command` conditions reading that text: it matches the call when it matches any one text (or,
 * with no command text, once with none). A condition with no `channel` reads `content` when its
 * label starts with `mcp__`, else `command`.
 */
import { posix } from "node:path";
import picomatch from "picomatch";
import { describe, expect, it } from "vitest";
import {
  type Fixture,
  type MatchCondition,
  MCP_COMMAND_FIELDS,
  MCP_CUT_MARKER,
  MCP_GENERIC_COMMAND_FIELDS,
  mcp,
  mcpCommandTexts,
  OPT_IN_RULES,
  RULES,
  type Rule,
} from "../src/index.js";

/** Both lists: the default catalog and the opt-in guardrails. */
const ALL_RULES = [...RULES, ...OPT_IN_RULES];

const GLOB = { dot: true, nocase: true };

interface Call {
  readonly tool: string;
  readonly command: string | undefined;
  readonly paths: readonly string[];
}

/** A path as written, and resolved: forward slashes, no `.`/`..`, no Windows trailing dots. */
function pathForms(path: string): string[] {
  const slashed = path.replace(/\\/g, "/").replace(/^\/\/\?\//, "");
  const drive = /^[a-z]:/i.exec(slashed)?.[0] ?? "";
  const resolved = drive + posix.normalize(slashed.slice(drive.length));
  const trimmed = resolved
    .split("/")
    .map((segment) => segment.replace(/(?<=[^. ])[. ]+$/, ""))
    .join("/");
  return [path, slashed, resolved, trimmed];
}

function toCall(fixture: Fixture): Call {
  return "file_path" in fixture
    ? { tool: fixture.tool, command: undefined, paths: pathForms(fixture.file_path) }
    : { tool: fixture.tool, command: fixture.command, paths: [] };
}

const isMcp = (call: Call) => call.tool.toLowerCase().startsWith("mcp__");

/**
 * The text a condition's detail matchers read on `call`, by its channel: on an MCP call a
 * `command` condition reads `commandText`, one of the texts `mcpCommandTexts` returned.
 */
function channelText(
  condition: MatchCondition,
  call: Call,
  commandText: string | undefined,
): string | undefined {
  if (call.command === undefined || !isMcp(call)) return call.command;
  const channel =
    condition.channel ??
    (condition.label?.toLowerCase().startsWith("mcp__") ? "content" : "command");
  return channel === "content" ? call.command : commandText;
}

function conditionMatches(
  condition: MatchCondition,
  call: Call,
  commandText: string | undefined,
): boolean {
  if (condition.kind.toLowerCase() !== "execute_tool") return false;
  if (condition.label !== undefined && !picomatch(condition.label, GLOB)(call.tool)) return false;

  const text = channelText(condition, call, commandText);
  if (condition.detail_contains !== undefined) {
    if (text === undefined || !condition.detail_contains.every((part) => text.includes(part))) {
      return false;
    }
  }
  if (condition.detail_matches !== undefined) {
    if (
      text === undefined ||
      !condition.detail_matches.some((source) => new RegExp(source, "i").test(text))
    ) {
      return false;
    }
  }
  if (condition.file_glob !== undefined) {
    const isMatch = picomatch(condition.file_glob, GLOB);
    if (!call.paths.some((path) => isMatch(path))) return false;
  }
  return true;
}

/** The guardrail against one command text: every condition, the exemptions included, reads it. */
function ruleMatchesText(rule: Rule, call: Call, commandText: string | undefined): boolean {
  const { any_of, all_of, none_of } = rule.match;
  const test = (condition: MatchCondition) => conditionMatches(condition, call, commandText);
  if (any_of !== undefined && !any_of.some(test)) return false;
  if (all_of !== undefined && !all_of.every(test)) return false;
  return !(none_of ?? []).some(test);
}

/**
 * Once per rule per text, never once per condition: an exemption that matches one field must
 * not exempt a command in another.
 */
function ruleMatches(rule: Rule, fixture: Fixture): boolean {
  const call = toCall(fixture);
  if (call.command === undefined || !isMcp(call)) return ruleMatchesText(rule, call, call.command);
  const texts = mcpCommandTexts(call.tool, call.command);
  if (texts.length === 0) return ruleMatchesText(rule, call, undefined);
  return texts.some(({ text }) => ruleMatchesText(rule, call, text));
}

describe("every guardrail's fixtures, through its match", () => {
  it.each(ALL_RULES.map((rule) => [rule.id, rule] as const))("%s", (_id, rule) => {
    const missed = rule.fixtures.block.filter((fixture) => !ruleMatches(rule, fixture));
    const caught = rule.fixtures.allow.filter((fixture) => ruleMatches(rule, fixture));
    expect({ missed, caught }).toEqual({ missed: [], caught: [] });
  });
});

describe("ac.mcp-agent-session", () => {
  const rule = OPT_IN_RULES.find((r) => r.id === "ac.mcp-agent-session") as Rule;
  const HELD = [
    "mcp__ccd_session__start_session",
    "mcp__ccd_session__hand_off_to_session",
    "mcp__ccd_session_mgmt__send_message",
  ];
  const HARMLESS = [{}, { message: "The tests pass" }, { prompt: "Summarize the failing tests" }];
  const QUOTING = { body: 'Do not run claude -p "fix it"', prompt: "claude -p x" };

  it("asks for approval", () => {
    expect(rule.defaultAction).toBe("require_approval");
  });

  it("names exactly the three tools it holds", () => {
    expect(rule.match).toEqual({
      any_of: HELD.map((label) => ({ kind: "execute_tool", label })),
    });
  });

  it.each(HELD)("holds every call to %s, whatever its input", (tool) => {
    for (const input of [...HARMLESS, QUOTING]) {
      expect(ruleMatches(rule, mcp(input, tool)), JSON.stringify(input)).toBe(true);
    }
  });

  it.each(HELD)("does not hold a name close to %s", (tool) => {
    const [, server, name] = tool.split("__") as [string, string, string];
    const near = [
      `${tool}s`,
      `${tool}__x`,
      `x${tool}`,
      `mcp__${server}2__${name}`,
      `mcp__x_${server}__${name}`,
      `mcp__${server}__x_${name}`,
      `mcp__cursor__${name}`,
      name,
    ];
    expect(near.filter((other) => ruleMatches(rule, mcp(QUOTING, other)))).toEqual([]);
  });

  it.each([
    "mcp__linear__create_comment",
    "mcp__linear__create_issue",
    "mcp__ccd_turn__update_plan",
    "mcp__ccd_session__move_to_cloud",
    "mcp__ccd_session_mgmt__list_sessions",
    "mcp__chat__send_message",
  ])("does not hold %s, whose input quotes an agent command", (tool) => {
    expect(ruleMatches(rule, mcp(QUOTING, tool))).toBe(false);
  });

  it("is off by default: no guardrail in RULES holds these calls", () => {
    const calls = [
      ...rule.fixtures.block,
      ...HELD.flatMap((tool) => [...HARMLESS, QUOTING].map((input) => mcp(input, tool))),
    ];
    const held = RULES.filter((r) => calls.some((call) => ruleMatches(r, call))).map((r) => r.id);
    expect(held).toEqual([]);
  });
});

/** Every field name any MCP tool reads as command text. */
const COMMAND_FIELD_NAMES = new Set([
  ...MCP_GENERIC_COMMAND_FIELDS,
  ...Object.values(MCP_COMMAND_FIELDS).flat(),
]);

/** Ways to hold a command string in an array or object instead of a string. */
const HOLDERS: readonly (readonly [string, (text: string) => unknown])[] = [
  ["an object", (text) => ({ line: text })],
  ["a mixed array", (text) => [text, 0]],
  ["a nested array", (text) => [[text]]],
];

/**
 * Each MCP block fixture that parses as an object, with every string command field moved into
 * an array or object, parsed and with text after the object (scanned). The strings such a value
 * holds are each read on their own, so every guardrail still blocks it, and an allowed command
 * held the same way is still allowed.
 */
function heldVariants(
  fixture: Fixture,
): { name: string; fixture: { tool: string; command: string } }[] {
  if (!("command" in fixture) || !isMcp(toCall(fixture))) return [];
  if (fixture.command.includes(MCP_CUT_MARKER)) return [];
  let input: unknown;
  try {
    input = JSON.parse(fixture.command);
  } catch {
    return [];
  }
  if (input === null || typeof input !== "object" || Array.isArray(input)) return [];
  const record = input as Record<string, unknown>;
  const keys = Object.keys(record).filter(
    (key) => COMMAND_FIELD_NAMES.has(key) && typeof record[key] === "string",
  );
  if (keys.length === 0) return [];
  return HOLDERS.flatMap(([holder, hold]) => {
    const moved = JSON.stringify(
      Object.fromEntries(
        Object.entries(record).map(([k, v]) => [k, keys.includes(k) ? hold(v as string) : v]),
      ),
    );
    return [
      { name: holder, fixture: { tool: fixture.tool, command: moved } },
      { name: `${holder}, scanned`, fixture: { tool: fixture.tool, command: `${moved} x` } },
    ];
  });
}

describe("every guardrail's MCP block fixtures, with the command held in an array or object", () => {
  it.each(ALL_RULES.map((rule) => [rule.id, rule] as const))("%s", (_id, rule) => {
    const missed = rule.fixtures.block.flatMap((fixture) =>
      heldVariants(fixture)
        .filter((variant) => !ruleMatches(rule, variant.fixture))
        .map((variant) => `${variant.name}: ${variant.fixture.command}`),
    );
    expect(missed).toEqual([]);
  });

  it("covers the MCP block fixtures", () => {
    const variants = RULES.flatMap((rule) => rule.fixtures.block.flatMap(heldVariants));
    expect(variants.length).toBeGreaterThan(300);
  });
});

describe("every guardrail's MCP allow fixtures, with the command held in an array or object", () => {
  it.each(ALL_RULES.map((rule) => [rule.id, rule] as const))("%s", (_id, rule) => {
    const held = rule.fixtures.allow.flatMap((fixture) =>
      heldVariants(fixture)
        .filter((variant) => ruleMatches(rule, variant.fixture))
        .map((variant) => `${variant.name}: ${variant.fixture.command}`),
    );
    expect(held).toEqual([]);
  });

  it("covers the MCP allow fixtures", () => {
    const variants = RULES.flatMap((rule) => rule.fixtures.allow.flatMap(heldVariants));
    expect(variants.length).toBeGreaterThan(200);
  });
});

/**
 * Each simple shell block fixture (no quote, variable, glob or other shell syntax), split into
 * words and handed to an MCP tool as an argv, as a program and its args, and as a program and
 * its args beside members that would quote it as a mention in one joined line: a carrier
 * (`echo`, `grep`, `git commit -m`) and a lone `"` before, and a lone `"` after, also inside
 * one to three wrapper objects of two members. Every guardrail
 * must still block each one.
 */
function splitVariants(fixture: Fixture): { name: string; command: string }[] {
  if (!("command" in fixture) || !/^(?:Bash|PowerShell)$/.test(fixture.tool)) return [];
  if (/["'`\\$;&|<>(){}\n*?#~]/.test(fixture.command)) return [];
  const [program, ...args] = fixture.command.trim().split(/\s+/);
  if (program === undefined || args.length === 0) return [];
  const variants = [
    { name: "argv", input: { cmd: [program, ...args] } },
    { name: "program and args", input: { command: { program, args } } },
  ].flatMap(({ name, input }) => [
    { name, command: JSON.stringify(input) },
    { name: `${name}, scanned`, command: `${JSON.stringify(input)} x` },
  ]);
  for (const carrier of [["echo"], ["grep"], ["git", "commit", "-m"]]) {
    const members = Object.fromEntries(carrier.map((word, i) => [`c${i}`, word]));
    let value: unknown = { ...members, q1: '"', program, args, q2: '"' };
    for (let wrappers = 0; wrappers <= 3; wrappers++) {
      const name = `beside ${carrier.join(" ")} and quotes, in ${wrappers} wrapper objects`;
      variants.push({ name, command: JSON.stringify({ command: value }) });
      value = { [`x${wrappers}`]: value, [`z${wrappers}`]: "1" };
    }
  }
  return variants;
}

describe("every guardrail's shell block fixtures, split into an MCP argv or object", () => {
  it.each(ALL_RULES.map((rule) => [rule.id, rule] as const))("%s", (_id, rule) => {
    const missed = rule.fixtures.block
      .filter((fixture) => ruleMatches(rule, fixture))
      .flatMap((fixture) =>
        splitVariants(fixture)
          .filter(({ command }) => !ruleMatches(rule, { tool: "mcp__srv__run", command }))
          .map(({ name, command }) => `${name}: ${command}`),
      );
    expect(missed).toEqual([]);
  });

  it("covers the shell block fixtures", () => {
    const variants = RULES.flatMap((rule) => rule.fixtures.block.flatMap(splitVariants));
    expect(variants.length).toBeGreaterThan(3000);
  });
});

/**
 * Each MCP block fixture's string command field held in an object after 40 strings that need
 * quoting, so the field gives more than MCP_MAX_FIELD_TEXTS texts. Every guardrail must still
 * block each one.
 */
describe("every guardrail's MCP block fixtures, past the per-field cap", () => {
  const pad = Array.from({ length: 40 }, (_, i) => `p ${i}`);
  it.each(ALL_RULES.map((rule) => [rule.id, rule] as const))("%s", (_id, rule) => {
    const missed = rule.fixtures.block.flatMap((fixture) => {
      if (!("command" in fixture) || !isMcp(toCall(fixture))) return [];
      if (fixture.command.includes(MCP_CUT_MARKER)) return [];
      let input: unknown;
      try {
        input = JSON.parse(fixture.command);
      } catch {
        return [];
      }
      if (input === null || typeof input !== "object" || Array.isArray(input)) return [];
      const record = input as Record<string, unknown>;
      return Object.keys(record)
        .filter((key) => COMMAND_FIELD_NAMES.has(key) && typeof record[key] === "string")
        .flatMap((key) => {
          const moved = JSON.stringify({ ...record, [key]: { pad, line: record[key] } });
          return [moved, `${moved} x`]
            .filter((command) => !ruleMatches(rule, { tool: fixture.tool, command }))
            .map((command) => `${key}: ${command}`);
        });
    });
    expect(missed).toEqual([]);
  });
});
