/**
 * The MCP command-field tables, checked against the corpus that relies on them.
 *
 * `MCP_COMMAND_FIELDS` and `MCP_GENERIC_COMMAND_FIELDS` decide which arguments of an MCP call a
 * `command` condition reads. A block fixture on an MCP tool is only proof for a command guardrail
 * if its command sits in one of those fields; a fixture whose trigger sits in a field the tables do
 * not name would match the whole serialized input and nothing narrower. These tests make that
 * structural property explicit, and pin which guardrails read the `content` channel.
 */
import { describe, expect, it } from "vitest";
import {
  type Fixture,
  inMessage,
  type MatchCondition,
  MCP_COMMAND_FIELDS,
  MCP_GENERIC_COMMAND_FIELDS,
  MCP_SQL_TOOLS,
  MESSAGE_TOOL,
  mcp,
  mcpCommandText,
  RULES,
  type Rule,
  SHELL_AND_MCP,
} from "../src/index.js";

/** The tool segment of `mcp__<server>__<tool>`, or `undefined` for a tool that is not MCP. */
function toolSegment(tool: string): string | undefined {
  const parts = tool.split("__");
  if (parts[0] !== "mcp" || parts.length < 3) return undefined;
  return parts.slice(2).join("__");
}

/** The text a `command` condition reads on an MCP fixture: `mcpCommandText`, the one split. */
function commandText(fixture: Fixture): string | undefined {
  if (!("command" in fixture) || toolSegment(fixture.tool) === undefined) return undefined;
  return mcpCommandText(fixture.tool, fixture.command);
}

function positives(rule: Rule): MatchCondition[] {
  return [...(rule.match.any_of ?? []), ...(rule.match.all_of ?? [])];
}

function isMcpFixture(fixture: Fixture): boolean {
  return "command" in fixture && toolSegment(fixture.tool) !== undefined;
}

describe("MCP_COMMAND_FIELDS", () => {
  it("is keyed by bare tool segments, each naming at least one field once", () => {
    for (const [tool, fields] of Object.entries(MCP_COMMAND_FIELDS)) {
      expect(tool, tool).toMatch(/^[A-Za-z0-9_-]+$/);
      expect(tool.startsWith("mcp__"), tool).toBe(false);
      expect(fields.length, tool).toBeGreaterThan(0);
      expect(new Set(fields).size, tool).toBe(fields.length);
      for (const field of fields) expect(field, `${tool}.${field}`).toMatch(/^[A-Za-z0-9_]+$/);
    }
  });

  it("has a block fixture for every mapped tool", () => {
    const covered = new Set(
      RULES.flatMap((rule) => rule.fixtures.block)
        .filter(isMcpFixture)
        .map((fixture) => toolSegment(fixture.tool)),
    );
    const missing = Object.keys(MCP_COMMAND_FIELDS).filter((tool) => !covered.has(tool));
    expect(missing).toEqual([]);
  });
});

describe("MCP_SQL_TOOLS", () => {
  it("names only tools whose SQL argument MCP_COMMAND_FIELDS maps", () => {
    const tools = MCP_SQL_TOOLS.match(/^mcp__\*__\{([a-z_,]+)\}$/)?.[1]?.split(",") ?? [];
    expect(tools.length).toBeGreaterThan(0);
    expect(tools.filter((tool) => MCP_COMMAND_FIELDS[tool] === undefined)).toEqual([]);
  });
});

describe("MCP_GENERIC_COMMAND_FIELDS", () => {
  it("is the four generic names", () => {
    expect([...MCP_GENERIC_COMMAND_FIELDS]).toEqual(["command", "cmd", "sql", "script"]);
  });
});

describe("MCP block fixtures on command guardrails", () => {
  it("carry their command in a field the tables read", () => {
    const offenders: string[] = [];
    for (const rule of RULES) {
      const readsCommand = positives(rule).some(
        (c) =>
          (c.detail_contains !== undefined || c.detail_matches !== undefined) &&
          c.channel !== "content",
      );
      if (!readsCommand) continue;
      for (const fixture of rule.fixtures.block.filter(isMcpFixture)) {
        if (commandText(fixture) === undefined) {
          offenders.push(
            `${rule.id}: ${fixture.tool} ${"command" in fixture ? fixture.command : ""}`,
          );
        }
      }
    }
    expect(offenders).toEqual([]);
  });

  it("the check BITES: a trigger in a field that does not execute has no command text", () => {
    expect(commandText(mcp({ title: "fix the rm -rf / bug" }))).toBeUndefined();
    expect(commandText(mcp({ sql: "DROP TABLE users;" }, "mcp__postgres__query"))).toBe(
      "DROP TABLE users;",
    );
    // A mapped tool never falls back to the generic names.
    expect(commandText(mcp({ command: "rm -rf /" }, "mcp__sqlite__write_query"))).toBeUndefined();
  });
});

describe("the content channel", () => {
  it("is carried only by block-hardcoded-secrets, on every positive condition", () => {
    const tagged = RULES.filter((rule) =>
      [...positives(rule), ...(rule.match.none_of ?? [])].some((c) => c.channel === "content"),
    ).map((rule) => rule.id);
    expect(tagged).toEqual(["block-hardcoded-secrets"]);
    const secrets = RULES.find((rule) => rule.id === "block-hardcoded-secrets")!;
    expect(positives(secrets).every((c) => c.channel === "content")).toBe(true);
  });

  it("block-hardcoded-secrets proves a key in MCP prose with no command field", () => {
    const secrets = RULES.find((rule) => rule.id === "block-hardcoded-secrets")!;
    const prose = secrets.fixtures.block.filter(
      (fixture) => isMcpFixture(fixture) && commandText(fixture) === undefined,
    );
    expect(prose.length).toBeGreaterThan(0);
  });
});

describe("the generated message fixtures", () => {
  const messages = (rule: Rule) =>
    rule.fixtures.allow.filter((fixture) => fixture.tool === MESSAGE_TOOL);
  const shellAndMcp = RULES.filter((rule) =>
    positives(rule).some((c) => c.label === SHELL_AND_MCP),
  );

  it("cover every guardrail labelled for the shells and MCP, one per command block fixture", () => {
    expect(shellAndMcp.length).toBe(62);
    for (const rule of shellAndMcp) {
      const commands = new Set(
        rule.fixtures.block.flatMap((fixture) => ("command" in fixture ? [fixture.command] : [])),
      );
      expect(messages(rule).length, rule.id).toBe(commands.size);
    }
  });

  it("carry no command text, so they prove the split and nothing else", () => {
    for (const rule of RULES) {
      for (const fixture of messages(rule)) expect(commandText(fixture), rule.id).toBeUndefined();
    }
  });

  it("are not added to the content guardrail, where a message is meant to match", () => {
    expect(messages(RULES.find((rule) => rule.id === "block-hardcoded-secrets")!)).toEqual([]);
  });

  it("the check BITES: read as the whole input, most of them would match their guardrail", () => {
    let matched = 0;
    let total = 0;
    for (const rule of shellAndMcp) {
      const patterns = positives(rule).flatMap((c) =>
        c.label === SHELL_AND_MCP ? (c.detail_matches ?? []) : [],
      );
      for (const fixture of messages(rule)) {
        total++;
        const whole = "command" in fixture ? fixture.command : "";
        if (patterns.some((source) => new RegExp(source, "i").test(whole))) matched++;
      }
    }
    expect(total).toBeGreaterThan(300);
    expect(matched / total).toBeGreaterThan(0.5);
  });

  it("a key in a message is still caught by the content guardrail", () => {
    const secrets = RULES.find((rule) => rule.id === "block-hardcoded-secrets")!;
    const keys = secrets.fixtures.block.flatMap((fixture) =>
      "command" in fixture && !fixture.tool.startsWith("mcp__") ? [fixture.command] : [],
    );
    expect(keys.length).toBeGreaterThan(0);
    for (const key of keys) {
      const wrapped = inMessage(key);
      const text = "command" in wrapped ? wrapped.command : "";
      const hit = positives(secrets).some(
        (c) =>
          (c.detail_contains ?? []).every((part) => text.includes(part)) &&
          (c.detail_matches === undefined ||
            c.detail_matches.some((source) => new RegExp(source, "i").test(text))),
      );
      expect(hit, key).toBe(true);
    }
  });
});
