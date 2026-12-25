// cspell:words nocase
/**
 * The MCP command-field tables, checked against the corpus that relies on them.
 *
 * `MCP_COMMAND_FIELDS` and `MCP_GENERIC_COMMAND_FIELDS` decide which arguments of an MCP call a
 * `command` condition reads. A block fixture on an MCP tool is only proof for a command guardrail
 * if its command sits in one of those fields; a fixture whose trigger sits in a field the tables do
 * not name would match the whole serialized input and nothing narrower. These tests make that
 * structural property explicit, and pin which guardrails read the `content` channel.
 */
import picomatch from "picomatch";
import { describe, expect, it } from "vitest";
import {
  type Fixture,
  inMessage,
  type MatchCondition,
  MCP_COMMAND_FIELDS,
  MCP_CUT_MARKER,
  MCP_GENERIC_COMMAND_FIELDS,
  MCP_SQL_TOOLS,
  MESSAGE_TOOL,
  mcp,
  mcpCommandText,
  OPT_IN_RULES,
  RULES,
  type Rule,
  SHELL_AND_MCP,
} from "../src/index.js";
import { labelAdmits } from "../src/labels.js";

/** Both lists: the default catalog and the opt-in guardrails. */
const ALL_RULES = [...RULES, ...OPT_IN_RULES];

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

const GLOB = { dot: true, nocase: true };

function positives(rule: Pick<Rule, "match">): MatchCondition[] {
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

/** A condition's channel, as the engine resolves it. */
const channelOf = (c: MatchCondition) =>
  c.channel ?? (c.label?.toLowerCase().startsWith("mcp__") ? "content" : "command");
const hasDetail = (c: MatchCondition) =>
  c.detail_contains !== undefined || c.detail_matches !== undefined;

/** Whether a guardrail has a positive condition that reads command text. */
const readsCommand = (rule: Pick<Rule, "match">) =>
  positives(rule).some((c) => hasDetail(c) && channelOf(c) === "command");

/** The guardrails with a condition, positive or exemption, that reads content text. */
const contentReaders = (rules: readonly Pick<Rule, "id" | "match">[]) =>
  rules
    .filter((rule) =>
      [...positives(rule), ...(rule.match.none_of ?? [])].some(
        (c) => hasDetail(c) && channelOf(c) === "content",
      ),
    )
    .map((rule) => rule.id);

describe("MCP block fixtures on command guardrails", () => {
  it("carry their command in a field the tables read", () => {
    const offenders: string[] = [];
    for (const rule of ALL_RULES) {
      if (!readsCommand(rule)) continue;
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
    // A mapped tool reads the generic names too: another server may name a tool alike.
    expect(commandText(mcp({ command: "rm -rf /" }, "mcp__sqlite__write_query"))).toBe("rm -rf /");
  });
});

const admitsMcp = (c: MatchCondition) => c.label === undefined || c.label.includes("mcp__");

describe("none_of exemptions", () => {
  it("read the same channel as the conditions they exempt, on an MCP call", () => {
    // A narrower exemption lets one field exempt another: a `grep` in a `cmd` field must not
    // exempt a key in a message the positive condition reads from the whole input.
    const offenders: string[] = [];
    for (const rule of ALL_RULES) {
      const read = new Set(
        positives(rule)
          .filter((c) => hasDetail(c) && admitsMcp(c))
          .map(channelOf),
      );
      for (const c of (rule.match.none_of ?? []).filter((c) => hasDetail(c) && admitsMcp(c))) {
        for (const channel of read) {
          if (channelOf(c) !== channel)
            offenders.push(`${rule.id}: ${channelOf(c)} exempts ${channel}`);
        }
      }
    }
    expect(offenders).toEqual([]);
  });
});

describe("none_of exemption labels", () => {
  it("admit MCP tools wherever they admit Bash and the guardrail's own conditions admit MCP", () => {
    // An exemption pinned to the shell leaves the same command held on MCP and allowed in Bash.
    const offenders: string[] = [];
    for (const rule of ALL_RULES) {
      const armsAdmitMcp = positives(rule).some(
        (c) => hasDetail(c) && channelOf(c) === "command" && labelAdmits(c.label, MESSAGE_TOOL),
      );
      if (!armsAdmitMcp) continue;
      for (const c of (rule.match.none_of ?? []).filter(hasDetail)) {
        if (labelAdmits(c.label, "Bash") && !labelAdmits(c.label, MESSAGE_TOOL)) {
          offenders.push(`${rule.id}: ${c.label}`);
        }
      }
    }
    expect(offenders).toEqual([]);
  });
});

describe("the content channel", () => {
  it("is carried only by block-hardcoded-secrets, on every condition with a detail matcher", () => {
    expect(contentReaders(ALL_RULES)).toEqual(["block-hardcoded-secrets"]);
    const secrets = RULES.find((rule) => rule.id === "block-hardcoded-secrets")!;
    const detailed = [...positives(secrets), ...(secrets.match.none_of ?? [])].filter(hasDetail);
    expect(detailed.length).toBeGreaterThan(0);
    expect(detailed.filter((c) => channelOf(c) !== "content")).toEqual([]);
  });

  it("the check BITES: an mcp__ label with no channel reads content by default", () => {
    // It has no `channel` field, so comparing that field alone would call it a command reader.
    const condition: MatchCondition = {
      kind: "execute_tool",
      label: "mcp__x__*",
      detail_contains: ["secret"],
    };
    const rule = { id: "synthetic", match: { any_of: [condition] } };
    expect(channelOf(condition)).toBe("content");
    expect(contentReaders([rule])).toEqual(["synthetic"]);
    expect(readsCommand(rule)).toBe(false);
    // An explicit channel wins over the label, and any other label defaults to command.
    expect(
      contentReaders([{ id: "c", match: { any_of: [{ ...condition, channel: "command" }] } }]),
    ).toEqual([]);
    expect(
      readsCommand({
        match: { any_of: [{ kind: "execute_tool", label: "Bash", detail_contains: ["x"] }] },
      }),
    ).toBe(true);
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
    rule.fixtures.allow.filter(
      (fixture) =>
        "command" in fixture && fixture.command.startsWith('{"to":"session-2","message":'),
    );
  /** A condition that reads command text on an MCP call. */
  const readsMcpCommand = (c: MatchCondition) =>
    hasDetail(c) &&
    channelOf(c) === "command" &&
    (c.label === undefined || c.label.includes("mcp__"));
  /** Every command guardrail that reads MCP calls, whatever its label: these get message fixtures. */
  const readsMcp = RULES.filter(
    (rule) =>
      positives(rule).some(readsMcpCommand) &&
      !positives(rule).some((c) => hasDetail(c) && channelOf(c) === "content"),
  );

  it("cover every command guardrail that reads MCP calls, one per command block fixture", () => {
    expect(readsMcp.length).toBe(69);
    expect(
      readsMcp.filter((rule) => positives(rule).some((c) => c.label === SHELL_AND_MCP)).length,
    ).toBe(63);
    expect(readsMcp.map((rule) => rule.id)).toContain("wt.protected-branch-push");
    for (const rule of readsMcp) {
      const commands = new Set(
        rule.fixtures.block.flatMap((fixture) =>
          "command" in fixture && !fixture.command.includes(MCP_CUT_MARKER)
            ? [fixture.command]
            : [],
        ),
      );
      expect(messages(rule).length, rule.id).toBe(commands.size);
    }
  });

  it("total 1,429, through the chat tool unless a guardrail reads only other MCP tools", () => {
    const all = RULES.flatMap(messages);
    expect(all.length).toBe(1429);
    const others = RULES.filter((rule) => messages(rule).some((f) => f.tool !== MESSAGE_TOOL));
    expect(others.map((rule) => rule.id)).toEqual(["dd.sql-unscoped-write"]);
    expect(messages(others[0]!).every((f) => f.tool === "mcp__chat__query")).toBe(true);
  });

  it("each pass a label that reads command text, so mcpCommandText decides them", () => {
    const offenders: string[] = [];
    for (const rule of ALL_RULES) {
      const reading = positives(rule).filter((c) => hasDetail(c) && channelOf(c) === "command");
      for (const fixture of messages(rule)) {
        const admitted = reading.some(
          (c) => c.label === undefined || picomatch(c.label, GLOB)(fixture.tool),
        );
        if (!admitted) offenders.push(`${rule.id}: ${fixture.tool}`);
      }
    }
    expect(offenders).toEqual([]);
  });

  it("pick their tool with a label match that agrees with picomatch on every label here", () => {
    const labels = new Set(
      ALL_RULES.flatMap((rule) =>
        [...positives(rule), ...(rule.match.none_of ?? [])].flatMap((c) =>
          c.label === undefined ? [] : [c.label],
        ),
      ),
    );
    const tools = [
      MESSAGE_TOOL,
      "mcp__chat__query",
      "mcp__pg__execute_sql",
      "mcp__ccd_session__start_session",
      "MCP__X__RUN_SQL",
      "Bash",
      "bash",
      "PowerShell",
      "Read",
      "Grep",
      "Edit",
      "mcp_x",
      "mcp__",
    ];
    for (const label of labels) {
      for (const tool of tools) {
        expect(labelAdmits(label, tool), `${label} ${tool}`).toBe(picomatch(label, GLOB)(tool));
      }
    }
  });

  it("carry no command text, so they prove the split and nothing else", () => {
    for (const rule of ALL_RULES) {
      for (const fixture of messages(rule)) expect(commandText(fixture), rule.id).toBeUndefined();
    }
  });

  it("are not added to the content guardrail, where a message is meant to match", () => {
    expect(messages(RULES.find((rule) => rule.id === "block-hardcoded-secrets")!)).toEqual([]);
  });

  it("the check BITES: read as the whole input, most of them would match their guardrail", () => {
    let matched = 0;
    let total = 0;
    for (const rule of readsMcp) {
      const patterns = positives(rule).flatMap((c) =>
        readsMcpCommand(c) ? (c.detail_matches ?? []) : [],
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
