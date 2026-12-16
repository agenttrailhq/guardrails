// cspell:words nocase
/**
 * Every guardrail's own fixtures, run through its `match`.
 *
 * A block fixture must match and an allow fixture must not. Without this a pattern that matches
 * nothing passes every other test: the schema only proves it compiles.
 *
 * The matcher below follows the engine that evaluates these guardrails (in `@agenttrail/guard`):
 * `detail_matches` is compiled with the `i` flag, `detail_contains` is case-sensitive, label and
 * file globs are picomatch with `dot` and `nocase`, an MCP call's text is its serialized input,
 * and a file path is also matched with its `.` and `..` segments resolved.
 */
import { posix } from "node:path";
import picomatch from "picomatch";
import { describe, expect, it } from "vitest";
import { type Fixture, type MatchCondition, RULES, type Rule } from "../src/index.js";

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

function conditionMatches(condition: MatchCondition, call: Call): boolean {
  if (condition.kind.toLowerCase() !== "execute_tool") return false;
  if (condition.label !== undefined && !picomatch(condition.label, GLOB)(call.tool)) return false;

  const text = call.command;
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

function ruleMatches(rule: Rule, fixture: Fixture): boolean {
  const call = toCall(fixture);
  const { any_of, all_of, none_of } = rule.match;
  const test = (condition: MatchCondition) => conditionMatches(condition, call);
  if (any_of !== undefined && !any_of.some(test)) return false;
  if (all_of !== undefined && !all_of.every(test)) return false;
  return !(none_of ?? []).some(test);
}

describe("every guardrail's fixtures, through its match", () => {
  it.each(RULES.map((rule) => [rule.id, rule] as const))("%s", (_id, rule) => {
    const missed = rule.fixtures.block.filter((fixture) => !ruleMatches(rule, fixture));
    const caught = rule.fixtures.allow.filter((fixture) => ruleMatches(rule, fixture));
    expect({ missed, caught }).toEqual({ missed: [], caught: [] });
  });
});
