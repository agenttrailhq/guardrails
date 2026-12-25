// cspell:words exfiltration
/**
 * The corpus itself — guardrails only, and **deliberately free of zod**.
 *
 * ── Why this is a separate entry point from `index.ts` ───────────────────────
 *
 * The guard bundles this catalog into its hook script, the file Claude Code
 * executes before EVERY tool call, in a fresh Node process, under a 10s ceiling.
 * That bundle must not carry a validator it never calls.
 *
 * The package ROOT cannot satisfy that: `index.ts` re-exports `./schema.js`, which
 * value-imports zod. So the guard imports `@agenttrail/guardrails/guardrails` — this
 * file — whose import graph is the guardrails in `./packs/` and `./opt-in/`, `./packs.js`,
 * `./exemptions.js`, `./fixtures.js`, `./labels.js`, `./mcp.js`, `./owasp.js` and `./stamp.js`
 * (all zod-free) plus a TYPE-only reference to `./schema.js`, which esbuild erases. Everyone
 * else keeps using the root and gets the schema with it.
 *
 * A cold import of the package root, validating every guardrail through `defineRule`,
 * takes about twice as long as an empty Node process. The subpath avoids that on
 * every tool call.
 *
 * ── Where validation runs ───────────────────────────────────────────────────
 *
 * At test time: `__tests__/corpus.test.ts` runs `parseRule()` over every guardrail and
 * fails on any invalid one, and proves that sweep bites with a deliberately
 * malformed guardrail. `defineRule` is exported for contributors authoring locally.
 *
 * So every guardrail file exports a plain object literal typed `satisfies Rule` with a
 * TYPE-only schema import. `corpus.test.ts` is what stops one from drifting.
 */

import { inMessage, MESSAGE_TOOL } from "./fixtures.js";
import { labelAdmits, labelAlternatives } from "./labels.js";
import { MCP_CUT_MARKER } from "./mcp.js";
import { rules as optIn } from "./opt-in/index.js";
import { rules as agentContext } from "./packs/agent-context/index.js";
import { rules as destructiveData } from "./packs/destructive-data/index.js";
import { rules as exfiltration } from "./packs/exfiltration/index.js";
import { rules as fileScope } from "./packs/file-scope/index.js";
import { rules as privilegeSupplyChain } from "./packs/privilege-supply-chain/index.js";
import { rules as prodInfra } from "./packs/prod-infra/index.js";
import { rules as rceSupplyChain } from "./packs/rce-supply-chain/index.js";
import { rules as safetyBypass } from "./packs/safety-bypass/index.js";
import { rules as secretExposure } from "./packs/secret-exposure/index.js";
import { rules as testIntegrity } from "./packs/test-integrity/index.js";
import { rules as workingTree } from "./packs/working-tree/index.js";
import { PACKS, type Pack } from "./packs.js";
import type { MatchCondition, Rule } from "./schema.js";

export * from "./exemptions.js";
export * from "./fixtures.js";
/** Which MCP tool arguments execute. Plain data, so this entry stays zod-free. */
export * from "./mcp.js";
/** The OWASP id lists a guardrail's `owasp` field cites. Plain data, so this entry stays zod-free. */
export * from "./owasp.js";
export * from "./packs.js";
/**
 * The guardrail TYPES, re-exported so a consumer of this subpath does not have to
 * reach for the package root (and its validator) just to name a `Rule`.
 *
 * `export type` is fully erased at build time — `dist/guardrails.js` carries no zod,
 * which `guard/src/__tests__/built-artifact.test.ts` asserts against the bytes.
 */
export type {
  Action,
  Fixture,
  FixtureInput,
  Fixtures,
  Match,
  MatchCondition,
  Rule,
  RuleInput,
  Severity,
} from "./schema.js";
/**
 * The corpus stamp — its version and publication date.
 *
 * It belongs on THIS entry rather than only on the root because it describes the
 * corpus, and because `stamp.ts` is two string constants with no imports: a
 * consumer that must stay zod-free can ask how old its guardrails are without reaching
 * for the validator. The root re-exports it too, via `export * from "./rules.js"`.
 */
export * from "./stamp.js";

/** A condition's channel: its own, else `content` when its label starts with `mcp__`. */
function channelOf(condition: MatchCondition): "command" | "content" {
  return (
    condition.channel ??
    (condition.label?.toLowerCase().startsWith("mcp__") ? "content" : "command")
  );
}

/** Whether a condition has a detail matcher and reads the `command` channel. */
const readsCommand = (condition: MatchCondition): boolean =>
  (condition.detail_contains !== undefined || condition.detail_matches !== undefined) &&
  channelOf(condition) === "command";

/**
 * The MCP tool a guardrail's message fixtures are sent through: {@link MESSAGE_TOOL} when a
 * condition that reads MCP command text admits it, else the first tool such a condition's label
 * names, its `*` filled in. `undefined` when no condition reads MCP command text. Each message
 * fixture's tool passes a label that reads command text, so the fixture is decided by
 * `mcpCommandTexts` and not by the label alone.
 */
function messageTool(conditions: readonly MatchCondition[]): string | undefined {
  const reading = conditions.filter(readsCommand);
  if (reading.some((c) => labelAdmits(c.label, MESSAGE_TOOL))) return MESSAGE_TOOL;
  for (const condition of reading) {
    for (const alternative of labelAlternatives(condition.label ?? "")) {
      if (!alternative.toLowerCase().startsWith("mcp__")) continue;
      const tool = alternative.replaceAll("*", "chat");
      if (labelAdmits(condition.label, tool)) return tool;
    }
  }
  return undefined;
}

/**
 * A guardrail with one more `allow` fixture per command `block` fixture: the same text as the
 * body of a message ({@link inMessage}). A command guardrail reads only the fields of an MCP
 * call that execute, so a message that quotes the command it would block must not match.
 * Generated here, once, rather than written into each guardrail, so every command guardrail
 * proves it and a new one cannot leave it out. A guardrail with a condition on the `content`
 * channel is left as written: there the message is meant to match. So is a block fixture that
 * holds {@link MCP_CUT_MARKER}: any input that carries it is read whole.
 */
function withMessageFixtures(rule: Rule): Rule {
  const positives = [...(rule.match.any_of ?? []), ...(rule.match.all_of ?? [])];
  const readsContent = positives.some(
    (c) =>
      (c.detail_contains !== undefined || c.detail_matches !== undefined) &&
      channelOf(c) === "content",
  );
  const tool = messageTool(positives);
  if (tool === undefined || readsContent) return rule;
  const messages = [
    ...new Set(
      rule.fixtures.block.flatMap((f) =>
        // A capped input is read whole by design, so quoting one in a message proves nothing.
        "command" in f && !f.command.includes(MCP_CUT_MARKER) ? [f.command] : [],
      ),
    ),
  ].map((command) => inMessage(command, tool));
  return { ...rule, fixtures: { ...rule.fixtures, allow: [...rule.fixtures.allow, ...messages] } };
}

const withMessages = (rules: readonly Rule[]): readonly Rule[] => rules.map(withMessageFixtures);

/**
 * Every pack's guardrails, keyed by pack id, each command guardrail with its generated
 * message fixtures ({@link withMessageFixtures}).
 *
 * `Record<Pack, …>` is doing real work: adding a pack to `PACKS` without wiring
 * its guardrails here is a compile error, not a pack that silently ships empty.
 */
export const RULES_BY_PACK: Record<Pack, readonly Rule[]> = {
  "working-tree": withMessages(workingTree),
  "destructive-data": withMessages(destructiveData),
  exfiltration: withMessages(exfiltration),
  "prod-infra": withMessages(prodInfra),
  "secret-exposure": withMessages(secretExposure),
  "rce-supply-chain": withMessages(rceSupplyChain),
  "safety-bypass": withMessages(safetyBypass),
  "privilege-supply-chain": withMessages(privilegeSupplyChain),
  "file-scope": withMessages(fileScope),
  "agent-context": withMessages(agentContext),
  "test-integrity": withMessages(testIntegrity),
};

/**
 * Every guardrail that is on by default, in pack order. The opt-in ones are in {@link OPT_IN_RULES}.
 *
 * Built from `PACKS` rather than by concatenating the imports, so the order is
 * the declared one and a pack cannot be omitted by a missed line.
 */
export const RULES: readonly Rule[] = PACKS.flatMap((pack) => RULES_BY_PACK[pack]);

/**
 * Guardrails that are off unless a consumer turns them on. None is in {@link RULES}, in a pack's
 * list, or found by {@link getRule}, so a consumer that reads only those never applies one. Ids are
 * unique across both lists.
 */
export const OPT_IN_RULES: readonly Rule[] = withMessages(optIn);

/** Look up one guardrail in {@link RULES} by id. `undefined` when nothing matches. */
export function getRule(id: string): Rule | undefined {
  return RULES.find((rule) => rule.id === id);
}

/** Every guardrail in one pack, in authored order. Opt-in guardrails are not included. */
export function rulesForPack(pack: Pack): readonly Rule[] {
  return RULES_BY_PACK[pack];
}
