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
 * file — whose whole import graph is `./packs.js`, `./exemptions.js`, `./fixtures.js`,
 * `./mcp.js` and `./owasp.js` (all five plain data) plus a TYPE-only
 * reference to `./schema.js`, which esbuild erases. Everyone else keeps using the
 * root and gets the schema with it.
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

import { inMessage } from "./fixtures.js";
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

/**
 * Whether a condition reads text on the `command` channel of an MCP call: it has a detail
 * matcher, its channel is `command` (stated, or by default because its label does not start
 * with `mcp__`), and its label can admit an MCP tool.
 */
function readsMcpCommand(condition: MatchCondition): boolean {
  if (condition.detail_contains === undefined && condition.detail_matches === undefined) {
    return false;
  }
  const label = condition.label;
  return channelOf(condition) === "command" && (label === undefined || label.includes("mcp__"));
}

/** A condition's channel: its own, else `content` when its label starts with `mcp__`. */
function channelOf(condition: MatchCondition): "command" | "content" {
  return (
    condition.channel ??
    (condition.label?.toLowerCase().startsWith("mcp__") ? "content" : "command")
  );
}

/**
 * A guardrail with one more `allow` fixture per command `block` fixture: the same text as the
 * body of a message ({@link inMessage}). A command guardrail reads only the fields of an MCP
 * call that execute, so a message that quotes the command it would block must not match.
 * Generated here, once, rather than written into each guardrail, so every command guardrail
 * proves it and a new one cannot leave it out. A guardrail with a condition on the `content`
 * channel is left as written: there the message is meant to match.
 */
function withMessageFixtures(rule: Rule): Rule {
  const positives = [...(rule.match.any_of ?? []), ...(rule.match.all_of ?? [])];
  const readsContent = positives.some(
    (c) =>
      (c.detail_contains !== undefined || c.detail_matches !== undefined) &&
      channelOf(c) === "content",
  );
  if (!positives.some(readsMcpCommand) || readsContent) {
    return rule;
  }
  const messages = [
    ...new Set(rule.fixtures.block.flatMap((f) => ("command" in f ? [f.command] : []))),
  ].map(inMessage);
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
 * The whole catalog, in pack order.
 *
 * Built from `PACKS` rather than by concatenating the imports, so the order is
 * the declared one and a pack cannot be omitted by a missed line.
 */
export const RULES: readonly Rule[] = PACKS.flatMap((pack) => RULES_BY_PACK[pack]);

/** Look up one guardrail by id. `undefined` when nothing matches. */
export function getRule(id: string): Rule | undefined {
  return RULES.find((rule) => rule.id === id);
}

/** Every guardrail in one pack, in authored order. */
export function rulesForPack(pack: Pack): readonly Rule[] {
  return RULES_BY_PACK[pack];
}
