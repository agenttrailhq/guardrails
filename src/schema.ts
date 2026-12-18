/**
 * The guardrail format — self-contained, and deliberately so.
 *
 * This file defines the guardrail format and imports nothing but zod and the OWASP id list
 * (`./owasp.ts`, plain data), so the package builds on its own. The condition and match
 * shapes mirror the evaluator's rather than importing them; a change to either has to be
 * made in both places.
 *
 * A guardrail carries `defaultAction` (what the guard does when it matches) and no
 * `version`; the package version is the corpus version.
 */

import { z } from "zod";
import { isOwaspId, type OwaspId, owaspIndex } from "./owasp.js";

// ── Severity ────────────────────────────────────────────────────────────────

/**
 * The five severities, in order, most→least severe.
 *
 * `info` earns its place: seven of the eleven packs default to `ask`/`warn`, and a
 * warn-only guardrail labelled `low` overstates itself.
 *
 * Severity says how serious a match is. This package maps it to nothing else,
 * including cost: the guard prints no currency.
 */
export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

/** How dangerous the thing a guardrail catches is. An authoring signal, not a price. */
export const SeveritySchema = z.enum(SEVERITIES);

// ── Actions ─────────────────────────────────────────────────────────────────

/**
 * What the guard does when a guardrail matches.
 *
 * The guard maps these onto Claude Code's `PreToolUse` verdicts:
 * `block` → deny, `require_approval` → ask, `warn` → allow-but-recorded.
 */
export const ACTIONS = ["block", "require_approval", "warn"] as const;

/** The action a guardrail takes by default, before any user override. */
export const ActionSchema = z.enum(ACTIONS);

// ── detail_matches: regex limits, mirrored from the engine ───────────────────

/**
 * Longest accepted `detail_matches` pattern. Long enough for any real guardrail; raised
 * from 200 to fit the compound-command quoted-mention exemption, whose longest arm
 * (a carrier wrapped in a bounded chain of read-only surrounding segments) is ~300.
 * Kept in lockstep with the engine's own copy of this limit.
 */
export const DETAIL_MATCHES_MAX_PATTERN_LENGTH = 320;

/** Most `detail_matches` patterns allowed on one condition (they are ORed). */
export const DETAIL_MATCHES_MAX_PATTERNS = 10;

/**
 * Reject a regex that can backtrack catastrophically, at PARSE time.
 *
 * Node has no regex timeout, so the only real bounds are a non-backtracking
 * engine (RE2 — a runtime dependency deliberately not taken) or a syntactic
 * restriction. This is the syntactic one: it rejects **star height >= 2**, an
 * unbounded quantifier applied to a group that itself contains an unbounded
 * quantifier — `(a+)+`, `(a*)*`, `(\s+x?)+` — the shape behind essentially every
 * practical ReDoS.
 *
 * The guard's hook has a 10s Claude Code timeout, no internal watchdog, and it
 * **fails open**: a pattern that backtracks does not merely make enforcement slow,
 * it lets the action through. A slow guardrail in the guard is a disabled guardrail.
 *
 * HONEST LIMIT: this is a bound, not a proof. Star height 1 can still be
 * quadratic (`(a|a)*`), which is slow but not exponential, and is acceptable
 * against the length cap above. A hard guarantee needs RE2.
 *
 * @param source - The regex body (no delimiters, no flags).
 * @returns `true` when the pattern nests unbounded quantifiers.
 */
export function hasNestedUnboundedQuantifier(source: string): boolean {
  /** Is `source[i]` an unbounded quantifier (`*`, `+`, or `{n,}`)? */
  const unboundedQuantifierAt = (s: string, i: number): boolean => {
    const ch = s[i];
    if (ch === "*" || ch === "+") return true;
    if (ch !== "{") return false;
    const close = s.indexOf("}", i);
    // `{n,}` is unbounded; `{n}` and `{n,m}` are not.
    return close !== -1 && /^\{\d*,\}$/.test(s.slice(i, close + 1));
  };

  /** Does `body` contain an unbounded quantifier outside a character class? */
  const containsUnbounded = (body: string): boolean => {
    let inClass = false;
    for (let i = 0; i < body.length; i++) {
      const ch = body[i];
      if (ch === "\\") {
        i++;
        continue;
      }
      if (inClass) {
        if (ch === "]") inClass = false;
        continue;
      }
      if (ch === "[") {
        inClass = true;
        continue;
      }
      if (unboundedQuantifierAt(body, i)) return true;
    }
    return false;
  };

  const groupStarts: number[] = [];
  let inClass = false;
  for (let i = 0; i < source.length; i++) {
    const ch = source[i];
    if (ch === "\\") {
      i++; // skip the escaped char — `\(` is a literal, not a group
      continue;
    }
    if (inClass) {
      if (ch === "]") inClass = false;
      continue;
    }
    if (ch === "[") {
      inClass = true;
      continue;
    }
    if (ch === "(") {
      groupStarts.push(i);
      continue;
    }
    if (ch === ")") {
      const start = groupStarts.pop();
      if (start === undefined) continue; // unbalanced — the RegExp compile catches it
      // Quantified group? Then its body must not itself repeat unboundedly.
      if (unboundedQuantifierAt(source, i + 1) && containsUnbounded(source.slice(start + 1, i))) {
        return true;
      }
    }
  }
  return false;
}

/**
 * One `detail_matches` pattern: compilable, length-capped, and free of nested
 * unbounded quantifiers. The engine compiles these with `i` and never `g`/`y` —
 * a global regex carries `lastIndex` between calls and would intermittently miss.
 */
const DetailMatchPatternSchema = z
  .string()
  .min(1)
  .max(DETAIL_MATCHES_MAX_PATTERN_LENGTH)
  .superRefine((pattern, ctx) => {
    try {
      new RegExp(pattern, "i");
    } catch (error) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: `detail_matches: not a valid regular expression (${
          error instanceof Error ? error.message : "unknown error"
        })`,
      });
      return;
    }
    if (hasNestedUnboundedQuantifier(pattern)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message:
          "detail_matches: nested unbounded quantifier (e.g. `(a+)+`) can backtrack catastrophically; rewrite without repeating a repeating group",
      });
    }
  });

// ── Channels ────────────────────────────────────────────────────────────────

/**
 * Which text a condition's `detail_contains` / `detail_matches` read.
 *
 * - `command`: the text a tool call runs. For `Bash` and `PowerShell` that is the command;
 *   for an MCP call it is only the argument fields that execute (a terminal server's
 *   `command`, a database server's `sql`), never free text such as a ticket description.
 * - `content`: the call's whole input text. For an MCP call that is its serialized input;
 *   for every other tool it is the same text `command` reads. For guardrails whose signal is
 *   the text itself wherever it is written, such as a credential.
 *
 * When a condition omits it, the channel is `command`, unless the condition's `label` can
 * only name MCP tools (it starts with `mcp__`), in which case it is `content`: a condition
 * scoped to one MCP server is about that server's input.
 */
export const CHANNELS = ["command", "content"] as const;

/** The text a condition's detail matchers read. */
export const ChannelSchema = z.enum(CHANNELS);

// ── Match conditions ────────────────────────────────────────────────────────

/**
 * One condition matched against a tool call.
 *
 * - `kind`: required. The span kind, e.g. `execute_tool`. Case-insensitive.
 * - `label`: optional. The tool name — a case-insensitive GLOB, so
 *   `mcp__chrome__*` and `{Bash,PowerShell}` are one condition rather than a
 *   list that rots. A plain label has no glob character and matches exactly.
 * - `detail_contains`: optional. Substrings that must ALL appear (AND).
 *   **CASE-SENSITIVE**, and deliberately: `AKIA`, `ghp_`, `sk_live_` and the
 *   upper-case `TRUNCATE` arm are guardrails where case IS the signal. Author
 *   case-insensitive text matches with `detail_matches` instead.
 * - `detail_matches`: optional. Regex patterns against the same text; at least
 *   one must match (OR, unlike `detail_contains`). Case-insensitive.
 * - `file_glob`: optional. Case-insensitive glob against the file path.
 * - `channel`: optional. Which text `detail_contains` / `detail_matches` read; see
 *   `CHANNELS`. Only meaningful beside one of them, so a condition carrying `channel`
 *   without a detail matcher is refused.
 *
 * ── Two engine fields are deliberately absent ────────────────────────────────
 *
 * `numeric` is BANNED. At guard decision time `tokens`,
 * `cachedTokens` and `durationMs` are all 0, because the action has not run yet.
 * `gt` is therefore always false — the guardrail can never fire — and, worse, **`lt`
 * is always true, so the guardrail fires on every single command.** Omitting the key
 * from a `.strict()` object makes that a parse error rather than a lint finding.
 *
 * `scope` is BANNED for the same class of reason and is absent from the guardrail
 * envelope below: `agent_in` compares literally against an agent id that is
 * always a UUID, never the string `"claude-code"`, so a scoped guardrail matches
 * nothing, forever, silently.
 *
 * ── The third ban needs an actual check ──────────────────────────────────────
 *
 * A command matcher (`detail_contains` / `detail_matches`) and a file matcher
 * (`file_glob`) in ONE condition can never both be satisfied: the guard's mapper
 * is an if/else chain, so no real tool call ever carries both a command and a
 * file path. This schema refuses the combination.
 */
export const MatchConditionSchema = z
  .object({
    kind: z.string().min(1),
    label: z.string().min(1).optional(),
    detail_contains: z.array(z.string().min(1)).min(1).optional(),
    detail_matches: z
      .array(DetailMatchPatternSchema)
      .min(1)
      .max(DETAIL_MATCHES_MAX_PATTERNS)
      .optional(),
    file_glob: z.string().min(1).optional(),
    channel: ChannelSchema.optional(),
  })
  .strict()
  .superRefine((condition, ctx) => {
    const hasCommandMatcher =
      condition.detail_contains !== undefined || condition.detail_matches !== undefined;
    if (condition.channel !== undefined && !hasCommandMatcher) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message:
          "`channel` says which text detail_contains / detail_matches read, so a condition carrying it needs one of them",
      });
    }
    if (hasCommandMatcher && condition.file_glob !== undefined) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message:
          "a condition may not combine a command matcher (detail_contains / detail_matches) with a file matcher (file_glob): no real tool call carries both, so the condition can never match. Split it into two conditions under any_of.",
      });
    }
  });

/**
 * Match composition — conditions combined with `any_of` (OR), `all_of` (AND)
 * and/or `none_of` (negation).
 *
 * At least one of `any_of` or `all_of` must be present. `none_of` is an optional
 * refinement that CANNOT stand alone: a match must positively select calls
 * before excluding some. A pure-negation match is satisfied by every
 * non-matching call and, at `block`, would deny everything the agent does.
 */
export const MatchSchema = z
  .object({
    any_of: z.array(MatchConditionSchema).min(1).optional(),
    all_of: z.array(MatchConditionSchema).min(1).optional(),
    none_of: z.array(MatchConditionSchema).min(1).optional(),
  })
  .strict()
  .refine((data) => data.any_of !== undefined || data.all_of !== undefined, {
    message: "At least one of 'any_of' or 'all_of' must be provided",
  });

// ── Fixtures ────────────────────────────────────────────────────────────────

/**
 * The tools a fixture may name. Free-form on purpose — the guard's matcher grows
 * (`mcp__*` alone is unbounded) and a closed enum here would reject a valid guardrail
 * for a tool this package has not heard of yet.
 */
const FixtureToolSchema = z.string().min(1);

/**
 * A fixture on the COMMAND channel: `Bash`, `PowerShell`, `WebSearch` (its
 * query is ordinary text), and `mcp__*` (its serialized input, of which the
 * `command` channel reads only the fields that execute: see `mcpCommandTexts`).
 */
const CommandFixtureSchema = z
  .object({ tool: FixtureToolSchema, command: z.string().min(1) })
  .strict();

/** A fixture on the FILE channel: `Edit`, `Write`, `Read`, `NotebookEdit`. */
const FileFixtureSchema = z
  .object({ tool: FixtureToolSchema, file_path: z.string().min(1) })
  .strict();

/**
 * One fixture: a tool call this guardrail must match, or must not.
 *
 * A bare string is shorthand for `{ tool: "Bash", command: "<string>" }`, which
 * covers most guardrails and keeps them terse. Anything else is an object with a
 * `tool` plus **exactly one** of `command` or `file_path` — the two channels.
 * `.strict()` on each variant is what makes "exactly one" true: a
 * `command` object carrying a `file_path` matches neither variant.
 *
 * The parse output is always normalized to the object form, so the harness has
 * exactly one shape to feed the evaluator.
 *
 * ── There is no `url` channel ─────────────────────────────────────────────────
 *
 * **The evaluator cannot see a URL**: the only two attribute keys any matcher
 * reads are `detail` and `file_path`, and there is no `url` field in the condition
 * schema. A value written to `url` would be read by nothing, so a `WebFetch` guardrail
 * would match nothing, silently — the same failure `scope` is banned for. There
 * are no website guardrails and `WebFetch` is not intercepted; `WebSearch` is, because
 * its query is text on the command channel.
 *
 * A `url` key therefore fails to parse rather than becoming a fixture that tests
 * nothing. `__tests__/schema.test.ts` pins that.
 */
export const FixtureSchema = z.union([
  z
    .string()
    .min(1)
    .transform((command) => ({ tool: "Bash" as const, command })),
  CommandFixtureSchema,
  FileFixtureSchema,
]);

/**
 * The two directions every guardrail must prove, through the real evaluator.
 *
 * **`block` means "this guardrail MUST match"; `allow` means "this guardrail MUST NOT
 * match".** They are not verdicts. Seven of the eleven packs default to `ask` or
 * `warn`, and `warn` folds into an allow verdict, so reading `block` as "the
 * guard denies" would fail every `warn` guardrail and make the negative fixture
 * vacuous for them.
 *
 * Both are `.min(1)`: CI only has to fail on a guardrail missing a
 * negative fixture, but requiring it here moves that failure to authoring time,
 * where it costs a keystroke instead of a pull-request round trip.
 */
export const FixturesSchema = z
  .object({
    block: z.array(FixtureSchema).min(1),
    allow: z.array(FixtureSchema).min(1),
  })
  .strict();

// ── OWASP ids ───────────────────────────────────────────────────────────────

/**
 * Explain why one entry of an `owasp` list is not an id. A real id written in lower case or with
 * the list's year suffix (`asi02`, `LLM06:2026`) gets the exact spelling to use instead.
 */
function unknownOwaspIdMessage(value: unknown): string {
  const shown = typeof value === "string" ? `\`${value}\`` : JSON.stringify(value);
  if (typeof value === "string") {
    const fixed = value
      .trim()
      .toUpperCase()
      .replace(/:\d{4}$/, "");
    if (isOwaspId(fixed)) {
      return `owasp: ${shown} is not an OWASP id. Use the upper-case id without a suffix: \`${fixed}\``;
    }
  }
  return `owasp: ${shown} is not an OWASP id. Use an id from the OWASP Top 10 for Agentic Applications (ASI01 to ASI10) or for LLM Applications 2026 (LLM01 to LLM10)`;
}

/**
 * The OWASP risks a guardrail addresses, e.g. `["ASI02", "LLM03"]`.
 *
 * - Every entry is one of `OWASP_IDS`, spelled exactly: upper-case, no `:2026` suffix.
 * - No id twice, and the list is in `OWASP_IDS` order (ASI ids before LLM ids, each ascending),
 *   so a guardrail's ids have one spelling and a diff of them is a diff of meaning.
 * - Not empty. A guardrail that cites no risk omits the field.
 *
 * The parsed type is `OwaspId[]`, so a typo is a compile error for a TypeScript author too.
 * Each problem is reported at the entry it concerns (`owasp.<i>`), or at `owasp` for order and
 * emptiness, in words a person can act on, because `guardrails validate` prints them.
 */
export const OwaspIdsSchema = z
  .array(z.unknown())
  .superRefine((ids, ctx) => {
    if (ids.length === 0) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "owasp: omit the field rather than giving an empty list",
      });
      return;
    }
    const seen = new Set<string>();
    let clean = true;
    ids.forEach((id, i) => {
      if (!isOwaspId(id)) {
        clean = false;
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: [i],
          message: unknownOwaspIdMessage(id),
        });
        return;
      }
      if (seen.has(id)) {
        clean = false;
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: [i],
          message: `owasp: \`${id}\` is listed twice`,
        });
      }
      seen.add(id);
    });
    if (!clean) return;
    const indexes = (ids as OwaspId[]).map(owaspIndex);
    if (indexes.some((at, i) => i > 0 && at < (indexes[i - 1] ?? at))) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "owasp: out of order; list ASI ids before LLM ids, each ascending",
      });
    }
  })
  .transform((ids) => ids as OwaspId[]) as unknown as z.ZodType<OwaspId[], z.ZodTypeDef, OwaspId[]>;
// The cast fixes the INPUT type as well as the output: `z.array(z.unknown())` would make
// `RuleInput["owasp"]` `unknown[]`, so a typo in `defineRule({ owasp: [...] })` would compile and
// only fail at load. The runtime checks above are unchanged and still run on any input.

// ── The guardrail ───────────────────────────────────────────────────────────

/**
 * One published guardrail.
 *
 * `.strict()` rejects any key not declared here, so an unknown field fails to parse
 * rather than riding along into the published package.
 *
 * `description` carries the guardrail's COVERAGE LIMITS, verbatim — e.g. that an
 * `rm -rf` guardrail misses `rm -fr`. It is a convention rather than a schema
 * constraint, because no validator can tell a real limit from a sentence shaped
 * like one.
 */
export const RuleSchema = z
  .object({
    /** Stable: a guardrail id is never renamed. */
    id: z.string().min(1),
    /** The pack this guardrail belongs to. Validated against `PACKS` by the registry. */
    category: z.string().min(1),
    severity: SeveritySchema,
    defaultAction: ActionSchema,
    title: z.string().min(1),
    description: z.string().min(1),
    /**
     * The OWASP risks this guardrail addresses. Optional: a guardrail that cites none omits it. An id is
     * never a claim that the guardrail covers the whole risk, only that it acts where the risk turns
     * into a command or a file change.
     */
    owasp: OwaspIdsSchema.optional(),
    match: MatchSchema,
    fixtures: FixturesSchema,
  })
  .strict();

// ── Types ───────────────────────────────────────────────────────────────────

/** How dangerous the caught action is. Never a price. */
export type Severity = (typeof SEVERITIES)[number];

/** What the guard does on a match. */
export type Action = (typeof ACTIONS)[number];

/** Which text a condition's detail matchers read. */
export type Channel = (typeof CHANNELS)[number];

/** One condition matched against a tool call. */
export type MatchCondition = z.infer<typeof MatchConditionSchema>;

/** A composed match — `any_of` / `all_of` / `none_of`. */
export type Match = z.infer<typeof MatchSchema>;

/** A fixture as authored: a bare command string, or a tagged single-channel object. */
export type FixtureInput = z.input<typeof FixtureSchema>;

/** A fixture after parsing — always the tagged object form. */
export type Fixture = z.output<typeof FixtureSchema>;

/** The must-match / must-not-match pair every guardrail ships. */
export type Fixtures = z.infer<typeof FixturesSchema>;

/** One published guardrail, as authored. */
export type RuleInput = z.input<typeof RuleSchema>;

/** One published guardrail, parsed and normalized. */
export type Rule = z.output<typeof RuleSchema>;

// ── Parsing ─────────────────────────────────────────────────────────────────

/**
 * Validate a guardrail from unknown input.
 *
 * It answers "is this a well-formed guardrail?" — it does NOT answer "does this guardrail
 * actually fire on the command you think it does." That needs the evaluator, which
 * is not part of this package.
 *
 * @param input - Unknown input, e.g. parsed JSON or a guardrail module's default export.
 * @returns A Zod SafeParseReturnType — check `.success` before reading `.data`.
 */
export function parseRule(input: unknown): z.SafeParseReturnType<unknown, Rule> {
  return RuleSchema.safeParse(input);
}

/**
 * Parse a guardrail, or throw with the reason.
 *
 * Used by guardrail modules themselves via {@link defineRule}, so an authoring
 * mistake fails at import — which is to say, at test time — rather than
 * surviving into a corpus that only validates what it remembers to check.
 */
export function parseRuleOrThrow(input: unknown): Rule {
  const result = parseRule(input);
  if (!result.success) {
    const id =
      typeof input === "object" && input !== null && "id" in input
        ? String((input as { id: unknown }).id)
        : "<unknown id>";
    throw new Error(`invalid guardrail ${id}: ${result.error.message}`);
  }
  return result.data;
}

/**
 * Declare a guardrail. Validates at module load, so a malformed guardrail cannot reach the
 * registry — the corpus is only as trustworthy as its weakest unvalidated entry.
 */
export function defineRule(rule: RuleInput): Rule {
  return parseRuleOrThrow(rule);
}
