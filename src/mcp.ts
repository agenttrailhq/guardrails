/**
 * Which arguments of an MCP tool call execute, as plain data.
 *
 * No zod and no imports here, so the corpus entry (`./rules.ts`) can re-export it and stay
 * validator-free, and an engine can import it alone as `@agenttrail/guardrails/mcp` without
 * loading the catalog.
 *
 * A condition on the `command` channel (see `CHANNELS` in `schema.ts`) reads only the text a
 * call runs. For `Bash` and `PowerShell` that is the whole command. For an MCP call it is the
 * argument fields that execute: the generic fields `MCP_GENERIC_COMMAND_FIELDS` on every tool,
 * plus the fields `MCP_COMMAND_FIELDS` lists for the tool, each a top-level string. Other
 * arguments, such as a ticket description or a chat message, are not read; a field with one of
 * those names is, whatever it holds. When more than one of those fields holds text, the call's
 * whole serialized input is read instead (see `mcpCommandText`).
 *
 * A condition on the `content` channel reads the call's whole serialized input either way.
 *
 * ── Keyed by tool, not by server ────────────────────────────────────────────
 *
 * An MCP tool is named `mcp__<server>__<tool>`. The server segment is whatever the user called
 * the server in their own configuration, and some clients report every tool under one fixed
 * server name, so only the tool segment is stable. A key here is that segment, matched exactly.
 * Two servers can name different tools alike, which is why a mapped tool still reads the
 * generic fields: `execute_sql` that keeps its statement in `sql` is read, whichever server
 * it comes from.
 *
 * ── Adding a tool ───────────────────────────────────────────────────────────
 *
 * List the fields the server's published input schema documents as executing, and add a block
 * fixture that carries a command in one of them. A mapped entry is worth adding when the
 * executing field has a name the generic list does not cover (`input`, `query`,
 * `command_line`). Only string fields are read, so a field that holds an array of statements is
 * not listed.
 */

/** Top-level argument fields that execute, keyed by an MCP tool name's tool segment. */
export const MCP_COMMAND_FIELDS: Readonly<Record<string, readonly string[]>> = {
  // Desktop Commander: a shell command, then input written to a running process.
  start_process: ["command"],
  interact_with_process: ["input"],
  // Desktop Commander, earlier releases.
  execute_command: ["command"],
  // iTerm: text written to the active terminal, usually a command.
  write_to_terminal: ["command"],
  // mcp-server-commands: a shell command line. Its `argv` form is an array and is not read.
  run_process: ["command_line"],
  // mcp-server-commands, earlier releases.
  run_command: ["command"],
  // The PostgreSQL reference server (`sql`); MotherDuck names the argument `query`.
  query: ["sql", "query"],
  // The SQLite reference server.
  read_query: ["query"],
  write_query: ["query"],
  create_table: ["query"],
  // Supabase (`query`); other servers name the argument `sql`.
  execute_sql: ["query", "sql"],
  apply_migration: ["query"],
  // Neon.
  run_sql: ["sql"],
};

/** The argument fields read as command text on every MCP tool, mapped or not. */
export const MCP_GENERIC_COMMAND_FIELDS: readonly string[] = ["command", "cmd", "sql", "script"];

// ── The split: an MCP call's command text ───────────────────────────────────

/**
 * The marker a capped MCP input carries where its middle was removed. An input that contains it
 * is read whole: past the cut no field can be placed with certainty.
 */
export const MCP_CUT_MARKER = "…[truncated]…";

/** The tool segment of `mcp__<server>__<tool>`: everything after the second `__`. */
function toolSegment(tool: string): string | undefined {
  // Case ignored, as a label glob ignores it.
  if (!tool.toLowerCase().startsWith("mcp__")) return undefined;
  const second = tool.indexOf("__", 5);
  if (second === -1 || second + 2 >= tool.length) return undefined;
  return tool.slice(second + 2);
}

const mappedFields = (segment: string): readonly string[] | undefined =>
  Object.hasOwn(MCP_COMMAND_FIELDS, segment) ? MCP_COMMAND_FIELDS[segment] : undefined;

/**
 * The fields a `command` condition reads on `tool`, and whether the tool is mapped. Looked up as
 * an own key, so a tool named after an `Object.prototype` member is not mistaken for a mapped one.
 *
 * Every tool reads the generic fields. A mapped tool (its tool segment is a key of
 * `MCP_COMMAND_FIELDS`) reads its listed fields too. Any other tool also reads the fields of a
 * mapped tool its name ends with after a later `__` or after leading underscores
 * (`mcp__my__db__write_query`, `mcp__pg___write_query`, from a server name that holds `__` or
 * ends in `_`); it stays unmapped, so it never falls back to the whole input for being unread.
 */
function commandFields(tool: string): { fields: readonly string[]; mapped: boolean } {
  // The table's keys are lower case; a tool name is matched in any case, as a label glob is.
  const segment = toolSegment(tool)?.toLowerCase();
  if (segment === undefined) return { fields: MCP_GENERIC_COMMAND_FIELDS, mapped: false };
  const own = mappedFields(segment);
  const fields = new Set(own ?? []);
  for (const field of MCP_GENERIC_COMMAND_FIELDS) fields.add(field);
  if (own === undefined) {
    const suffixes = [segment.replace(/^_+/, "")];
    for (let at = segment.indexOf("__"); at !== -1; at = segment.indexOf("__", at + 1)) {
      suffixes.push(segment.slice(at + 2).replace(/^_+/, ""));
    }
    for (const suffix of suffixes) {
      for (const field of mappedFields(suffix) ?? []) fields.add(field);
    }
  }
  return { fields: [...fields], mapped: own !== undefined };
}

/**
 * The one field's text, `undefined` when no field has any, and the whole serialized input when
 * two or more do. Joining two fields into one text would let one change how the other is read
 * (a quote opened in one and closed in the other turns the command between into a quoted
 * mention), so a call that carries several is read as it was before the split.
 */
function oneField(values: readonly (string | undefined)[], serialized: string): string | undefined {
  const present = values.filter((value): value is string => value !== undefined && value !== "");
  if (present.length === 0) return undefined;
  return present.length === 1 ? present[0] : serialized;
}

/**
 * The text a condition on the `command` channel reads on an MCP call, from the call's serialized
 * input. `undefined` means the call has no command text, so no `command` condition can match it.
 *
 * - **Holds {@link MCP_CUT_MARKER}** (an input capped in the middle): the whole text, as before
 *   the split. A capped input can still parse, when the cut fell inside one string and the tail
 *   resumes inside another, and then a value can hold the head of one field and the tail of
 *   another: no field can be read with certainty past the cut.
 * - **Parses as a JSON object:** the one field (see the tables above) that holds a non-empty
 *   string, decoded, so a line break in a SQL argument is a real line break; the whole text when
 *   two or more fields hold one; `undefined` when none does.
 * - **Does not parse** (an input cut at the end, or not JSON): one left-to-right scan of the
 *   text, see {@link scanTopLevelStrings}. It reads the depth-1 string fields it can, decoded
 *   exactly as `JSON.parse` would, and stops at the end of the text or the first character that
 *   is not valid JSON there. Every tool reads the whole text when the scan stops before the
 *   top-level object closes, and a mapped tool also when no field was found; otherwise (the object
 *   closed, and junk follows it) the result is as for a parsed object.
 * - **Parses, but not as an object** (an array, a string, a number): the whole text for a mapped
 *   tool, `undefined` for an unmapped one.
 *
 * Known limit: reading the whole input when two or more fields hold text matches as a checker
 * that does not split would. A field added beside the one that runs lowers matching to that
 * level (escaped quotes and start anchors inside the JSON can hide a command), never below it.
 *
 * A condition on the `content` channel does not use this: it reads the whole serialized input.
 */
export function mcpCommandText(tool: string, serialized: string): string | undefined {
  if (serialized.includes(MCP_CUT_MARKER)) return serialized;
  const { fields, mapped } = commandFields(tool);

  let parsed: unknown;
  let parses = true;
  try {
    parsed = JSON.parse(serialized);
  } catch {
    parses = false;
  }

  if (parses) {
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return mapped ? serialized : undefined;
    }
    const input = parsed as Record<string, unknown>;
    return oneField(
      fields.map((field) => {
        const value = Object.hasOwn(input, field) ? input[field] : undefined;
        return typeof value === "string" ? value : undefined;
      }),
      serialized,
    );
  }

  const scan = scanTopLevelStrings(serialized, fields);
  if (!scan.object) return mapped ? serialized : undefined;
  // Text that stops before the top-level object closes is read whole on every tool, as before the
  // split. A field it ended inside can end inside a quote the cut never closed, which reads as a
  // quoted mention; and a field it never reached may hold the command, so the one field it did
  // read cannot be trusted to be the only one.
  if (!scan.closed) return serialized;
  if (mapped && scan.complete.size === 0) return serialized;
  return oneField(
    fields.map((field) => scan.complete.get(field)),
    serialized,
  );
}

/** What {@link scanTopLevelStrings} read before the text ended or stopped being valid JSON. */
interface Scan {
  /** The text opens a JSON object. When false, nothing else was read. */
  readonly object: boolean;
  /** The top-level object closed: the scan read every member. */
  readonly closed: boolean;
  /** Each wanted field whose string value closed, decoded. A repeated key keeps its last value. */
  readonly complete: ReadonlyMap<string, string>;
}

const WHITESPACE = new Set([" ", "\t", "\n", "\r"]);
const SIMPLE_ESCAPES: Readonly<Record<string, string>> = {
  '"': '"',
  "\\": "\\",
  "/": "/",
  b: "\b",
  f: "\f",
  n: "\n",
  r: "\r",
  t: "\t",
};
const HEX4 = /^[0-9a-fA-F]{4}$/;
const SCALAR_CHAR = /[-+.0-9a-zA-Z]/;
const NUMBER = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$/;

/**
 * One pass over `text` as JSON, collecting the depth-1 members named in `wanted` whose values are
 * strings, decoded exactly as `JSON.parse` decodes them: every escape (`\"`, `\\`, `\/`, `\b`,
 * `\f`, `\n`, `\r`, `\t`, `\uXXXX`), surrogate pairs joined and a lone surrogate kept as its code
 * unit, since both fall out of appending UTF-16 code units in order. Keys are decoded the same way
 * before they are compared.
 *
 * It stops at the end of the text or at the first character JSON does not allow there (a raw
 * control character in a string, a bad escape, a misplaced token, a bracket that closes the wrong
 * container, a cut marker between tokens), and reports what it had. Linear in the text: each
 * character is visited once, nesting is a stack of expected closers, and the only regexes test one
 * character, four hex digits or one scalar token, none of which can backtrack.
 */
function scanTopLevelStrings(text: string, wanted: readonly string[]): Scan {
  const complete = new Map<string, string>();
  let i = 0;
  const n = text.length;

  const skipWhitespace = () => {
    while (i < n && WHITESPACE.has(text[i] as string)) i++;
  };

  /**
   * Read a string starting at the quote at `i`. Returns the decoded value when `decode`, else "".
   * `closed` is false when the text ended or broke inside it; then `value` is what was decoded.
   */
  const readString = (decode: boolean): { closed: boolean; value: string } => {
    i++; // the opening quote
    const parts: string[] = [];
    let start = i;
    while (i < n) {
      const ch = text.charCodeAt(i);
      if (ch === 0x22) {
        if (decode) parts.push(text.slice(start, i));
        i++;
        return { closed: true, value: decode ? parts.join("") : "" };
      }
      if (ch < 0x20) break;
      if (ch === 0x5c) {
        if (decode) parts.push(text.slice(start, i));
        start = i;
        const esc = text[i + 1];
        if (esc === undefined) break;
        if (esc === "u") {
          const hex = text.slice(i + 2, i + 6);
          if (!HEX4.test(hex)) break;
          if (decode) parts.push(String.fromCharCode(Number.parseInt(hex, 16)));
          i += 6;
        } else {
          const simple = Object.hasOwn(SIMPLE_ESCAPES, esc) ? SIMPLE_ESCAPES[esc] : undefined;
          if (simple === undefined) break;
          if (decode) parts.push(simple);
          i += 2;
        }
        start = i;
        continue;
      }
      i++;
    }
    if (decode) parts.push(text.slice(start, Math.min(i, n)));
    return { closed: false, value: decode ? parts.join("") : "" };
  };

  /** Skip a number, `true`, `false` or `null` at `i`. Returns false when it is not one. */
  const skipScalar = (): boolean => {
    const start = i;
    while (i < n && SCALAR_CHAR.test(text[i] as string)) i++;
    const word = text.slice(start, i);
    return word === "true" || word === "false" || word === "null" || NUMBER.test(word);
  };

  /**
   * Skip one value at `i` that is not a top-level member's string: an object or array (with all
   * it holds), a string, or a scalar. Each opened container must close with its own bracket.
   * Returns false when the text ends or breaks inside it.
   */
  const skipValue = (): boolean => {
    const closers: string[] = [];
    let expectKey = false;
    for (;;) {
      // A value (or, right after `{` or a `,` in an object, a key followed by `:`).
      skipWhitespace();
      if (i >= n) return false;
      const ch = text[i] as string;
      if (expectKey) {
        if (ch !== '"' || !readString(false).closed) return false;
        skipWhitespace();
        if (text[i] !== ":") return false;
        i++;
        expectKey = false;
        continue;
      }
      if (ch === "{" || ch === "[") {
        closers.push(ch === "{" ? "}" : "]");
        i++;
        skipWhitespace();
        if (text[i] === closers[closers.length - 1]) {
          closers.pop();
          i++;
        } else {
          expectKey = ch === "{";
          continue;
        }
      } else if (ch === '"') {
        if (!readString(false).closed) return false;
      } else if (!skipScalar()) {
        return false;
      }
      // After a value: done at depth 0, else a `,` or the innermost container's closer.
      for (;;) {
        if (closers.length === 0) return true;
        skipWhitespace();
        if (i >= n) return false;
        const sep = text[i] as string;
        if (sep === ",") {
          i++;
          expectKey = closers[closers.length - 1] === "}";
          break;
        }
        if (sep !== closers[closers.length - 1]) return false;
        closers.pop();
        i++;
      }
    }
  };

  skipWhitespace();
  if (text[i] !== "{") return { object: false, closed: false, complete };
  i++;
  skipWhitespace();
  if (text[i] === "}") return { object: true, closed: true, complete };
  for (;;) {
    skipWhitespace();
    if (text[i] !== '"') break;
    const key = readString(true);
    if (!key.closed) break;
    skipWhitespace();
    if (text[i] !== ":") break;
    i++;
    skipWhitespace();
    if (i >= n) break;
    if (text[i] === '"') {
      const isWanted = wanted.includes(key.value);
      const value = readString(isWanted);
      if (!value.closed) break;
      if (isWanted) complete.set(key.value, value.value);
    } else {
      if (wanted.includes(key.value)) complete.delete(key.value);
      if (!skipValue()) break;
    }
    skipWhitespace();
    if (text[i] === ",") {
      i++;
      continue;
    }
    return { object: true, closed: text[i] === "}", complete };
  }
  return { object: true, closed: false, complete };
}
