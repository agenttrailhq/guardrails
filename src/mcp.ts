/**
 * Which arguments of an MCP tool call execute, as plain data.
 *
 * No zod and no imports here, so the corpus entry (`./rules.ts`) can re-export it and stay
 * validator-free, and an engine can import it alone as `@agenttrail/guardrails/mcp` without
 * loading the catalog.
 *
 * A condition on the `command` channel (see `CHANNELS` in `schema.ts`) reads only the text a
 * call runs. For `Bash` and `PowerShell` that is the whole command. For an MCP call it is the
 * argument fields that execute, chosen with these two tables:
 *
 * - **A mapped tool** (its tool segment is a key of `MCP_COMMAND_FIELDS`): the listed top-level
 *   fields that hold a non-empty string, joined with a newline. A tool with none of them present
 *   has no command text.
 * - **An unmapped tool**: whichever of `MCP_GENERIC_COMMAND_FIELDS` are top-level non-empty
 *   strings, joined the same way. A tool with none of them has no command text, so no `command`
 *   condition can match it. Free text such as a ticket description, a chat message or a search
 *   query is never read.
 *
 * A condition on the `content` channel reads the call's whole serialized input either way.
 *
 * ── Keyed by tool, not by server ────────────────────────────────────────────
 *
 * An MCP tool is named `mcp__<server>__<tool>`. The server segment is whatever the user called
 * the server in their own configuration, and some clients report every tool under one fixed
 * server name, so only the tool segment is stable. A key here is that segment, matched exactly.
 *
 * ── Adding a tool ───────────────────────────────────────────────────────────
 *
 * List the fields the server's published input schema documents as executing, and add a block
 * fixture that carries a command in one of them. A mapped entry is worth adding when the
 * executing field has a name the generic list does not cover (`input`, `query`,
 * `command_line`), and it also stops a tool's non-executing `command`, `cmd`, `sql` or `script`
 * field from being read: a mapped tool never falls back to the generic list. Only string fields
 * are read, so a field that holds an array of statements is not listed.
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
  // The PostgreSQL reference server.
  query: ["sql"],
  // The SQLite reference server.
  read_query: ["query"],
  write_query: ["query"],
  create_table: ["query"],
  // Supabase.
  execute_sql: ["query"],
  apply_migration: ["query"],
  // Neon.
  run_sql: ["sql"],
};

/** The argument fields read as command text on an MCP tool that `MCP_COMMAND_FIELDS` does not map. */
export const MCP_GENERIC_COMMAND_FIELDS: readonly string[] = ["command", "cmd", "sql", "script"];

// ── The split: an MCP call's command text ───────────────────────────────────

/**
 * The marker a capped MCP input carries where its middle was removed. A value that contains it
 * in an input that does not parse is treated as cut through.
 */
export const MCP_CUT_MARKER = "…[truncated]…";

/** The tool segment of `mcp__<server>__<tool>`: everything after the second `__`. */
function toolSegment(tool: string): string | undefined {
  if (!tool.startsWith("mcp__")) return undefined;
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
 * A tool is mapped when its tool segment is a key of `MCP_COMMAND_FIELDS`. Otherwise it reads the
 * generic fields, plus the fields of any mapped tool its name ends with after a later `__` or
 * after leading underscores (`mcp__my__db__write_query`, `mcp__pg___write_query`, from a server
 * name that holds `__` or ends in `_`). Those add text and never take any away, so such a tool
 * stays unmapped: it never falls back to the whole input.
 */
function commandFields(tool: string): { fields: readonly string[]; mapped: boolean } {
  const segment = toolSegment(tool);
  if (segment === undefined) return { fields: MCP_GENERIC_COMMAND_FIELDS, mapped: false };
  const own = mappedFields(segment);
  if (own !== undefined) return { fields: own, mapped: true };
  const fields = new Set(MCP_GENERIC_COMMAND_FIELDS);
  const suffixes = [segment.replace(/^_+/, "")];
  for (let at = segment.indexOf("__"); at !== -1; at = segment.indexOf("__", at + 1)) {
    suffixes.push(segment.slice(at + 2).replace(/^_+/, ""));
  }
  for (const suffix of suffixes) for (const field of mappedFields(suffix) ?? []) fields.add(field);
  return { fields: [...fields], mapped: false };
}

/** The listed fields that are non-empty strings, in table order, joined with a newline. */
function joinFields(
  fields: readonly string[],
  read: (field: string) => string | undefined,
): string | undefined {
  const values: string[] = [];
  for (const field of fields) {
    const value = read(field);
    if (value !== undefined && value.length > 0) values.push(value);
  }
  return values.length > 0 ? values.join("\n") : undefined;
}

/**
 * The text a condition on the `command` channel reads on an MCP call, from the call's serialized
 * input. `undefined` means the call has no command text, so no `command` condition can match it.
 *
 * - **Parses as a JSON object:** the listed fields (see the tables above) that hold a non-empty
 *   string, in table order, joined with a newline. The values are decoded, so a line break in a
 *   SQL argument is a real line break. A capped input parses too when its cut fell inside a
 *   string and the tail resumes inside one; if a mapped tool's own field holds
 *   {@link MCP_CUT_MARKER}, or the text holds the marker and none of the tool's fields, the cut
 *   went through them, and the tool reads the whole text.
 * - **Does not parse** (an input capped in the middle, around {@link MCP_CUT_MARKER}, or cut at
 *   the end): one left-to-right scan of the text, see {@link scanTopLevelStrings}. It reads the
 *   depth-1 string fields it can, decoded exactly as `JSON.parse` would, and stops at the first
 *   character that is not valid JSON there. Then:
 *   - a **mapped** tool gets the fields found, unless the text ends inside one of them, one ends
 *     after the first cut marker (past it the scan cannot tell where the tail resumes), or none
 *     was found; then it gets the whole text, as before the split;
 *   - an **unmapped** tool gets the fields found, including the part of a listed field read
 *     before the text ends, and otherwise `undefined`. It never falls back to the whole text, so
 *     a field after a cut the scan cannot read past is not seen: do not allow a capped input on
 *     the strength of this text alone.
 * - **Parses, but not as an object** (an array, a string, a number): the whole text for a mapped
 *   tool, `undefined` for an unmapped one.
 *
 * A condition on the `content` channel does not use this: it reads the whole serialized input.
 */
export function mcpCommandText(tool: string, serialized: string): string | undefined {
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
    const read = (field: string) => {
      const value = Object.hasOwn(input, field) ? input[field] : undefined;
      return typeof value === "string" ? value : undefined;
    };
    // A capped input still parses when the cut fell inside one string and the tail resumes
    // inside another: the marker then sits inside a value, joining the head of one string to the
    // tail of another. A mapped tool whose own field holds it reads the whole text instead.
    if (mapped && fields.some((field) => read(field)?.includes(MCP_CUT_MARKER) === true)) {
      return serialized;
    }
    const text = joinFields(fields, read);
    // The cut can also remove a mapped tool's field outright (`{"a":"x…[truncated]…y"}` from
    // `{"a":"x…","sql":"…y"}`): a parsed input with the marker and none of its fields is cut too.
    if (mapped && text === undefined && serialized.includes(MCP_CUT_MARKER)) return serialized;
    return text;
  }

  const scan = scanTopLevelStrings(serialized, fields);
  if (!scan.object) return mapped ? serialized : undefined;
  if (mapped) {
    // Past the cut the scan reads the tail as if it went on from the head, which is right only
    // when the cut fell where the tail happens to resume. So a mapped tool reads only fields
    // that end before the first cut marker, and otherwise the whole text.
    const cutAt = serialized.indexOf(MCP_CUT_MARKER);
    const beforeCut = (field: string) => {
      const member = scan.complete.get(field);
      return member !== undefined && (cutAt === -1 || member.end <= cutAt);
    };
    const cutThrough =
      scan.open !== undefined ||
      fields.some((field) => scan.complete.has(field) && !beforeCut(field));
    const text = joinFields(fields, (field) => scan.complete.get(field)?.value);
    return cutThrough || text === undefined ? serialized : text;
  }
  // An unmapped tool reads everything the scan found, the tail and a cut-off field included
  // (both, when a key repeats and the cut runs through the later one): more text can only make
  // a `command` condition match more, never less. A tail the scan reads out of step can still
  // end it early and hide a later field; the length floor every hook applies to a capped input
  // is what holds such a call.
  return joinFields(fields, (field) => {
    const parts = [scan.complete.get(field)?.value, scan.open?.partial(field)].filter(
      (part): part is string => part !== undefined && part.length > 0,
    );
    return parts.length > 0 ? parts.join("\n") : undefined;
  });
}

/** What {@link scanTopLevelStrings} read before the text ended or stopped being valid JSON. */
interface Scan {
  /** The text opens a JSON object. When false, nothing else was read. */
  readonly object: boolean;
  /**
   * Each wanted field whose string value closed: its decoded value, and the index just past its
   * closing quote. A repeated key keeps its last value.
   */
  readonly complete: ReadonlyMap<string, { readonly value: string; readonly end: number }>;
  /** A wanted field whose string value the text ended inside, with what was decoded of it. */
  readonly open: { readonly field: string; partial(field: string): string | undefined } | undefined;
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
  const complete = new Map<string, { value: string; end: number }>();
  let open: Scan["open"];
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
  if (text[i] !== "{") return { object: false, complete, open };
  i++;
  skipWhitespace();
  if (text[i] === "}") return { object: true, complete, open };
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
      if (!value.closed) {
        if (isWanted) {
          const field = key.value;
          const partial = value.value;
          open = { field, partial: (f) => (f === field ? partial : undefined) };
        }
        break;
      }
      if (isWanted) complete.set(key.value, { value: value.value, end: i });
    } else {
      if (wanted.includes(key.value)) complete.delete(key.value);
      if (!skipValue()) break;
    }
    skipWhitespace();
    if (text[i] === ",") {
      i++;
      continue;
    }
    break;
  }
  return { object: true, complete, open };
}
