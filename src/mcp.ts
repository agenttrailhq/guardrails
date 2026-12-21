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
 * plus the fields `MCP_COMMAND_FIELDS` lists for the tool, each a top-level field. A string is
 * read as it is; an array or an object is read as the strings it holds, shell-quoted and
 * joined as a command line (an argv); a number, a boolean or null is not read. Other
 * arguments, such as a ticket description or a chat message, are not read; a field with one of
 * those names is, whatever it holds. Each such field is read on its own, the guardrail evaluated
 * once per text (see `mcpCommandTexts`); where no field can be read on its own, the call's whole
 * serialized input is the one text.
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
 * `command_line`). A field that holds an array or an object is read too (see `mcpCommandTexts`),
 * so a field is listed by whether it executes, not by the type of its value.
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
  // mcp-server-commands: a shell command line, or the same command as an argv array.
  run_process: ["command_line", "argv"],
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
 * One text a condition on the `command` channel reads on an MCP call: a text one executing field
 * gives (see {@link mcpCommandTexts}), or the call's whole serialized input.
 */
export interface McpCommandText {
  /** The text to match. */
  readonly text: string;
  /**
   * `true` when `text` is the whole serialized input, read whole because no field can be read on
   * its own (see {@link mcpCommandTexts}); `false` when it is read from one field: a string's
   * decoded value, or a string an array or object holds, alone or joined with the others.
   */
  readonly whole: boolean;
  /** The field the text was read from; absent when `whole`. */
  readonly field?: string;
}

/**
 * The texts a condition on the `command` channel reads on an MCP call, each read on its own. An
 * engine evaluates a `command` condition once per text and counts it as matched when any one text
 * matches, so no field can change how another is read. An empty list means the call has no command
 * text.
 *
 * Each executing field gives, by the type of its value (see {@link fieldTexts}):
 *
 * - a non-empty string: its decoded value;
 * - an array or an object: the strings it holds at any depth, decoded, as shell command lines,
 *   each string one shell word (single-quoted when it needs quotes): all of them joined
 *   (`{"program":"rm","args":["-rf","/"]}` → `rm -rf /`); each array's own string items joined
 *   (`[["rm","-rf","/"]]` and `["rm","-rf","/",1]` → `rm -rf /`); each run of adjacent members
 *   of an object joined, so other members cannot quote or follow the command; and each string
 *   that needs quoting read on its own (`{"line":"cd r\nrm -rf /"}` → `cd r` + line break +
 *   `rm -rf /`);
 * - a number, a boolean, null, or an empty string: nothing.
 *
 * Object keys are not read. Past {@link MCP_MAX_FIELD_TEXTS} texts, a field's other texts are
 * packed into texts of at most {@link MCP_OVERFLOW_TEXT_LENGTH} characters. Every text is an entry with `whole: false` and that `field`, and one
 * field's texts never replace another's. A field that is not executing is never read, whatever it
 * holds, so a message tool's structured argument (`{"blocks":[…]}`) gives no text.
 *
 * The fields are those {@link mcpCommandText} reads. The whole serialized input is the one entry,
 * with `whole: true`, wherever no field can be read on its own:
 *
 * - it holds {@link MCP_CUT_MARKER} (capped in the middle);
 * - it stops before its top-level object closes (cut at the end, or broken JSON);
 * - it parses but not as an object, or no field is found in text that does not parse, on a
 *   mapped tool. An unmapped tool has no command text then.
 *
 * Unlike {@link mcpCommandText}, two or more texts are not read as the whole input: each is its
 * own entry.
 */
export function mcpCommandTexts(tool: string, serialized: string): readonly McpCommandText[] {
  const whole = [{ text: serialized, whole: true }];
  if (serialized.includes(MCP_CUT_MARKER)) return whole;
  const { fields, mapped } = commandFields(tool);

  let parsed: unknown;
  let parses = true;
  try {
    parsed = JSON.parse(serialized);
  } catch {
    parses = false;
  }

  let read: (field: string) => unknown;
  if (parses) {
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return mapped ? whole : [];
    }
    const input = parsed as Record<string, unknown>;
    read = (field) => (Object.hasOwn(input, field) ? input[field] : undefined);
  } else {
    const scan = scanTopLevelFields(serialized, fields);
    if (!scan.object) return mapped ? whole : [];
    // Text that stops before the top-level object closes is read whole on every tool, as before
    // the split. A field it ended inside can end inside a quote the cut never closed, which reads
    // as a quoted mention; and a field it never reached may hold the command, so the fields it did
    // read cannot be trusted to be all of them.
    if (!scan.closed) return whole;
    if (mapped && scan.complete.size === 0) return whole;
    read = (field) => scan.complete.get(field);
  }
  const texts: McpCommandText[] = [];
  for (const field of fields) {
    for (const text of fieldTexts(read(field))) texts.push({ text, whole: false, field });
  }
  return texts;
}

/**
 * The most texts one executing field gives as they are built. Past it, the rest of its texts are
 * packed one per line, with their quote characters blanked, into texts of at most
 * {@link MCP_OVERFLOW_TEXT_LENGTH} characters (see {@link fieldTexts}), so no string goes unread
 * and the work an engine does stays linear in the input's length.
 */
export const MCP_MAX_FIELD_TEXTS = 16;

/**
 * The longest text the rest of a field's texts are packed into past {@link MCP_MAX_FIELD_TEXTS},
 * unless one of them is longer alone. A guardrail's pattern can cost more than linear time in
 * the length of one text, so the rest is split instead of held in one text many times the
 * input's length.
 */
export const MCP_OVERFLOW_TEXT_LENGTH = 2048;

/**
 * A character that makes a word need quotes to stay one word with its plain meaning: a blank
 * (U+0085 included), a quote (a curly one included, which PowerShell reads as a quote), a
 * backslash, or one of `; & | < > ( ) #`. Any other word is left
 * bare, as a shell reading the joined line sees it: a glob, a variable, `!`, and a letter or
 * dash outside ASCII (`–EncodedCommand`) included, so a guardrail that matches one of those
 * still does.
 */
const NEEDS_QUOTES = /[\s\u0085"'`\u2018-\u201f\\;&|<>()#]/;

/** `word` as one shell word: bare unless it {@link NEEDS_QUOTES}, else in single quotes, as `shlex.quote` writes them. */
function shellQuote(word: string): string {
  return NEEDS_QUOTES.test(word) ? `'${word.replace(/'/g, `'"'"'`)}'` : word;
}

/** `words` as one shell command line, each quoted as {@link shellQuote} does. */
const shellJoin = (words: readonly string[]): string => words.map(shellQuote).join(" ");

/** A quote character, blanked in the overflow text so that no string in it can open a quote. */
const QUOTE_CHARS = /["'`\u2018-\u201f]/g;

/**
 * The most adjacent members of an object joined into one text: a program, its subcommand, its
 * flags and a target (`{"program":"git","sub":"push","flags":["--force"],"ref":"main"}`).
 */
const MEMBER_WINDOW = 4;

/**
 * The most characters one member gives a member line: past it, its first and last 48. A
 * program's flags and the root of its target lead its arguments and a file name ends them, so
 * both ends are kept; the whole member is still read in the field's join and, a string that
 * needs quotes, on its own. A member sits in up to nine member lines, so the bound keeps them
 * from repeating a long member nine times: a guardrail's pattern can cost more than linear time
 * in a text's length.
 */
const MEMBER_TEXT_LENGTH = 96;

/** In the walk below, where one of an object's members starts, or where the object ends. */
class Mark {
  constructor(readonly bounds: number[]) {}
}

/** Whether `value` is no container, or an array that holds none: an argv's item or an argv. */
function isArgvMember(value: unknown): boolean {
  if (value === null || typeof value !== "object") return true;
  return Array.isArray(value) && value.every((item) => item === null || typeof item !== "object");
}

/**
 * `words` cut to about {@link MEMBER_TEXT_LENGTH} characters: as they are when they fit, else
 * the words that make up the first and the last half, a word that straddles a half's end cut
 * there. The cut is made before quoting, so every piece is still one quoted word.
 */
function memberWords(words: readonly string[]): readonly string[] {
  let length = 0;
  for (const word of words) length += word.length + 1;
  if (length <= MEMBER_TEXT_LENGTH) return words;
  const half = MEMBER_TEXT_LENGTH / 2;
  const head: string[] = [];
  let left = half;
  for (const word of words) {
    if (left <= 0) break;
    if (word.length >= left) {
      head.push(word.slice(0, left));
      break;
    }
    head.push(word);
    left -= word.length + 1;
  }
  const tail: string[] = [];
  left = half;
  for (let k = words.length - 1; k >= 0; k--) {
    const word = words[k] as string;
    if (left <= 0) break;
    if (word.length >= left) {
      tail.push(word.slice(word.length - left));
      break;
    }
    tail.push(word);
    left -= word.length + 1;
  }
  return [...head, ...tail.reverse()].filter((word) => word.trim() !== "");
}

/**
 * The texts one executing field's value gives, as {@link mcpCommandTexts} lists them.
 *
 * A non-empty string is the one text, as it is. An array or object is walked once, with an
 * explicit stack, so nesting of any depth is read without recursion. Its non-blank strings, in
 * document order (object keys are not read), give, without duplicates:
 *
 * 1. all of them as one command line, each one shell word as {@link shellQuote} writes it (one
 *    string alone is that string, unquoted), so `{"program":"rm","args":["-rf","/"]}` reads
 *    `rm -rf /`;
 * 2. each array's own strings, two or more, as one command line the same way, skipping numbers,
 *    booleans, null and nested containers: the argv a process runner executes;
 * 3. member lines: for the field's own object, and for every object at any depth whose members
 *    are all strings, other scalars or arrays of them (the shape an argv is given in), each run
 *    of two to {@link MEMBER_WINDOW} adjacent members as one command line the same way, shortest
 *    first, each member cut to {@link MEMBER_TEXT_LENGTH} characters. An object's keys say
 *    nothing of which members a server runs, or in what order, so a member before or after the
 *    ones that make the command (`{"a":"echo","b":"\"","program":"rm","args":["-rf","/"],
 *    "c":"\""}`) must not make it read as text another member prints, or move its last word: the
 *    run of `program` and `args` is `rm -rf /`. An array keeps its order, which is the argv's,
 *    so it needs no such lines;
 * 4. each string the shell would quote (it holds a blank, a quote or another special character)
 *    on its own, as a command: `"cd r\nrm -rf /"`. A string that needs no quotes appears as it is
 *    in the joins and is not read again alone.
 *
 * Quoting each string keeps one string from changing how another is read: a `"` item is the word
 * `'"'`, and an item that names a command (`["echo","rm -rf /"]`) stays one quoted word, as the
 * runner passes it.
 *
 * Past {@link MCP_MAX_FIELD_TEXTS}, the first texts are kept and every other text's strings
 * follow, each text on its own line with its quote characters blanked, packed into texts of at
 * most {@link MCP_OVERFLOW_TEXT_LENGTH} characters. Without quotes no exemption for a quoted
 * mention applies to them, so they can only hold more, never less.
 *
 * Linear in the value's size. A string is in the join, at most one array's join, and on its own;
 * it belongs to at most two objects that give member lines (the field's own and the argv-shaped
 * one it sits in), and a member line holds at most {@link MEMBER_WINDOW} members of at most
 * {@link MEMBER_TEXT_LENGTH} characters each. Both the parsed and the scanned input hand it a
 * value from `JSON.parse`, so they give the same texts.
 */
function fieldTexts(value: unknown): string[] {
  if (typeof value === "string") return value === "" ? [] : [value];
  if (value === null || typeof value !== "object") return [];
  const strings: string[] = [];
  // Each text past the first, with the strings it was built from.
  const extras: { text: string; words: readonly string[] }[] = [];
  // For each object that gives member lines: where each member starts in `strings`, then its end.
  const objects: number[][] = [];
  const stack: unknown[] = [value];
  while (stack.length > 0) {
    const node = stack.pop();
    if (node instanceof Mark) {
      node.bounds.push(strings.length);
      continue;
    }
    if (typeof node === "string") {
      if (node.trim() === "") continue;
      strings.push(node);
      continue;
    }
    if (node === null || typeof node !== "object") continue;
    if (Array.isArray(node)) {
      const words = node.filter(
        (item): item is string => typeof item === "string" && item.trim() !== "",
      );
      if (words.length > 1) extras.push({ text: shellJoin(words), words });
      // Reversed, so the stack yields the children in document order.
      for (let k = node.length - 1; k >= 0; k--) stack.push(node[k]);
      continue;
    }
    const members = Object.values(node);
    if (members.length < 2 || (node !== value && !members.every(isArgvMember))) {
      for (let k = members.length - 1; k >= 0; k--) stack.push(members[k]);
      continue;
    }
    const bounds: number[] = [];
    objects.push(bounds);
    stack.push(new Mark(bounds));
    for (let k = members.length - 1; k >= 0; k--) stack.push(members[k], new Mark(bounds));
  }
  if (strings.length === 0) return [];
  // Each object's members as cut for member lines, then each run of them, shortest first.
  const cut = objects.map((bounds) =>
    bounds.slice(0, -1).map((start, k) => memberWords(strings.slice(start, bounds[k + 1]))),
  );
  for (let length = 2; length <= MEMBER_WINDOW; length++) {
    for (const members of cut) {
      for (let k = 0; k + length <= members.length; k++) {
        const words = members.slice(k, k + length).flat();
        if (words.length > 1) extras.push({ text: shellJoin(words), words });
      }
    }
  }
  for (const word of strings) {
    if (NEEDS_QUOTES.test(word)) extras.push({ text: word, words: [word] });
  }
  const first = strings.length === 1 ? (strings[0] as string) : shellJoin(strings);
  const seen = new Set([first]);
  const unique = extras.filter(({ text }) => !seen.has(text) && seen.add(text));
  const kept = MCP_MAX_FIELD_TEXTS - 1;
  if (unique.length <= kept) return [first, ...unique.map(({ text }) => text)];
  const texts = [first, ...unique.slice(0, kept - 1).map(({ text }) => text)];
  // The rest, one line each, packed into texts of at most MCP_OVERFLOW_TEXT_LENGTH characters.
  let rest = "";
  for (const { words } of unique.slice(kept - 1)) {
    const line = words.join(" ").replace(QUOTE_CHARS, " ");
    if (rest !== "" && rest.length + 1 + line.length > MCP_OVERFLOW_TEXT_LENGTH) {
      texts.push(rest);
      rest = line;
    } else rest = rest === "" ? line : `${rest}\n${line}`;
  }
  texts.push(rest);
  return texts;
}

/**
 * The text a condition on the `command` channel reads on an MCP call, from the call's serialized
 * input. `undefined` means the call has no command text, so no `command` condition can match it.
 *
 * - **Holds {@link MCP_CUT_MARKER}** (an input capped in the middle): the whole text, as before
 *   the split. A capped input can still parse, when the cut fell inside one string and the tail
 *   resumes inside another, and then a value can hold the head of one field and the tail of
 *   another: no field can be read with certainty past the cut.
 * - **Parses as a JSON object:** the one text the executing fields give (see the tables above and
 *   {@link mcpCommandTexts}), so a line break in a SQL argument is a real line break; the whole
 *   text when they give two or more, as an argv with an item that needs quoting does;
 *   `undefined` when they give none.
 * - **Does not parse** (an input cut at the end, or not JSON): one left-to-right scan of the
 *   text, see {@link scanTopLevelFields}. It reads the depth-1 string fields it can, decoded
 *   exactly as `JSON.parse` would, and stops at the end of the text or the first character that
 *   is not valid JSON there. Every tool reads the whole text when the scan stops before the
 *   top-level object closes, and a mapped tool also when no field was found; otherwise (the object
 *   closed, and junk follows it) the result is as for a parsed object.
 * - **Parses, but not as an object** (an array, a string, a number): the whole text for a mapped
 *   tool, `undefined` for an unmapped one.
 *
 * Known limit, which {@link mcpCommandTexts} does not have: reading the whole input when two or
 * more fields hold text matches as a checker that does not split would. A field added beside the
 * one that runs lowers matching to that level (escaped quotes and start anchors inside the JSON
 * can hide a command), never below it.
 *
 * A condition on the `content` channel does not use this: it reads the whole serialized input.
 */
export function mcpCommandText(tool: string, serialized: string): string | undefined {
  const texts = mcpCommandTexts(tool, serialized);
  if (texts.length === 0) return undefined;
  return texts.length === 1 ? (texts[0] as McpCommandText).text : serialized;
}

/** What {@link scanTopLevelFields} read before the text ended or stopped being valid JSON. */
interface Scan {
  /** The text opens a JSON object. When false, nothing else was read. */
  readonly object: boolean;
  /** The top-level object closed: the scan read every member. */
  readonly closed: boolean;
  /**
   * Each wanted field whose value closed and is a string or a container: the string decoded, the
   * array or object parsed. A field whose value is a number, a boolean or null is left out. A
   * repeated key keeps its last value, as `JSON.parse` does.
   */
  readonly complete: ReadonlyMap<string, unknown>;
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
 * strings, arrays or objects. A string is decoded exactly as `JSON.parse` decodes it: every escape
 * (`\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`, `\uXXXX`), surrogate pairs joined and a lone
 * surrogate kept as its code unit, since both fall out of appending UTF-16 code units in order.
 * Keys are decoded the same way before they are compared. An array or object is skipped like any
 * other value; then, when its member is wanted, its text is handed to `JSON.parse`, which reads it
 * once more.
 *
 * It stops at the end of the text or at the first character JSON does not allow there (a raw
 * control character in a string, a bad escape, a misplaced token, a bracket that closes the wrong
 * container, a cut marker between tokens), and reports what it had. Linear in the text: each
 * character is visited at most twice (the second time by `JSON.parse`, inside a wanted container),
 * nesting is a stack of expected closers, and the only regexes test one character, four hex digits
 * or one scalar token, none of which can backtrack.
 */
function scanTopLevelFields(text: string, wanted: readonly string[]): Scan {
  const complete = new Map<string, unknown>();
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
      const start = i;
      if (!skipValue()) break;
      if (wanted.includes(key.value)) {
        const opener = text[start];
        if (opener === "{" || opener === "[") {
          // skipValue accepts only valid JSON, so this parses; a throw would stop the scan here.
          let value: unknown;
          try {
            value = JSON.parse(text.slice(start, i));
          } catch {
            break;
          }
          complete.set(key.value, value);
        } else {
          complete.delete(key.value);
        }
      }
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
