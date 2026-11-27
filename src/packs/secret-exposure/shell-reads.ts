// cspell:words accesstokens hexdump gshadow netrc pypirc npmrc pkcs pkey keystore msal busybox readall chdir pushd nohup redirections nrtf doas stdbuf
/**
 * Shell commands that print a file holding a credential: the command-channel half of
 * `se.credential-file`.
 *
 * A file counts as read when a reader tool names it as an operand, in the same command, with the
 * reader in command position: at the start of the text or of a JSON value or line, after `;`, `&`,
 * `|`, `(`, a backtick, `{`, `!`, `$(` or `-c '`, or after a word that runs the next word (`sudo`,
 * `xargs`, `env`, `then`, `timeout 5` and others). A reader that only appears inside a sentence
 * (`git commit -m "never cat .env"`) is not in command position. These patterns do not take the
 * shared quoted-mention exemption, because that exemption treats `cat`, `head` and `grep` as
 * read-only, and reading is exactly what is matched here.
 *
 * A redirection is skipped as a whole, so the file it writes is never read as an operand
 * (`cat .env.example > .env`). A search or filter tool (`grep`, `rg`, `jq`, `awk`, `sed`) reads a
 * file only after its first operand, which is its pattern or filter, so `grep -rn "process.env" src`
 * names no file.
 */

/** The longest pattern a condition accepts; `schema.ts` holds the same limit. */
const LIMIT = 320;

/**
 * Join `alternatives` into as few patterns as fit {@link LIMIT}: each is `${head}(?:a|b|…)`,
 * filled in order until the next alternative would not fit.
 */
function packed(head: string, alternatives: readonly string[]): string[] {
  const room = LIMIT - head.length - "(?:)".length;
  const groups: string[][] = [];
  let current: string[] = [];
  let used = 0;
  for (const alt of alternatives) {
    if (alt.length > room)
      throw new Error(`a secret-read pattern does not fit: ${head.slice(0, 40)}`);
    const cost = current.length > 0 ? alt.length + 1 : alt.length;
    if (current.length > 0 && used + cost > room) {
      groups.push(current);
      current = [];
      used = 0;
    }
    used += current.length > 0 ? alt.length + 1 : alt.length;
    current.push(alt);
  }
  if (current.length > 0) groups.push(current);
  return groups.map((group) => `${head}(?:${group.join("|")})`);
}

/** A command start: the start of the text, a separator, `{`, `!`, `$(`, `-c '…'`, a JSON line or value start. */
const AT_START = '(?:^|[;&|(`{!]|\\n|\\\\[nrt]|\\$\\(|-\\w{0,4}c\\s{1,4}["\']|:")';

/** Blanks, then an optional absolute path to the tool (`/bin/cat`). */
const TOOL_PATH = "\\s{0,8}(?:/\\S{0,40}/)?";

/** Where a reader may stand: a command start, or after a word that runs the next word. */
const ANCHORS = [
  // At a command start the tool may also be a relative path (`./cat`, `bin/cat`).
  `${AT_START}\\s{0,8}(?:[^\\s/]{0,40}/){0,8}`,
  "\\b(?:xargs|exec|then|do|else|time|nohup|busybox|command)\\s" + TOOL_PATH,
  // A word that takes its own options and arguments before the command it runs: any number of them,
  // not across a separator or another of the same words, so the scans from two of them never
  // overlap. The word may not follow a word character, `.`, `/` or `-` (`.env` is not `env`).
  ...["sudo", "doas", "env", "nice", "timeout", "stdbuf"].map(
    (word) =>
      `(?<![\\w./-])${word}\\b(?:\\s(?![("']?${word}\\b)[^\\s;&|()]{1,200})*?\\s${TOOL_PATH}`,
  ),
];

/** The common tools that print a file named as an operand: read at every anchor, for every file. */
const READER = "(?:cat|less|more|head|tail|bat|gc|get-content|type)\\b";

/** Other tools that print or encode a file: read at a command start, for the core files. */
const OTHER_READERS = [
  "(?:tac|nl|paste|sort|uniq|cut|diff|cmp|dd)\\b",
  "(?:xxd|od|hexdump|strings|base(?:64|32)|select-string)\\b",
  "git\\s{1,4}(?:show|cat-file|log|diff)\\b",
  "openssl\\s{1,4}(?:rsa|pkey|ec|pkcs12)\\b",
];

/** Flags, then the first operand of a search or filter tool, which is its pattern or filter. */
const FILTER_OPERAND =
  "(?:\\s{1,200}-\\S{1,200})*\\s+(?:'[^']{0,99}'|\"[^\"]{0,99}\"|[^\\s;&|'\"-]\\S{0,99})(?=\\s)";
/** A search given its pattern by a flag (`-e x`, `--regexp=x`, `-f file`): every later operand is a file. */
const PATTERN_FLAG = "(?:\\s{1,200}-\\S{1,200})*?\\s+(?:--regexp|--file|-[ef])(?:=|\\s+)?\\S{1,99}";
const FILTERS = [
  `(?:jq|[ef]?grep|rg|ag)${FILTER_OPERAND}`,
  `(?:g?awk|sed)${FILTER_OPERAND}`,
  `(?:[ef]?grep|rg)${PATTERN_FLAG}`,
];
const FILTER_ANCHORS = [
  '(?:^|[;&|(`\\n]|\\\\[nrt]|\\$\\(|:")\\s{0,8}',
  "-\\w{0,4}c\\s{1,4}[\"']\\s{0,4}",
];

/**
 * The rest of the same command up to the file: no separator or line break. A redirection
 * (`2>/dev/null`, `>&2`, `&>log`, `> out`) is skipped with its target. Each alternative starts with a
 * different character, so the scan has one parse.
 */
const SCAN = "(?:[^;&|\\n>]|&?>{1,2}&?\\s{0,4}[^\\s;&|<>]{1,99}(?![^\\s;&|)])){0,200}?";

/** The character before a path: the start, a blank, a quote, `=`, `<`, `:`, a slash, `{` or `,`. */
const B = "(?:^|[\\s\"'=<:\\\\/{,])";
/** The end of a whole name. */
const E = "(?![^\\s;&|)\"'])";
/** A path separator, also written doubled as in serialized JSON. */
const S = "[/\\\\]{1,2}";

/** Anything under `.ssh/`, except `config`, `known_hosts`, `authorized_keys` and `*.pub` as whole names. */
const SSH = `\\.ssh["']?${S}(?!(?:config|known_hosts|authorized_keys|[^\\s;&|<>"'{},/]{0,40}\\.pub)${E})`;
/** A dotenv file, up to three suffixes, unless it is a template or source file. */
const DOTENV = `${B}\\.env(?:\\.(?!example|sample|template|dist|md|[jt]s|mjs|py)[\\w-]{1,40}){0,3}(?![\\w./-])`;
const AWS = `\\.aws${S}(?:credentials|sso${S}cache|cli${S}cache)(?![\\w.-])`;
const KUBE = `\\.kube${S}config(?![\\w.-])`;
const DOCKER = `\\.docker${S}config\\.json(?![\\w.-])`;
const KEY_FILE = "[\\w-]\\.(?:pem|key|p12|pfx|jks|keystore)(?![\\w.-])";

/** Files named with a folder or a distinctive name, so a search's pattern operand is never one of them. */
const FILES = [
  SSH,
  DOTENV,
  AWS,
  KUBE,
  DOCKER,
  `\\.config${S}gcloud${S}`,
  `\\.azure${S}(?:accesstokens|msal_token)`,
  `${B}\\.(?:netrc|git-credentials|npmrc|pypirc)(?![\\w.-])`,
  KEY_FILE,
  "/etc/(?:g?shadow-?|sudoers)(?![\\w.-])",
  "/etc/sudoers\\.d/",
  "/etc/ssh/ssh_host_\\w{0,20}key(?![\\w.-])",
  "/etc/(?:ssl|pki/tls)/private/",
  "/etc/kubernetes/(?:[\\w-]{1,40}\\.conf|pki/)",
  "/etc/rancher/k3s/k3s\\.yaml",
  `\\.git${S}config(?![\\w.-])`,
  "\\.(?:mcp|claude)\\.json(?![\\w.-])",
  `\\.claude${S}settings\\.local\\.json`,
  `\\.cursor${S}mcp\\.json`,
  `\\.codex${S}config\\.toml`,
];

/** Bare names a file reader may name: an SSH key file name, and `<name>.env`. */
const NAMES = [
  `${B}id_(?:rsa|dsa|ecdsa|ed25519|[*?{])(?![\\w-]|\\.(?:pub|md|txt)\\b)`,
  "[\\w-]\\.env(?![\\w./-])",
];

/** The files the other readers are checked for. */
const CORE = [SSH, DOTENV, AWS, KEY_FILE, ...NAMES];

/** The files an inline program is checked for. */
const INLINE = [SSH, DOTENV, AWS, KUBE, DOCKER];

function build(): string[] {
  const out: string[] = [];
  for (const anchor of ANCHORS)
    out.push(...packed(`${anchor}${READER}${SCAN}`, [...FILES, ...NAMES]));
  for (const reader of OTHER_READERS) out.push(...packed(`${ANCHORS[0]}${reader}${SCAN}`, CORE));
  // After a pattern operand the folder name is read without a quote, because the operand itself
  // may end in one.
  const afterFilter = FILES.map((file) =>
    file === SSH ? file.replace("\\.ssh[\"']?", "\\.ssh") : file,
  );
  for (const anchor of FILTER_ANCHORS)
    for (const filter of FILTERS) out.push(...packed(`${anchor}${filter}${SCAN}`, afterFilter));
  // A read redirection, `<` or `<>`, from any of the files; the path may follow `<` or `<>` directly
  // (`$(<.env)`).
  out.push(
    ...packed(
      "(?:^|[^<])<>?\\s{0,4}[\"']?[^\\s;&|<>]{0,200}?",
      [...FILES, ...NAMES].map((file) => file.replace("{,]", "{,>]|(?<=<)")),
    ),
  );
  // An interpreter given its program inline, and .NET file reads.
  out.push(
    ...packed(
      "(?:\\b(?:python[\\d.]{0,4}|node|ruby|perl|bun)(?:\\s{1,4}-[\\w-]{1,20}){0,4}\\s{1,4}(?:-\\w{0,3}[ecp]|--eval|--print)|\\bdeno\\s{1,4}eval)\\s[^\\n]{0,300}?",
      INLINE,
    ),
  );
  // An interpreter that reads its program from a heredoc or a here-string.
  out.push(
    ...packed(
      "\\b(?:python[\\d.]{0,4}|node|ruby|perl|bun|deno)\\b[^;&|\\n]{0,40}<<(?:(?!<<)[\\s\\S])*?",
      INLINE,
    ),
  );
  out.push(...packed("\\]::readall(?:text|lines|bytes)\\b[^\\n]{0,300}?", INLINE));
  // `cd` into a credentials folder, then a reader of the file by its bare name.
  out.push(
    `\\b(?:cd|pushd|chdir|set-location|sl)\\s{1,4}["']?[^\\s;&|]{0,200}\\.(?:aws|kube|docker|config[/\\\\]gcloud)["'/\\\\]{0,3}\\s{0,4}(?:&&|;|\\|\\||\\n)[^\\n]{0,300}?\\b(?:cat|head|tail|less|more|jq|gc|type)\\b[^;&|\\n>]{0,200}?${B}(?:credentials|config(?:\\.json)?|application_default_credentials\\.json)(?![\\w.-])`,
  );
  // `find` naming the file, then printing each file it finds.
  out.push(
    "\\bfind\\b[^;&|\\n]{0,150}?-i?(?:name|path)\\s{1,4}[\"']?[^\\s\"']{0,40}(?:\\.env|id_|\\.pem|credentials)[^;&|\\n]{0,100}?(?:-exec\\s{1,4}(?:cat|head|tail|base64|less)\\b|\\|\\s{0,4}xargs(?:\\s{1,4}-\\S{1,9}){0,3}\\s{1,4}(?:cat|head|tail|base64)\\b)",
  );
  return out;
}

/** Every shell-read pattern, each at most {@link LIMIT} characters. */
export const SHELL_READ_PATTERNS: readonly string[] = Object.freeze(build());
