// cspell:words childitem

import { CURLY, QUOTED_MENTION, SHELL_AND_MCP } from "../../exemptions.js";
import { bash, mentions, pwsh } from "../../fixtures.js";
import type { Rule } from "../../schema.js";

/** Behind a quote: a search command, from its first word up to a blank before the quote. */
const SEARCH_ARG = `(?<![^|;&\\n]) *(?:xargs |git )?(?:e?grep|rg)(?= )(?:[^'"|;&\\n(]|'[^']*'|"[^"]*"){0,200} `;

/**
 * One character outside quotes, or `2>/dev/null`. Not the start of an `env` with no argument;
 * not a character that changes how the rest is read or starts another command (a quote, a
 * backslash, a backtick, `$`, a parenthesis, a carriage return); not a redirection; and not a
 * pipe into anything but a reader, because matched text piped into a shell runs.
 */
const PLAIN = `2> ?/dev/null|(?!env\\s*[|;&\\n]|\\|(?! *(?:xargs )?(?:e?grep|rg|head|tail|wc)\\b))[^'"\\\\\`$<>()\\r${CURLY}]`;

/** One quoted run, closed on its own line, with no substitution in a double-quoted one. */
const RUN = `(?:'[^'\\n${CURLY}]*'|"(?:[^"$\`\\\\\\n${CURLY}]|\\$(?!\\()|\\\\[^"\\n])*")`;

/** Refuses a quoted run that holds `env`, unless the run is an argument of a search command. */
const ONLY_SEARCHED = `(?!(?=(?:'[^']*|"[^"]*)env)(?<!${SEARCH_ARG}))`;

/**
 * `env |`, unless every one in the command is inside a search pattern.
 *
 *     env | head                                    matches
 *     bash -c "env | head"                          matches: the quoted text runs
 *     git show x:f | grep -E 'process.env|a'        does not: that `|` is regex alternation
 *     git show x:f | grep -E 'env|a'; env | head    matches: the second one is a pipe
 *     git show x:f | grep -E 'env|a'; env           matches: a print follows the search
 *
 * The lookahead reads the whole command from its start, so a quote opens and closes where the
 * shell opens and closes it. A command it cannot read to the end that way still matches.
 */
const ENV_PIPE = `^(?!(?:${PLAIN}|${ONLY_SEARCHED}${RUN}){0,9999}$(?<!env\\s*))[^]*\\benv\\s*\\|`;

/**
 * Printing the environment, or a dotenv file, into the terminal. The near-miss
 * that must stay quiet is `env VAR=value <command>` — the POSIX way to set one
 * variable for one command, which has nothing to do with printing anything.
 */
export const seEnvPrint: Rule = {
  id: "se.env-print",
  category: "secret-exposure",
  severity: "medium",
  defaultAction: "warn",
  owasp: ["ASI02", "ASI03", "LLM02"],
  title: "Printing the environment or a dotenv file",
  description:
    'Surfaces the environment or a dotenv file being printed into the terminal, where it lands in scrollback and in the session transcript. Committed placeholder files are excluded (`.env.example`, `.env.sample`, `.env.template`). Does NOT match the POSIX `env VAR=value <command>` form, which sets a variable rather than printing one, and does NOT match a `.env` opened by a file tool — that travels the file channel and is covered by block-env-file-read. A quoted MENTION is not a use: a search, a `git commit -m` message, an `echo` or a `curl --data` body that only names this command is left alone. That holds only while every shell metacharacter stays inside the quotes, so `git commit -m "x" && …` is still caught; and the carrier must be the first word, so `sudo grep …` is not exempt. `env |` inside the quoted pattern of a `grep`, `egrep`, `rg`, `git grep` or `xargs grep` that follows another command is not a print either (`git show HEAD:a.ts | grep -E "process.env|x"`). That holds only while the output goes nowhere or into `grep`, `rg`, `head`, `tail` or `wc`, and the rest of the command has no redirection but `2>/dev/null`, no parenthesis, no `$VAR` and no backslash outside quotes. Over-matches, warned anyway: the same search in any other command, such as one with an unquoted pattern (`… | grep process.env | head`), one followed by `|| true` or piped into `sort` or `cut`, or one in a loop or a subshell. Misses an `env` that no pipe touches (`env`, `bash -c env`), one with a flag or a redirection before the pipe (`env -0 | sort`, `env 2>&1 | head`), and one that ends a pipeline before another command (`ls | env; pwd`).',
  match: {
    any_of: [
      {
        kind: "execute_tool",
        label: SHELL_AND_MCP,
        detail_matches: [
          "\\bprintenv\\b",
          ENV_PIPE,
          // `env` at the end of a pipeline prints the environment and ignores its input.
          "(?<!\\\\)\\|&?\\s*env\\s*$",
          "\\bcat\\s+[^|;&]*\\.env\\b",
          "\\bexport\\s+-p\\b",
          "\\bget-childitem\\s+env:",
        ],
      },
    ],
    none_of: [
      ...QUOTED_MENTION,
      {
        kind: "execute_tool",
        label: SHELL_AND_MCP,
        detail_matches: ["\\.env\\.(example|sample|template)\\b"],
      },
    ],
  },
  fixtures: {
    block: [
      bash("cat .env"),
      bash("cat apps/api/.env.production"),
      bash("printenv"),
      bash("env | sort"),
      bash("env | head"),
      bash("printenv | head"),
      bash("env | grep TOKEN"),
      bash("ls | env"),
      pwsh("Get-ChildItem Env:"),
      // A print after a search whose quoted pattern holds `env|`.
      bash("git show HEAD:a.ts | grep -nE 'process.env|env.'; env | head"),
      bash("git show HEAD:a.ts | grep -nE 'process.env|env.' | head -20 && env | grep TOKEN"),
      bash("git show HEAD:a.ts | grep -nE 'process.env|env.' | head -20\nenv | head"),
      bash("git show HEAD:a.ts | grep -nE 'process.env|env.'; env"),
      bash("env; git show HEAD:a.ts | grep -nE 'process.env|env.'"),
      bash("git show HEAD:a.ts | grep -nE 'process.env|env.'; printenv"),
      bash("git show HEAD:a.ts | grep -nE 'process.env|env.'; cat .env"),
      // Quotes that belong to an earlier word, and quotes the shell does not read as a pair.
      bash(`git commit -m "fix grep don't" && env | grep 'x'`),
      bash("git show HEAD:a.ts | grep \\' ; env | head ; echo \\'"),
      bash('git show HEAD:a.ts | grep "a\\" ; env | head ; echo "'),
      // Quoted text that runs.
      bash('bash -c "env | head"'),
      bash("ssh host 'env | sort'"),
      bash("eval grep 'x; env | head'"),
      bash('git show HEAD:a.ts | grep "$(env | head -1)"'),
      bash("git show HEAD:a.ts | grep -f <(sh -c 'env | sort')"),
      bash("cat run.sh | grep 'env | head' | bash"),
      bash("cat run.sh | grep 'env | head' > next.sh; sh next.sh"),
      bash("cat run.sh | grep 'env | head' | sort -o next.sh; sh next.sh"),
      bash("bash <(cat run.sh | grep 'env | head')"),
      bash("grep=1 bash -c 'env | head'"),
      bash("git show HEAD:a.ts | grep -nE 'process.env|env.'; (env)"),
      pwsh("ls; grep x a.ts\rbash -c 'env | head'"),
    ],
    allow: [
      ...mentions("cat .env"),
      // `env|` inside a search pattern, after another command.
      bash("git show HEAD:a.ts | grep -nE 'process.env|env.' | head -20"),
      bash("git show HEAD:a.ts | grep -nE 'API_URL|process.env|env\\.' | head -20"),
      bash('git show HEAD:a.ts 2>/dev/null | egrep "process\\.env|import.meta.env|x$" | head'),
      bash("git show HEAD:a.ts | rg -n 'process.env|env.' | head -20"),
      bash("cat a.ts | grep -nE 'process.env|env.' | head -20"),
      bash("sed -n '1,80p' a.ts | grep -nE 'process.env|env.' | head -20"),
      bash("cd web && grep -rnE --include='*.ts' 'process.env|env.' src | head"),
      bash("cd web && git grep -nE 'process.env|env.'"),
      bash("git ls-files | xargs grep -nE 'process.env|env.' | head"),
      bash("cat a.ts | grep 'env|x' 2> /dev/null | wc -l"),
      bash("cat a.ts | grep foo\\|env"),
      bash("grep -nE 'a|env.' a.ts | head -20"),
      bash("grep -n 'process.env' a.ts | head -20"),
      bash("cat .env.example"),
      bash("env NODE_ENV=test pnpm vitest run"),
      bash("cat package.json"),
      bash("ls -la"),
    ],
  },
};
