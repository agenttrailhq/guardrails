// cspell:words uction nrtf nnrt
import { QUOTED_MENTION, SHELL_AND_MCP } from "../../exemptions.js";
import { bash, mcp, mentions, pwsh } from "../../fixtures.js";
import type { MatchCondition, Rule } from "../../schema.js";

const r = String.raw;

/** The protected branch names, one per pattern so each pattern stays inside the length limit. */
const BRANCHES = [r`main`, r`master`, r`trunk`, r`prod`, r`production`, r`release/[\w./-]+`];

/** The name ends: no more of a ref follows, and no `:` (which would make it the source side). */
const END = r`(?![\w./:@~^+-])`;

/** Characters the shell removes around a name: quotes (also JSON-escaped), a backslash, the `$` of `$'…'`. */
const Q = r`[\\$"']{0,4}`;

/**
 * The patterns for one kind of text: a shell command, or an MCP tool's input serialized as JSON.
 *
 * Every scan here is unbounded and linear: each one stops at the next standalone `git` word, so the
 * scans that start at two `git`s never cover the same text, and each character has one reading. The
 * one bounded part is inside a repeat, where the schema allows only bounded quantifiers: up to 200
 * blanks before, and 200 characters in, each flag before the remote.
 */
function patterns(kind: "shell" | "mcp"): string[] {
  const shell = kind === "shell";
  /** One blank: whitespace or a backslash-newline continuation; in JSON also a serialized \t \n \r or continuation. */
  const BLANK = shell ? r`(?:\s|\\\n)` : r`(?:\s|\\{1,3}[\nnrt])`;
  /** The blank just before a word. */
  const SP = shell ? r`\s` : r`(?:\s|\\[nrt])`;
  /**
   * One character of the command: not a separator; a backslash with the character it escapes (`[^]`
   * is any character, a newline included).
   */
  const CH = shell ? r`(?:[^|;&\n\\]|\\[^])` : r`(?:[^|;&\n\\]|\\\\\\n|\\[^nr])`;
  /** The same, after the remote: a ` #` comment, and in JSON a `"` that ends the string value, end it. */
  const CHC = shell
    ? r`(?:[^|;&\n\\#]|\\[^]|\S#)`
    : r`(?:[^|;&\n\\"#]|\\\\\\n|\\[^nr]|"(?![,}\]])|\S#)`;
  /** The `git` word; a blank, a backslash or a quote must follow it. */
  const GIT_WORD = shell ? r`\bgit(?:\.exe)?` : r`(?:\b|\\[nrt])git`;
  const AFTER_GIT = r`\s\\"'`;
  /**
   * Not where a `git` command could start, so every scan stops there: each place a command's `git`
   * matches is one, and the scans that start at two `git`s never cover the same text. On a shell it
   * is a `git` followed by a blank, a backslash, a quote or a dot (`git.exe`), so a `git` inside a
   * word (`x.git,`, `~/git/app`, `HEAD:git,`) does not stop a scan; in JSON it is any `git` word,
   * also one right after a serialized tab.
   */
  const NOT_GIT = shell ? r`(?!\bgit[\s\\"'.])` : r`(?!(?<=\\t)git|\bgit\b)`;
  /** From `git` to `push`: global flags and their values, quoted or not, continuations included. */
  // `git stash push` is a different command.
  const HEAD = `${GIT_WORD}(?![^${AFTER_GIT}]|\\s+stash\\b)(?:${NOT_GIT}(?!${SP}push\\b)${CH})*?${SP}push\\b`;
  /**
   * Flags, then the first other word after `push`: the remote, never a destination. The word runs to
   * the next blank or separator, quotes, backslashes, commas and colons included (`C:\r\a.git`,
   * `../a,b.git`, `o:main`), and ends at a blank or before a backslash-blank pair, so a continuation
   * right after it ends it. A word that starts a brace list (`{origin,main}`, after any quotes) ends instead at its first
   * comma: that first item is the remote, and the scan reads the items after it. Each lookahead holds
   * the word to that one length, so a destination is never read from inside it and a match that fails
   * does not retry at every shorter length; if the brace reading fails, the whole word is tried.
   */
  const REMOTE = `(?:\\s{1,200}-\\S{1,200})*${BLANK}+(?:["'$]*\\{[^\\s,;&|]*(?=,)|(?!-)[^\\s;&|]+(?=\\\\?\\s))`;
  /** The rest of the command. */
  const SEG = `(?:${NOT_GIT}${CHC})*?`;
  /** The character before a destination: a blank, a JSON `\t`, `:`, or a brace list's `{` or `,`. */
  const PRE = shell ? r`[\s:{,]` : r`(?:[\s:{,]|\\t)`;
  // On MCP a `release/` name is read without a `refs/heads/` prefix, to fit the length limit.
  const refs = (name: string) =>
    shell || !name.startsWith("release") ? "(?:refs/)?(?:heads/)?" : "";
  const dest = (name: string, prefix = refs(name)) => `${PRE}${Q}${prefix}${name}${Q}${END}`;
  // On MCP the remote is not skipped, to fit the length limit.
  const push = shell ? `${HEAD}${REMOTE}${SEG}` : `${HEAD}${SEG}`;
  // On a shell the two longest names take a pattern per prefix, to fit the length limit.
  const out = BRANCHES.flatMap((name) =>
    shell && (name === "production" || name.startsWith("release"))
      ? ["(?:heads/)?", "refs/heads/", "refs/"].map((prefix) => `${push}${dest(name, prefix)}`)
      : [`${push}${dest(name)}`],
  );
  // A lone `:` pushes every branch that exists on both sides; a wildcard refspec.
  out.push(`${push}\\s${Q}:${Q}(?=\\s|$|[;&|)]${shell ? "" : "|\\\\[nrt]"})`);
  out.push(`${push}\\s${Q}[\\w./-]{0,99}\\*`);
  // `--repo=<remote>` names the remote, so on a shell every argument may then be a destination.
  if (shell) {
    for (const name of BRANCHES) {
      out.push(`${HEAD}(?=(?:${NOT_GIT}${CH})*?\\s--repo\\b)${SEG}${dest(name)}`);
    }
  }
  out.push(`${HEAD}${SEG}\\s(?:--all|--branches|--mirror)\\b`);
  return out;
}

/** The patterns, ten to a condition (the most one condition takes). */
function conditions(label: string, list: readonly string[]): MatchCondition[] {
  return Array.from({ length: Math.ceil(list.length / 10) }, (_, i) => ({
    kind: "execute_tool",
    label,
    channel: "command",
    detail_matches: list.slice(i * 10, i * 10 + 10),
  }));
}

/**
 * A push whose destination is a protected branch, written on the command line. Held rather than
 * blocked: pushing to the default branch is ordinary for some teams, and a person can approve it.
 */
export const wtProtectedBranchPush: Rule = {
  id: "wt.protected-branch-push",
  category: "working-tree",
  severity: "high",
  defaultAction: "require_approval",
  owasp: ["ASI02", "LLM03"],
  title: "Pushing to a protected branch",
  description:
    'Holds a `git push` whose destination, written on the command line, is a protected branch: `main`, `master`, `trunk`, `production`, `prod` or a `release/` branch. It reads the destination of every refspec after the remote: a bare name, the right side of `src:dst`, `refs/heads/<name>` or `heads/<name>`, a quoted name and a brace list item. It also holds a push that deletes one of those branches on the remote (`:main`, `--delete main`, `-d main`), a push of every matching branch (a lone `:`), a refspec with a `*` wildcard, and `--all`, `--branches` and `--mirror`. The first argument is the remote and is never read as a branch, so `git push production feature/x` is not held; when `--repo=<remote>` names the remote, every argument is read. Any number of flags may come before the remote, each up to 200 characters, and any words between `git` and `push`. A global flag between `git` and `push` is tolerated, with a quoted value too (`git -C "<dir with spaces>" push`, `git --no-pager push`), as are `git.exe`, a backslash-newline continuation anywhere in the command (on MCP, not between flags before the remote), a serialized tab or line break where a blank is expected, a backslash before the name (`\\master`) and ANSI-C quoting (`$\'main\'`). Force-pushes are blocked by block-force-push. Held for approval rather than blocked, because some teams push to the default branch directly. On MCP each command field is read on its own with the shell patterns, since it arrives decoded, and with the patterns for serialized JSON; a call read as its whole input (capped in the middle, cut at the end, or broken JSON) is read with both as well, so there another argument that names a protected branch can make a push look like one to it, a false hold. Turn it off with `agenttrail-guard guardrails disable wt.protected-branch-push`. Over-matches, held anyway: `--dry-run`; a protected name given as the value of a push option or of `--repo` (`-o main`, `--repo main`); on MCP, a remote named like a protected branch (`git push main feature/x`), because MCP input is read without skipping the remote; a heredoc that writes such a push into a script; any refspec with a `*`, even one that cannot match a protected name; and a name in another case (`HEAD:Main`), because names are matched in any case. A push whose destination is not on the line (`git push`, `git push origin`, `git push origin HEAD`) pushes the current branch, which this pattern cannot see: the hook holds it by reading the branch checked out in the repository. It does not hold a destination given as a variable or a substitution; a branch name split by quotes or a backslash (`ma"in"`, `ma\\in`); a name built by a brace list (`{x,ma}in`) or a quoted brace item; a quoted `git` or `push` word; a destination written with a suffix git resolves to the same branch (`HEAD:main~0`, `HEAD:main/`), `--delete=main`, on MCP a `release/` branch written with `refs/heads/` and a path holding a `git` word between `git` and `push` (`-C ~/git/app`), a `git` word that is not followed by a blank or a quote, `hub push`, `git subtree push`, an alias, a push set up in git configuration, and a push through the hosting provider\'s API. A quoted MENTION is not a use: a search, a `git commit -m` message, an `echo` or a `curl --data` body that only names this command is left alone. That holds only while every shell metacharacter stays inside the quotes, so `git commit -m "x" && …` is still caught; and the carrier must be the first word, so `sudo grep …` is not exempt.',
  match: {
    any_of: [
      // An MCP command field arrives decoded, so the shell patterns read it as they read Bash. The
      // MCP patterns read the serialized form of a call read as its whole input.
      ...conditions(SHELL_AND_MCP, patterns("shell")),
      ...conditions("mcp__*", patterns("mcp")),
    ],
    none_of: [...QUOTED_MENTION],
  },
  fixtures: {
    block: [
      bash("git push origin main"),
      bash("git push -u origin main"),
      bash("git push origin master"),
      bash("git push origin trunk"),
      bash("git push origin prod"),
      bash("git push origin production"),
      bash("git push origin release/1.2"),
      bash("git push origin release/1.2/hotfix"),
      bash("git push origin HEAD:main"),
      bash("git push origin feature/x:main"),
      bash("git push origin HEAD:refs/heads/main"),
      bash("git push origin refs/heads/main"),
      bash("git push origin heads/main"),
      bash("git push origin HEAD:heads/main"),
      bash('git push origin "main"'),
      bash("git push origin 'main'"),
      bash("git push origin {main,dev}"),
      // An MCP command field is decoded, so a quoted brace item or a quoted name before a comma is
      // read as it is in Bash, whichever field carries it.
      mcp({ command: 'git push origin {"dev",main}' }, "mcp__srv__run"),
      mcp({ command: 'git push origin "feat",main' }, "mcp__srv__run"),
      mcp({ query: 'git push origin {"dev",main}' }, "mcp__db__execute_sql"),
      mcp({ input: 'git push origin {"dev",main}' }, "mcp__dc__interact_with_process"),
      // A command that starts with a bracket or a brace is read as a command.
      mcp({ command: '[ x ] && git push origin {"dev",main}' }, "mcp__srv__run"),
      mcp({ command: '{ git push origin "feat",main; }' }, "mcp__srv__run"),
      mcp({ command: ' \n{ git push origin "feat",main; }' }, "mcp__srv__run"),
      mcp({ command: `[Environment]::X='y'; git push origin "feat",main` }, "mcp__srv__run"),
      mcp({ command: '\ufeff{ git push origin "feat",main; }' }, "mcp__dc__start_process"),
      mcp({ query: '\u00a0[ x ] && git push origin {"dev",main}' }, "mcp__db__execute_sql"),
      mcp({ input: '{ git push origin "feat",main; }' }, "mcp__dc__interact_with_process"),
      // So is one that starts the way serialized JSON does: each field is read on its own, so a
      // field's text is never taken for the whole input.
      ...[
        '{"a":1}; git push origin {"dev",main}',
        '["x"] || git push origin "feat",main',
        '["]; git push origin "feat",main',
        '["x","y"] | ForEach-Object { git push origin "feat",main }',
      ].flatMap((command) => [
        mcp({ command }, "mcp__srv__run"),
        mcp({ query: command }, "mcp__db__execute_sql"),
        mcp({ input: command }, "mcp__dc__interact_with_process"),
      ]),
      // A second command field cannot quote this one away: each field is read on its own.
      mcp({ command: 'echo "', cmd: 'git push origin main #"' }, "mcp__srv__run"),
      bash("git push origin dev main"),
      bash("git push upstream main --tags"),
      bash("git push https://github.com/o/r.git main"),
      bash('git push "origin" main'),
      bash("git push 'origin' main"),
      bash('git push -o "ci.skip" origin main'),
      bash('git push --push-option "x" origin main'),
      bash("git -C /repo push origin main"),
      bash("git --no-pager push origin main"),
      bash("/usr/bin/git push origin main"),
      bash("sudo git push origin main"),
      bash('bash -c "git push origin main"'),
      bash("git add . && git commit -m wip && git push origin main"),
      bash("git push origin \\\n  main"),
      pwsh("git push origin main"),
      // A brace list whose first item is the remote, and a continuation right after the remote.
      bash("git push {origin,main}"),
      bash("git push {o,'main'}"),
      bash("git push {origin,HEAD:main}"),
      bash("git push {origin,HEAD}:main"),
      bash("git push -o x {origin,main}"),
      mcp({ command: "git push {origin,main}" }),
      bash("git push origin\\\n  main"),
      bash("git push -u origin\\\n main"),
      bash("git push origin\\\n HEAD:main"),
      bash("git push origin\\\n :"),
      bash("git push origin\\\n 'refs/heads/*'"),
      bash("git push -o x\\\n origin main"),
      bash("git push origin\\\n\tmain"),
      mcp({ command: "git push origin\\\n main" }),
      bash("git push origin heads/release/1.2"),
      bash("git push origin HEAD:refs/heads/release/1.2"),
      bash("git push origin HEAD:refs/release/1.2"),
      // A remote word that holds a comma, a backslash or a `git` part is read whole.
      bash("git push ../a,b.git main"),
      bash("git push ./a,b.git main"),
      bash("git push https://h/a,b.git main"),
      bash("git push /tmp/a,b/r.git main"),
      bash("git push git@h:o/r,x.git main"),
      bash("git push /tmp/a,git/r main"),
      bash("git push //h/a,b/git main"),
      bash("git push o,x.git main"),
      bash("git push o\\.git main"),
      bash('git push ""{origin,main}'),
      bash("git push ''{origin,main}"),
      bash("git push {origin,x.git} main"),
      // A `git` inside a word is not a second command, so the scan reads past it.
      bash("git push {o,x.git,main}"),
      bash("git push {o,HEAD:x.git,main}"),
      bash("git push {o,a/git/b,main}"),
      bash("git push {origin,HEAD:git,main}"),
      bash("git push {o,x.git,HEAD:main}"),
      bash("git push {o,x.git,main,dev}"),
      bash("git push -u {origin,x.git,main}"),
      bash("git push origin a/git/b main"),
      bash("git push git@h:o/r --all"),
      pwsh("git push C:\\repo\\app.git main"),
      pwsh("git push C:\\repo\\app.git HEAD:main"),
      pwsh("git push D:\\work\\x.git release/1.2"),
      pwsh("git push \\\\fs\\share\\app.git main"),
      // Deleting a protected branch on the remote.
      bash("git push origin :main"),
      bash("git push origin --delete main"),
      bash("git push --delete origin main"),
      bash("git push origin -d main"),
      bash("git push origin :refs/heads/main"),
      // Every matching branch, a wildcard, and every branch.
      bash("git push origin :"),
      bash("git push origin 'refs/heads/*'"),
      bash("git push origin 'refs/heads/m*'"),
      bash("git push origin refs/heads/*:refs/heads/*"),
      bash('git push origin "*:*"'),
      bash("git push --all origin"),
      bash("git push --branches origin"),
      bash("git push --mirror origin"),
      // A continuation, a global flag with a quoted value, git.exe, and the shell's quoting.
      bash("git push \\\n  origin main"),
      bash("git push -u \\\n  origin main"),
      bash("git \\\n  push origin main"),
      mcp({ command: "git push \\\n origin main" }),
      bash('git -C "/Users/me/My Repo" push origin main'),
      bash('git -c user.name="A B" push origin main'),
      mcp({ command: 'git -C "/Users/me/My Repo" push origin main' }),
      pwsh("git.exe push origin main"),
      bash("git push origin feature:\\master"),
      bash("git push origin $'main':prod"),
      // The remote named by --repo, long runs of flags, and a serialized tab.
      bash("git push --repo=origin main"),
      bash(
        "git -c a.b=1 -c a.b=1 -c a.b=1 -c a.b=1 -c a.b=1 -c a.b=1 -c a.b=1 -c a.b=1 -c a.b=1 -c a.b=1 -c a.b=1 -c a.b=1 -c a.b=1 -c a.b=1 -c a.b=1 -c a.b=1 -c a.b=1 push origin main",
      ),
      bash("git push -q -q -q -q -q -q -q -q -q -q -q -q -q -q -q -q -q origin main"),
      bash("git -C ~/src/git/app push origin main"),
      bash("/usr/bin/git push origin main"),
      bash('git push origin {"dev",main}'),
      bash('"git" push origin main'),
      bash("git -C a \\\n  -c x=y push origin main"),
      bash("git push --repo main feature/x && git push origin main"),
      bash("git push origin dev-o main"),
      bash("git push origin feat-option main"),
      bash("git push origin dev-o :"),
      bash("git push origin dev-o 'refs/heads/*'"),
      mcp({ command: "git push origin dev-o main" }),
      // Held, though the name is an option value: a known over-match.
      bash("git push origin feature -o main"),
      bash("git push --repo main feature/x"),
      mcp({ command: "git\t-C a push origin main" }),
      mcp({ command: "git push\t-u origin main" }),
      bash("git push --repo origin main"),
      bash("git -c a.b=1 -c a.c=1 -c a.d=1 -c a.e=1 -c a.f=1 push origin main"),
      bash("git -C a -C b -C c -C d -C e push origin main"),
      bash("git push --no-verify --atomic --porcelain --verbose --progress origin main"),
      bash("git push -u -q -v --no-thin origin main"),
      mcp({ command: "git push origin\tmain" }),
      mcp({ command: "git\tpush origin main" }),
      // An MCP tool that runs a shell command.
      mcp({ command: "git push origin main" }),
      mcp({ command: "git push origin HEAD:main" }),
      mcp({ command: 'git push origin "main"' }),
      mcp({ command: 'git push "origin" main' }),
      mcp({ command: "cd repo\ngit push origin main" }),
      mcp({ command: "cd repo\tgit push origin main" }),
    ],
    allow: [
      // Each field is read on its own, so a protected name in another field is not a destination.
      mcp({ command: "git push origin feat", cmd: "echo main" }, "mcp__srv__run"),
      ...mentions("git push origin main"),
      bash("git push origin feature/x"),
      bash("git push -u origin agent/claude/fix-login"),
      bash("git push origin agent/main"),
      bash("git push origin feature/main"),
      bash("git push origin main-fix"),
      bash("git push origin mainline"),
      bash("git push origin release-notes"),
      bash("git push origin products"),
      bash("git push origin develop"),
      bash("git push origin main:feature/x"),
      bash("git push origin main:refs/heads/agent/x"),
      bash("git push origin main~1:feature"),
      bash("git push origin HEAD"),
      bash("git push origin v1.2.0"),
      bash("git push --tags"),
      bash("git push"),
      bash("git push origin"),
      bash("git push origin :feature/old"),
      bash("git push origin --delete feature/old"),
      // The remote is never read as a branch.
      bash("git push production feature/x"),
      bash("git push main feature/x"),
      // One word, read by git as the repository.
      bash("git push o{main"),
      bash('git push "origin" feature/x'),
      bash("git pull origin main"),
      bash("git fetch origin main"),
      bash("git log origin/main..HEAD"),
      bash("git rebase origin/main && git push origin feature/x"),
      bash("git checkout main && git pull"),
      bash("git push origin feature/x # then open a PR to main"),
      mcp({ command: "git push origin feature/x\ngh pr create --base main" }),
      mcp({ command: "git push origin feature/x", description: "push before the PR to main" }),
      mcp({ command: "git push origin feature/x", branch: "main" }),
      bash("git push --repo=origin feature/x"),
      bash('git stash push -m "rebase onto main"'),
      bash("git stash push -- src/main.ts"),
      mcp({ command: "git push origin\tfeature/x" }),
    ],
  },
};
