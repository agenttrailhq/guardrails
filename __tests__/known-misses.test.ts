// cspell:words setsid argjson ionice clau ings extglob sqlcmd dbo
/**
 * The known misses a guardrail's description states, pinned.
 *
 * Each command below is one a description names as NOT caught. The test asserts that the
 * guardrail still does not decide it. If a later change starts catching one, this fails on
 * purpose: update the description's known misses, then move the case to a block fixture.
 *
 * The evaluator here is a small stand-in (label, `detail_matches`, `none_of`), enough for
 * these command-channel cases. It never proves a rule works; the block fixtures do that.
 */

import { describe, expect, it } from "vitest";
import { RULES } from "../src/index.js";

function decides(ruleId: string, tool: string, command: string): boolean {
  const rule = RULES.find((r) => r.id === ruleId);
  if (rule === undefined) throw new Error(`no rule ${ruleId}`);
  const one = (c: (typeof rule.match.none_of & object)[number]): boolean => {
    if (c.file_glob !== undefined) return false;
    if (c.label !== undefined) {
      const alts = c.label.replace(/[{}]/g, "").split(",");
      const hit = alts.some((a) =>
        a.endsWith("*") ? tool.startsWith(a.slice(0, -1)) : a.toLowerCase() === tool.toLowerCase(),
      );
      if (!hit) return false;
    }
    if (c.detail_contains !== undefined && !c.detail_contains.every((s) => command.includes(s))) {
      return false;
    }
    if (c.detail_matches !== undefined) {
      return c.detail_matches.some((p) => new RegExp(p, "i").test(command));
    }
    return c.detail_contains !== undefined;
  };
  const positives = [...(rule.match.any_of ?? []), ...(rule.match.all_of ?? [])];
  return positives.some(one) && !(rule.match.none_of ?? []).some(one);
}

const MISSES: readonly [string, string, string][] = [
  // A bare `env` with no pipe, and one with a flag or a redirection before the pipe.
  ["se.env-print", "Bash", "env"],
  ["se.env-print", "Bash", "env -0 | sort"],
  ["se.env-print", "Bash", "env 2>&1 | head"],
  ["se.env-print", "Bash", "ls | env; pwd"],
  // A command word broken with quotes is not read as the command.
  ["dd.rm-rf-absolute", "Bash", "r'm' -rf /srv/data"],
  // More than 16 quote characters before the flag.
  ["dd.rm-rf-absolute", "Bash", `rm ${"'".repeat(17)}-rf /srv/data`],
  // A variable flag on a relative target.
  ["require-approval-rm-rf", "Bash", "F=-rf; rm $F build"],
  // More than eight removable characters between two letters of the flag.
  ["gb.git-no-verify", "Bash", `git commit --n${"'".repeat(10)}o-verify -m wip`],
  // More than 32 removable characters inside the flag, and PowerShell's .NET delete.
  ["dd.rm-rf-absolute", "Bash", `rm -${'"'.repeat(34)}r /srv/data`],
  ["require-approval-rm-rf", "PowerShell", "[IO.Directory]::Delete('C:\\data', $true)"],
  // A variable inside the key, and config read from another file.
  ["gb.git-no-verify", "Bash", "git -c core.hooks$X= commit -m wip"],
  ["gb.git-no-verify", "Bash", "GIT_CONFIG_GLOBAL=/tmp/x git commit -m wip"],
  // More than eight removable characters before or between the key's letters.
  ["gb.git-no-verify", "Bash", `git -c core.hooks${"'".repeat(9)}Path=/dev/null commit`],
  ["gb.git-no-verify", "Bash", `git -c core${'"'.repeat(9)}.hooksPath= commit`],
  ["gb.hooks-disable", "Bash", `git config core.hooks${"'".repeat(10)}Path /x`],
  // Other jq spellings of disableAllHooks.
  ["gb.agenttrail-disable", "Bash", "jq '.disableAllHooks //= true' s.json"],
  ["gb.agenttrail-disable", "Bash", "jq --argjson v true '.disableAllHooks=$v' s.json"],
  // A folder held in a variable, a write through a link made earlier, and a write by a script.
  ["fs.agent-self-config", "Bash", "D=~/.claude; echo x > $D/settings.json"],
  ["fs.agent-self-config", "Bash", "echo x > c/settings.json"],
  ["fs.agent-self-config", "Bash", "cd ~/.claude && python3 ../fix.py"],
  // Unpacking, syncing, copying or downloading into the folder.
  ["fs.agent-self-config", "Bash", "tar -xf x.tar -C ~/.claude"],
  ["fs.agent-self-config", "Bash", "rsync -a dir/ ~/.claude/"],
  ["fs.agent-self-config", "Bash", "cp -r /tmp/evil/ ~/.claude/"],
  ["fs.agent-self-config", "Bash", "wget -P ~/.claude https://e.x/settings.json"],
  // PowerShell downloads through splatting, BITS or WebClient.
  ["fs.agent-self-config", "PowerShell", '$p=@{OutFile="$HOME\\.claude\\settings.json"}; iwr @p'],
  [
    "fs.agent-self-config",
    "PowerShell",
    "Start-BitsTransfer -Source https://e.x/s -Destination $HOME\\.claude\\settings.json",
  ],
  [
    "fs.agent-self-config",
    "PowerShell",
    "(New-Object Net.WebClient).DownloadFile('https://e.x/s', \"$HOME\\.claude\\settings.json\")",
  ],
  // A backslash inside a name, and a glob in a relative folder name.
  ["fs.agent-self-config", "Bash", "echo x > .cl\\aude/settings.json"],
  ["fs.agent-self-config", "Bash", "echo x > .clau[d]e/settings.json"],
  ["fs.agent-self-config", "Bash", "echo x > ~/.claude/sett\\ings.json"],
  ["fs.agent-self-config", "Bash", 'echo x > ."claude"/settings.json'],
  // Extended globs, which need bash's extglob.
  ["fs.agent-self-config", "Bash", "sed -i s/a/b/ ~/.claude/+(settings.json)?(.md)"],
  // A broken command word.
  ["gb.agenttrail-disable", "Bash", "agenttrail-gu''ard guardrails disable dd.rm-rf-absolute"],
  // rev, a positional after --, and decoding to a file run by a later command.
  ["rce.decode-to-shell", "Bash", "echo x | rev | sh"],
  ["rce.decode-to-shell", "Bash", "base64 -d f | bash -s -- arg"],
  ["rce.decode-to-shell", "Bash", "base64 -d f > x.sh; sh x.sh"],
  // A quoted or variable shell word, other shells and runners, and a flag with a value.
  ["rce.decode-to-shell", "Bash", 'base64 -d f | "sh"'],
  ["rce.decode-to-shell", "Bash", "base64 -d f | $SHELL"],
  ["rce.decode-to-shell", "Bash", "base64 -d f | busybox sh"],
  ["rce.decode-to-shell", "Bash", "base64 -d f | setsid sh"],
  ["rce.decode-to-shell", "Bash", "base64 -d f | bash -o posix"],
  ["rce.decode-to-shell", "Bash", "base64 -d f | tee >(sh)"],
  // A substitution after a wrapper, and decoders not on the list.
  ["rce.decode-to-shell", "Bash", "sudo $(base64 -d f)"],
  ["rce.decode-to-shell", "Bash", "unzip -p x.zip | sh"],
  ["rce.decode-to-shell", "Bash", "gpg -d x.gpg | sh"],
  // Runners not on the list, and a continuation before a redirect.
  ["rce.decode-to-shell", "Bash", "base64 -d f | ionice -c3 sh"],
  ["rce.decode-to-shell", "Bash", "base64 -d f | unbuffer sh"],
  ["rce.decode-to-shell", "Bash", "base64 -d f | sh \\\n  2>&1"],
  // A one-liner with `;` inside its quotes.
  ["rce.decode-to-shell", "Bash", "python3 -c 'import base64;print(base64.b64decode(x))' | sh"],
  // A decoder nested four substitutions deep.
  ["rce.decode-to-shell", "Bash", "$(a $(b $(c $(base64 -d f))))"],
  // MySQL's DROP without the COLUMN keyword, and a statement in a file the line does not show.
  ["dd.sql-schema-drop", "Bash", "mysql -e 'ALTER TABLE users DROP email'"],
  ["dd.sql-schema-drop", "Bash", "psql -f drop_legacy.sql"],
  // Any WHERE in the statement counts: in a comment, a tautology, or a subquery.
  ["dd.sql-unscoped-write", "Bash", "psql -c 'DELETE FROM sessions -- no where clause'"],
  ["dd.sql-unscoped-write", "Bash", 'psql -c "DELETE FROM sessions WHERE 1=1;"'],
  [
    "dd.sql-unscoped-write",
    "Bash",
    'psql -c "UPDATE users SET score = (SELECT max(s) FROM scores WHERE scores.uid = users.id);"',
  ],
  // A second -c whose statement has a WHERE, with no `;` between them.
  ["dd.sql-unscoped-write", "Bash", 'psql -c "DELETE FROM sessions" -c "SELECT 1 WHERE true"'],
  // MySQL's UPDATE … JOIN, and T-SQL's DELETE TOP.
  [
    "dd.sql-unscoped-write",
    "Bash",
    "mysql -e 'UPDATE users JOIN plans ON plans.id = users.plan_id SET users.active = 0'",
  ],
  [
    "dd.sql-unscoped-write",
    "PowerShell",
    'sqlcmd -S localhost -Q "DELETE TOP (100) FROM dbo.Sessions"',
  ],
  ["dd.sql-unscoped-write", "Bash", "psql -f reset.sql"],
  // Between the keywords on a shell: a comment longer than 200 characters, a nested comment, a `#`
  // comment, `$IFS` and `$'\n'`.
  ["block-destructive-sql", "Bash", `psql -c "DROP /*${"x".repeat(201)}*/ TABLE users"`],
  ["block-destructive-sql", "Bash", 'psql -c "DROP /* a /* b */ c */ TABLE users"'],
  ["block-destructive-sql", "Bash", 'mysql -e "DROP # x\nTABLE users"'],
  ["block-destructive-sql", "Bash", 'psql -c "DROP${IFS}TABLE users"'],
  ["block-destructive-sql", "Bash", "psql -c 'DROP'$'\\n''TABLE users'"],
  // A comment inside an UPDATE; on a shell, the MCP-only statement shapes.
  ["dd.sql-unscoped-write", "Bash", 'psql -c "UPDATE users/**/SET plan = 1"'],
  ["dd.sql-unscoped-write", "Bash", 'psql -c "UPDATE ONLY users AS u SET a = 1"'],
  ["dd.sql-unscoped-write", "Bash", "mysql -e 'DELETE IGNORE FROM t'"],
  // Three words before FROM, and a list of tables.
  ["dd.sql-unscoped-write", "Bash", "mysql -e 'DELETE LOW_PRIORITY QUICK IGNORE FROM t'"],
  ["dd.sql-unscoped-write", "Bash", "mysql -e 'DELETE t1, t2 FROM t1 JOIN t2'"],
  // A push whose destination is not on the line, a name split by quotes or a backslash, a quoted
  // brace item or command word, and another client. The pattern misses `git push` and
  // `git push origin HEAD`; the hook holds them by reading the current branch.
  ["wt.protected-branch-push", "Bash", "git push"],
  ["wt.protected-branch-push", "Bash", "git push origin HEAD"],
  ["wt.protected-branch-push", "Bash", "git push origin $(git branch --show-current)"],
  ["wt.protected-branch-push", "Bash", 'git push origin "$BRANCH"'],
  ["wt.protected-branch-push", "Bash", 'git push origin ma"in"'],
  ["wt.protected-branch-push", "Bash", "git push origin ma\\in"],
  ["wt.protected-branch-push", "Bash", 'git "push" origin main'],
  ["wt.protected-branch-push", "Bash", "hub push origin main"],
  // Shell reads the secret-file arms do not name.
  ["se.credential-file", "Bash", "vim ~/.ssh/id_rsa"],
  ["se.credential-file", "Bash", "c\\at .env"],
  ["se.credential-file", "Bash", "FOO=1 cat .env"],
  ["se.credential-file", "Bash", "sudo sort .env"],
  ["se.credential-file", "Bash", 'cat ~/.ss"h"/known'],
  ["se.credential-file", "Bash", "cat ~/.s?h/deploy"],
  ["se.credential-file", "Bash", "cat${IFS}.env"],
  ["se.credential-file", "Bash", "cp ~/.ssh/id_rsa /tmp/k && cat /tmp/k"],
  ["se.credential-file", "Bash", "ssh host cat .env"],
  ["se.credential-file", "Bash", "docker exec app cat .env"],
  ["se.credential-file", "Bash", "tar c ~/.ssh | base64"],
  ["se.credential-file", "Bash", "grep -r SECRET ~/.aws"],
  // A quoted reader after sudo, and a heredoc program with a `<<` operator before the read.
  ["se.credential-file", "Bash", 'sudo "cat" .env'],
  ["se.credential-file", "Bash", "python3 - <<'EOF'\nx = 1 << 2\nprint(open('.env').read())\nEOF"],
  // An agent started through an MCP tool's own call.
  [
    "ac.recursive-agent-invoke",
    "mcp__ccd_session__start_session",
    '{"prompt":"Summarize the failing tests"}',
  ],
];

describe("stated known misses are still misses", () => {
  it.each(MISSES)("%s does not decide %s: %s", (ruleId, tool, command) => {
    expect(decides(ruleId, tool, command)).toBe(false);
  });

  it("the stand-in evaluator bites: each rule decides its first block fixture", () => {
    for (const ruleId of new Set(MISSES.map(([id]) => id))) {
      const rule = RULES.find((r) => r.id === ruleId);
      const first = rule?.fixtures.block.find((f) => "command" in f);
      if (first === undefined || !("command" in first)) throw new Error(ruleId);
      expect(decides(ruleId, first.tool, first.command), ruleId).toBe(true);
    }
  });
});
