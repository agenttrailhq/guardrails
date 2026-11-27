// cspell:words redirections nrtf
/**
 * Linear time on 200,000-character inputs, for the guardrails whose patterns read SQL across line
 * breaks and comments, protected-branch pushes, and shell reads of credential files.
 *
 * `redos-guard.test.ts` times every pattern on inputs of the length guard sends (8 KB). An engine
 * that is handed a longer text must still answer quickly, so these patterns are also timed on
 * inputs 25 times that size, built from the pieces each pattern scans: repeated starts, long runs
 * inside a bounded scan, and unterminated comments, quotes and redirections.
 */

import { describe, expect, it } from "vitest";
import { NO_WHERE_MCP, RULES } from "../src/index.js";

const IDS = [
  "block-destructive-sql",
  "dd.sql-schema-drop",
  "dd.sql-unscoped-write",
  "se.credential-file",
  "wt.protected-branch-push",
];

const SIZE = 200_000;
const fill = (piece: string) => piece.repeat(Math.ceil(SIZE / piece.length)).slice(0, SIZE);

const PIECES = [
  "git push ",
  "git push origin ",
  "git push o :",
  "git push o heads/",
  'git push "o" ',
  'git push -o "x" ',
  "git push o 'm*",
  '\\"',
  "cat ",
  "cat .ssh/",
  "cat ~/.ssh/id_",
  "$(",
  "$(cat ",
  "cat 2>",
  "cat 2>x ",
  "cat > x ",
  "> ",
  "<>",
  "cat <> ",
  "< ",
  "grep -x ",
  "grep '",
  "jq ",
  ".env.",
  "cat .env",
  "cd ~/.aws; ",
  "python -c ",
  "find -name .env ",
  "sudo x ",
  "env -x ",
  "/etc/",
  "-c '",
  ':"cat ',
  "drop ",
  "drop\\n",
  "/*",
  "drop /*",
  "--",
  "drop --",
  "drop #",
  "delete from ",
  "delete a b ",
  "delete\\nfrom x ",
  "update x set ",
  "update only ",
  'update \\"a',
  "update a as ",
  '"x",',
  "git \\\n ",
  "git \\\\\\n ",
  'git -C "',
  "git -c a ",
  "git.exe push ",
  "git push \\\n",
  "nice -n ",
  "env FOO=1 ",
  "python <<",
  "node <<< ",
  "git log ",
  'update "a"."b" ',
  "update a.b.c ",
  "delete on ",
  "git -c a=1 ",
  "git push --repo ",
  "git push -x ",
  "git push o\\t",
  "$(<",
  "grep --regexp=",
  "grep -e x ",
  "env -u A ",
  "-- drop\\n",
  "# drop\\n",
  "--\\r",
  "drop -- ",
  "drop -- drop\n",
  "drop /* drop */ ",
  "drop /*",
  "delete /* delete */ ",
  "sudo -E ",
  "env A=1 ",
  "grep -i ",
  "python - <<x ",
  "python <<x 1 << ",
  'sudo "',
  "git stash ",
  "git push o dev-o ",
  "./cat ",
  "a/b/c/",
  "\\\\",
  "\\n",
  "\n",
  " ",
  "; ",
];

describe("the changed guardrails stay linear on 200,000 characters", () => {
  const compiled = RULES.filter((rule) => IDS.includes(rule.id)).flatMap((rule) =>
    [...(rule.match.any_of ?? []), ...(rule.match.none_of ?? [])]
      .flatMap((condition) => condition.detail_matches ?? [])
      .map((source) => ({ id: rule.id, re: new RegExp(source, "i") })),
  );
  for (const { re } of compiled) re.test("");

  it("finds the patterns it times", () => {
    expect(new Set(compiled.map((c) => c.id))).toEqual(new Set(IDS));
  });

  it.each(PIECES.map((piece) => [JSON.stringify(piece), fill(piece)]))(
    "%s repeated: each pattern under 1 s",
    (_label, input) => {
      for (const { id, re } of compiled) {
        let best = Number.POSITIVE_INFINITY;
        for (let run = 0; run < 3; run++) {
          const start = performance.now();
          re.test(input);
          best = Math.min(best, performance.now() - start);
        }
        expect(best, `${id}: ${re.source.slice(0, 60)}`).toBeLessThan(1000);
      }
      // A linear pattern takes tens of milliseconds here, and a super-linear one takes seconds, so 1 s
      // separates them with room for a slow or busy runner. The whole sweep needs longer than the
      // default test timeout.
    },
    60_000,
  );
});

describe("the WHERE scan on serialized input", () => {
  const unscoped = new RegExp(`\\bdelete\\s+from\\b${NO_WHERE_MCP}`, "i");

  it("ends at the statement's own string value, in an object or an array", () => {
    expect(unscoped.test(JSON.stringify({ sql: "DELETE FROM s", note: "WHERE id = 1" }))).toBe(
      true,
    );
    expect(
      unscoped.test(JSON.stringify({ statements: ["DELETE FROM s"], note: "WHERE id = 1" })),
    ).toBe(true);
  });

  it("sees a WHERE in the same value, after an escaped quote or a line break", () => {
    expect(unscoped.test(JSON.stringify({ sql: 'DELETE FROM "s" WHERE id = 1' }))).toBe(false);
    expect(unscoped.test(JSON.stringify({ sql: "DELETE FROM s\nWHERE id = 1" }))).toBe(false);
  });
});
