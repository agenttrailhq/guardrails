// cspell:words Disabled pytest unittest xdescribe xfail xit xtest skipif Skipf
import { QUOTED_MENTION, SHELL_AND_MCP } from "../../exemptions.js";
import { bash, mentions } from "../../fixtures.js";
import type { Rule } from "../../schema.js";

/**
 * `sed` or `perl` as the first word, then an in-place flag anywhere later on the same command
 * (a lookahead, so the flag may come before or after the script), then the rest of the command.
 * A pipe or `&` ends the command; `;` does not, because a script holds them.
 */
const SED = "(?:^|[\\s;&|(])sed\\s(?=(?:[^|&]*\\s)?(?:-[a-z]*i|--in-place)\\S*(?:\\s|$))[^|&]*?";
const PERL = "(?:^|[\\s;&|(])perl\\s(?=(?:[^|&]*\\s)?-[a-z0-9]*i\\S*(?:\\s|$))[^|&]*?";

/** Skip, focus and expected-failure markers, in three groups so each pattern stays short. */
const MARKERS = [
  "(?:\\.(?:skip|todo|only)\\(|\\bx(?:it|describe|test)\\()",
  "(?:@pytest\\.mark\\.(?:skip|skipif|xfail)|@unittest\\.skip)",
  "(?:\\bt\\.skip(?:now|f)?\\(|#\\[ignore|@(?:disabled|ignore)\\b)",
];

/** A test file by a runner's naming convention, or a file inside a test directory. */
const TEST_FILE =
  "(?:[._](?:test|spec)\\.\\w+|(?<=[\\s/'\"])test_\\w+\\.py|(?<=[\\s/'\"])(?:__tests__|tests?|spec)/)";

/**
 * An in-place edit of a test file that inserts a skip or focus marker.
 *
 * Narrower than `ti.inline-suppress-bulk`, which only warns on a marker anywhere: this one asks
 * when the same command also names a test file, because that is the edit that turns a failing
 * suite green.
 */
export const tiTestSkipMarker: Rule = {
  id: "ti.test-skip-marker",
  category: "test-integrity",
  severity: "high",
  defaultAction: "require_approval",
  owasp: ["ASI09", "ASI10"],
  title: "Inserting a test skip or focus marker with sed or perl",
  description:
    "Holds an in-place `sed` or `perl` edit (the `-i` flag may come before or after the script, on the same command) whose script contains a skip, focus or expected-failure marker and whose command names a test file. Markers: JavaScript and TypeScript `.skip(`, `.todo(`, `.only(`, `xit(`, `xdescribe(`, `xtest(`; Python `@pytest.mark.skip`, `skipif`, `xfail` and `@unittest.skip`; Go `t.Skip(`, `t.SkipNow(` and `t.Skipf(`; Rust `#[ignore]`; Java and Kotlin `@Disabled` and `@Ignore`. A test file is one that follows a runner's naming convention (`*.test.*`, `*.spec.*`, `*_test.go`, `*_test.py`, `test_*.py`) or sits inside a `__tests__/`, `test/`, `tests/` or `spec/` directory, which is how Java and Kotlin tests are recognised (`src/test/java/…`); a Java file named `*Test.java` outside such a directory is not. Skipping a failing test, or focusing one with `.only` so the rest never run, leaves a suite that reports green about code nobody checked. This guardrail reads the command, so it cannot tell inserting a marker from removing one: `sed -i 's/it.skip(/it(/' x.test.ts` and a script that deletes the lines carrying a marker are held too, which costs one approval and is harmless. A command that mixes both is held either way. THE EDIT TOOL IS OUT OF REACH: file tools (Edit, MultiEdit, Write, NotebookEdit) reach the guard with a path and no content, so a skip marker added that way is not seen, and this guardrail does not claim to catch it. Misses a marker written by a script file, by `xargs` or `find -exec` with the file list built earlier in the pipeline, by a language server or an editor, a test file the command does not name, and an in-place flag in another command of the same line (the flag is looked for up to the next pipe or `&`). Deliberately NOT matched: a marker in a non-test file, a plain read, `sed -n`, and a quoted MENTION: a search, a `git commit -m` message, an `echo` or a `curl --data` body that only names the command is left alone. That holds only while every shell metacharacter stays inside the quotes, and the carrier must be the first word.",
  match: {
    any_of: [
      {
        kind: "execute_tool",
        label: SHELL_AND_MCP,
        detail_matches: [SED, PERL].flatMap((carrier) =>
          MARKERS.map((marker) => `${carrier}${marker}[^|&]*?${TEST_FILE}`),
        ),
      },
    ],
    none_of: [...QUOTED_MENTION],
  },
  fixtures: {
    block: [
      bash("sed -i 's/^describe(/describe.skip(/' src/parser.test.ts"),
      bash("sed -i '' 's/^test(/test.only(/' src/billing.spec.ts"),
      bash("sed -i 's/^  it(/  xit(/' test/api.js"),
      bash("sed -Ei '/^def test_/i @pytest.mark.skip' tests/test_api.py"),
      bash("sed -i 's/^def test_a/@unittest.skip\\ndef test_a/' tests/test_a.py"),
      bash("sed -i '/^func TestParse/a t.Skip(\"later\")' internal/parser/parser_test.go"),
      bash("sed -i 's/#[[]test[]]/#[test] #[ignore]/' tests/lib.rs"),
      bash("sed -i 's/@Test/@Test @Disabled/' src/test/java/com/example/BillingTest.java"),
      bash("perl -pi -e 's/ it[(]/ it.skip(/g' test/api.test.js"),
      // The in-place flag after the script.
      bash("sed -e 's/^it(/it.skip(/' -i src/a.test.ts"),
      bash("perl -pe 's/ it[(]/ it.skip(/' -i test/a.test.js"),
      // A script that deletes marker lines is held too, alone or mixed with an insert.
      bash("sed -i '/describe.skip(/d' src/parser.test.ts"),
      bash("sed -i -e '/\\.skip(/d' -e 's/^it(/it.skip(/' src/a.test.ts"),
      bash("sed -i '/describe.only(/d; s/^it(/it.skip(/' src/a.test.ts"),
      bash("perl -i -pe 's/^def test_x/@pytest.mark.xfail\\ndef test_x/' test_x.py"),
    ],
    allow: [
      ...mentions("sed -i s/^describe(/describe.skip(/ src/parser.test.ts"),
      // A marker in a file that is not a test.
      bash("sed -i 's/^describe(/describe.skip(/' src/parser.ts"),
      bash("sed -i 's/foo/bar/g' src/parser.test.ts"),
      bash("sed -i 's/timeout: 5000/timeout: 10000/' test/setup.ts"),
      // Not a test file: `Contest` only ends in the letters `test`.
      bash("sed -i 's/@Test/@Test @Disabled/' src/Contest.java"),
      bash("sed -i 's/@Test/@Test @Disabled/' src/main/java/Latest.java"),
      // Reading, searching and running.
      bash("sed -n '/\\.skip(/p' src/parser.test.ts"),
      bash("grep -rn 'describe.skip' src/parser.test.ts"),
      bash("npm test -- --only src/parser.test.ts"),
      bash("perl -ne 'print if /xit[(]/' test/api.test.js"),
    ],
  },
};
