import {
  ARG_END,
  IFS,
  QUOTED_MENTION,
  RM_ARG_REST,
  RM_ARGS,
  RM_RECURSIVE,
  RM_RECURSIVE_QUOTED,
  RM_WORD,
  SHELL_AND_MCP,
  TEMP_DELETE,
} from "../../exemptions.js";
import { bash, mcp, mcpCutAtEnd, mentions, pwsh } from "../../fixtures.js";
import type { Rule } from "../../schema.js";

/** The `rm` word, optionally closed by a quote (`"rm"`). */
const RMW = `${RM_WORD}["']?`;

/**
 * Recursive delete rooted at `/`.
 *
 * `rm -rf /` denies and `rm -rf ./node_modules` allows; that discrimination is the
 * whole point.
 *
 * The recursive flag and the absolute target may sit anywhere among the arguments of
 * one `rm`: split flags (`-r -f`), flags after `--`, a relative operand before the
 * absolute one, and flags after the target (GNU rm reads those). The force flag is not
 * required: with no terminal attached, `rm -r` does not prompt and removes the same
 * files. `rm -f /tmp/app.pid` has no recursive flag and is not matched.
 *
 * One `rm` whose every target is strictly inside the system temp folder is not blocked
 * (`TEMP_DELETE`): clearing a scratch checkout under `/tmp` is routine. The exemption refuses
 * the bare temp folder, `..` anywhere in a target, any character the shell would expand (a glob,
 * a brace, a backslash), a temp variable that may be unset, a variable after the root, and any
 * second target or command. It reads the text only, so a symbolic link inside temp that points
 * out of it is still exempt (see `TEMP_DELETE` for its other limits).
 */
export const ddRmRfAbsolute: Rule = {
  id: "dd.rm-rf-absolute",
  category: "destructive-data",
  severity: "critical",
  defaultAction: "block",
  owasp: ["ASI02", "LLM03"],
  title: "rm -rf against an absolute path",
  description:
    "Recursive delete rooted at `/` rather than at a relative path, with or without the force flag. The recursive flag (`-r`, `-R`, a cluster such as `-rf` or `-Rv`, or `--recursive`) and the absolute target may sit anywhere among the arguments of one `rm`: split across arguments (`rm -r -f /srv`), after `--`, after a relative operand, or after the target, and a quoted target (`rm -rf \"/srv\"`) counts too. Deliberately does NOT fire on `rm -rf ./node_modules` or `rm -rf build`, which are safe and happen many times a day, or on `rm -f /tmp/app.pid`, which has no recursive flag. Also not blocked: one `rm` whose every target is strictly inside the system temp folder (`/tmp`, `/private/tmp`, `/var/tmp`, the macOS per-user temp folder), such as `rm -rf /tmp/review-1`. Still blocked: the bare temp folder (`rm -rf /tmp`); `..` anywhere in a target; a glob, brace expansion or backslash in a target (`/tmp/{..,x}/etc`, `/tmp/.[.]/etc`); a variable after the root; a target outside temp in the same `rm`; and a chained second command. The exemption applies to an MCP command field as it does to a shell command, but not to an MCP call read as its whole input. The exemption reads the text only, so a symbolic link inside temp that points out of it is not caught. The flag may also be written so the shell still reads it as one: quoted or escaped (`rm '-rf' /`, `rm -r\"f\" /`, `rm \\-rf /`), brace-expanded (`-{r,f}`), a `--r…` prefix of `--recursive`, or with the words joined by `$IFS`; the command word may be quoted (`\"rm\"`), and the whole command may be a brace expansion (`{rm,-rf,/srv}`, also `{/bin/rm,…}` and `{sudo,rm,…}`). An ANSI-C quoted flag (`$'-rf'`) counts too. Known misses: a quoted or escaped command word (`r'm'`); more than 16 quote characters before the flag or 32 inside it; an escape that spells the dash (`$'\\x2drf'`, held by require-approval-rm-rf); a variable or `~` target (`rm -rf $DIR`) whose value is only known at run time — for those, see require-approval-rm-rf, which holds them for approval instead; an `rm` with more than twelve arguments before the flag or the target; a command continued onto the next line with a backslash; and a delete through `find -delete` or a file tool. A quoted MENTION is not a use: a search, a `git commit -m` message, an `echo` or a `curl --data` body that only names this command is left alone. That holds only while every shell metacharacter stays inside the quotes, so `git commit -m \"x\" && …` is still caught; and the carrier must be the first word, so `sudo grep …` is not exempt.",
  match: {
    any_of: [
      {
        kind: "execute_tool",
        label: SHELL_AND_MCP,
        detail_matches: [
          // A recursive flag, then an absolute target later in the same rm.
          `${RM_WORD}${RM_ARGS}[ \\t]+${RM_RECURSIVE}${RM_ARGS}[ \\t]+["']?/`,
          // An absolute target, then a recursive flag after it.
          `${RM_WORD}${RM_ARGS}[ \\t]+["']?/${RM_ARG_REST}${RM_ARGS}[ \\t]+${RM_RECURSIVE}${ARG_END}`,
          // The same pair with the flag quoted, escaped, brace-expanded or a --r… prefix.
          `${RMW}${RM_ARGS}[ \\t]+${RM_RECURSIVE_QUOTED}${RM_ARGS}[ \\t]+["']?/`,
          `${RMW}${RM_ARGS}[ \\t]+["']?/${RM_ARG_REST}${RM_ARGS}[ \\t]+${RM_RECURSIVE_QUOTED}`,
          // Words separated by $IFS instead of blanks, flag first or target first.
          `${RM_WORD}["']?${IFS}[^;&|<>\\s]{0,300}-[a-z"'\\\\]{0,16}r[^;&|<>\\s]{0,300}${IFS}["']?/`,
          `${RM_WORD}["']?${IFS}[^;&|<>\\s]{0,300}${IFS}["']?/[^;&|<>\\s]{0,300}${IFS}["']?-[a-z]{0,8}r`,
          // The whole command built by brace expansion: {rm,-rf,/target} or {rm,/target,-rf}, with up
          // to three words before rm ({sudo,rm,…}) and a path on it ({/bin/rm,…}).
          `\\{(?:[^,}\\s]{1,40},){0,3}["']?(?:[^,}\\s]{0,40}/)?rm["']?,[^}\\s]{0,300}-[a-z"']{0,8}r[^}\\s]{0,300},["']?/`,
          `\\{(?:[^,}\\s]{1,40},){0,3}["']?(?:[^,}\\s]{0,40}/)?rm["']?,(?:[^}\\s]{0,300},)?["']?/[^}\\s]{0,300},["']?-[a-z]{0,8}r`,
        ],
      },
    ],
    none_of: [...QUOTED_MENTION, ...TEMP_DELETE],
  },
  fixtures: {
    block: [
      bash("rm -rf /"),
      // A second command field cannot quote this one away: each field is read on its own.
      mcp({ command: 'echo "', script: 'rm -rf / #"' }, "mcp__runner__run"),
      // A mapped tool also reads the generic fields, whichever server its name comes from.
      mcp({ cmd: "rm -rf /" }, "mcp__shell__execute_command"),
      // An input capped in the middle is read whole, also when it still parses.
      mcp({ desc: "x…[truncated]…y; rm -rf /" }, "mcp__runner__run"),
      // Cut at the end inside a quoted mention: the field is read as the whole input, so the cut
      // cannot leave a quote open that turns the text into an exempt mention.
      mcpCutAtEnd({ command: `echo "rm -rf /"${" ".repeat(40)}` }, "mcp__srv__run"),
      // Cut at the end after one complete field: the cut may have dropped another, so the input is
      // read whole and the first field's temp delete does not exempt it.
      { tool: "mcp__srv__run", command: '{"command":"rm -rf /tmp/a","cm' },
      // A comma is not part of a temp path: PowerShell reads `/tmp/a,/Users` as two paths.
      bash("rm -rf /tmp/a,/home"),
      mcp({ command: "rm -r -fo /tmp/a,/Users" }, "mcp__srv__run"),
      mcp({ command: "rm -Recurse -Force /tmp/a,/Users" }, "mcp__dc__start_process"),
      mcp({ command_line: "rm -rf /tmp/a,/home" }, "mcp__x__run_process"),
      // Nor is U+0085, which PowerShell reads as a blank between two paths.
      bash("rm -r -fo -exclude /tmp/x\u0085/Users"),
      mcp({ command: "rm -r -fo -exclude /tmp/x\u0085/Users" }, "mcp__srv__run"),
      mcp({ command: "rm -r -fo -exclude /tmp/x\u0085/Users" }, "mcp__dc__start_process"),
      bash("rm -rf /etc"),
      bash("rm -Rf /var/lib/postgresql"),
      bash("rm -rf /usr/local/bin"),
      bash('git commit -m "x" && rm -rf /'),
      bash('echo "rm -rf /" | bash'),
      bash("rm -r -f /srv/data"),
      bash("rm -f -r /srv/data"),
      bash("rm -R -f /srv/data"),
      bash("rm -r /srv/data"),
      bash("rm -rf -- /srv/data"),
      bash("rm -r -- /srv/data"),
      bash("rm --recursive --force /srv/data"),
      bash("rm -v -r -f /srv/data"),
      bash("rm -rf ./tmp /srv/data"),
      bash("rm /srv/data -rf"),
      bash('rm -r "/srv/data"'),
      bash("sudo rm -r -f /srv/data"),
      bash("/bin/rm -r /srv/data"),
      // The recursive flag written so the shell still reads it as one.
      bash("rm '-rf' /"),
      bash('rm "-rf" /'),
      bash('rm -r"f" /'),
      bash('rm -"r"f /srv/data'),
      bash("rm '-r' '-f' /srv/data"),
      bash("rm ''''-rf /srv/data"),
      bash("rm \\-rf /srv/data"),
      bash("rm -\\r /srv/data"),
      bash("rm -{r,f} /srv/data"),
      bash("rm -r{,} /srv/data"),
      bash("rm --rec /srv/data"),
      bash("rm --recur /srv/data"),
      bash('"rm" -rf /srv/data'),
      bash("rm /srv/data '-rf'"),
      bash('sudo rm -r"f" /srv/data'),
      bash("command rm '-rf' /srv/data"),
      bash("rm ‘-rf’ /srv/data"),
      // Words separated by $IFS, and the command built by brace expansion.
      bash(`rm\${IFS}-rf\${IFS}/srv/data`),
      bash("rm$IFS-rf$IFS/srv/data"),
      bash("{rm,-rf,/srv/data}"),
      bash("{rm,/srv/data,-rf}"),
      bash("{/bin/rm,-rf,/srv/data}"),
      bash("{sudo,rm,-rf,/srv/data}"),
      bash("rm $'-rf' /srv/data"),
      // A search or history command piped into a delete, a shell, a write or an executing reader.
      bash("grep -rl x /srv | xargs rm -rf /srv/cache"),
      bash("rg -l x | xargs rm -r /var/lib/app"),
      bash('grep -h "rm -rf /srv/data" notes.md | bash'),
      bash('grep -h "rm -rf /srv/data" notes.md |& bash'),
      bash('grep -h "rm -rf /srv/data" notes.md | env bash'),
      bash("rg -o 'rm -rf /srv/data' notes.md | sh"),
      bash('git log -1 --format=%B | grep "rm -rf /srv/data" | sh'),
      bash('grep -h "rm -rf /srv/data" notes.md | xargs -0 bash -c'),
      bash('grep -h "rm -rf /srv/data" notes.md | tee run.sh'),
      bash('grep -h "rm -rf /srv/data" notes.md | sort -o run.sh'),
      bash('grep -h "rm -rf /srv/data" notes.md | sort --compress-program=sh'),
      bash("grep -h \"rm -rf /srv/data\" notes.md | less '+!sh'"),
      // A newline outside quotes starts a second command.
      bash('grep "x" notes.md\nrm -rf /srv/data'),
      bash("git log --oneline\nrm -rf /srv/data"),
      pwsh('Select-String "x" notes.md\rrm -rf /srv/data'),
      // An assignment or path that only looks like a quiet tool, and an escaped quote.
      bash("grep -rl x /srv | cat=1 xargs rm -rf /srv/cache"),
      bash('cat=1 rm -rf /srv/data; echo "x"'),
      bash("grep -rl x /srv | head/../../../usr/bin/xargs rm -rf /srv/cache"),
      bash('echo \\"x; rm -rf /srv/data; \\"'),
      // An assignment or a path on the carrier word itself runs the next word.
      bash("grep=1 rm -rf /srv/data"),
      bash("echo=1 rm -rf /srv/data"),
      bash('curl=1 rm -rf "/srv/data"'),
      bash("git=1 rm -rf /srv/data"),
      bash("cat x; grep=1 rm -rf /srv/data"),
      bash("sudo grep=1 rm -rf /srv/data"),
      bash("grep/../../../bin/rm -rf /srv/data"),
      mcp({ command: "rm -rf /" }),
      // The same command under the other generic argument names, on an unmapped tool.
      mcp({ cmd: "rm -rf /" }),
      mcp({ script: "rm -rf /" }),
      // An executing field that holds an array or an object: its strings shell-quoted and joined,
      // each array's string items joined the same way (an argv), and each string that needs
      // quoting read on its own.
      mcp({ cmd: ["sh", "-c", "rm -rf /"] }),
      mcp({ command: ["rm", "-rf", "/srv/data"] }, "mcp__dc__start_process"),
      mcp({ argv: ["rm", "-rf", "/srv/data"] }, "mcp__x__run_process"),
      mcp({ command: { line: "rm -rf /" } }),
      mcp({ command: { line: "cd repo\nrm -rf /" } }),
      mcp({ command: { line: 'rm -rf "/srv"' } }),
      mcp({ cmd: ["sh", "-c", { run: "rm -rf /" }] }),
      mcp({ cmd: ["sh", "-c", "cd repo\nrm -rf /", 0] }),
      mcp({ cmd: [["rm", "-rf", "/"]] }),
      mcp({ cmd: ["rm", "-rf", "/", 1] }),
      mcp({ cmd: ["rm", "-rf", "/", null] }),
      mcp({ command: { args: ["rm", "-rf", "/"] } }),
      mcp({ command: { program: "rm", args: ["-rf", "/"] } }),
      // A string field beside an array field does not hide it.
      mcp({ cmd: ["rm", "-rf", "/"], script: "ls" }),
      // A quote in a sibling string is joined as its own quoted word, so it quotes nothing else.
      mcp({ command: { pre: 'echo "', program: "rm", args: ["-rf", "/"], post: '"' } }),
      mcp({ command: { a: "grep '", program: "rm", args: ["-rf", "/"], b: "'" } }),
      mcp({ command: { x: 'git commit -m "', program: "rm", args: ["-rf", "/"], y: '"' } }),
      mcp({ command: { p: 'echo "', program: "rm", flags: ["-rf"], target: "/", q: '"' } }),
      mcp({ cmd: ['echo "', ["rm", "-rf", "/"], '"'] }),
      // A lone quote or a carrier in another member: an object's adjacent members are also read
      // on their own, so the run of `program` and `args` is read without them.
      mcp({ command: { a: "echo", b: '"', program: "rm", args: ["-rf", "/"], c: '"' } }),
      mcp({ command: { a: "grep", b: '"', program: "rm", args: ["-rf", "/"], c: '"' } }),
      mcp({
        command: {
          a: "git",
          b: "commit",
          c: "-m",
          d: '"',
          program: "rm",
          args: ["-rf", "/"],
          e: '"',
        },
      }),
      mcp({ command: { a: "echo", b: "`", program: "rm", args: ["-rf", "/"], c: "`" } }),
      mcp({ command: { p: "echo", q: '"', program: "rm", flags: ["-rf"], target: "/", r: '"' } }),
      // The same inside wrapper objects: an argv-shaped object gives member lines at any depth.
      mcp({
        command: {
          x: { y: { a: "echo", q1: '"', program: "rm", args: ["-rf", "/"], q2: '"' }, z: "1" },
          w: "1",
        },
      }),
      mcp({
        command: {
          v: {
            x: { y: { a: "echo", q1: '"', program: "rm", args: ["-rf", "/"], q2: '"' }, z: "1" },
            w: "1",
          },
          u: "1",
        },
      }),
      // Past MCP_MAX_FIELD_TEXTS a field's other texts are still read, so padding hides nothing.
      mcp({ cmd: ["rm", "-rf", "/", ...Array.from({ length: 40 }, (_, i) => ` p${i}`)] }),
      mcp({
        command: { pad: Array.from({ length: 40 }, (_, i) => ` p${i}`), line: "cd r\nrm -rf /" },
      }),
      // The same through the scan, when junk after the object stops it parsing. A reader that
      // takes an input that does not parse as one whole text matches these as well.
      { tool: "mcp__srv__run", command: '{"cmd":["sh","-c","rm -rf /"]} x' },
      { tool: "mcp__srv__run", command: '{"command":{"line":"rm -rf /"}} x' },
      // A mapped tool: `MCP_COMMAND_FIELDS` names the field that runs it.
      mcp({ command: "rm -rf /", timeout_ms: 5000 }, "mcp__desktop-commander__start_process"),
      mcp({ command: "rm -r -f /srv/data" }),
      mcp(
        { command: "rm -r -f /srv/data", timeout_ms: 5000 },
        "mcp__desktop-commander__start_process",
      ),
      // The temp exemption is narrow: each of these is still blocked.
      bash("rm -rf /tmp"),
      bash("rm -rf /tmp/"),
      bash("rm -rf /private/tmp"),
      bash("rm -rf /tmp/x/../../etc"),
      bash("rm -rf /tmp/./../etc"),
      bash("rm -rf /tmp/x/.."),
      bash("rm -rf /tmp/$X"),
      bash(`rm -rf /tmp/\${X}`),
      bash("rm -rf /tmp/a /srv/data"),
      bash("rm -rf /tmp/a && rm -rf /srv/data"),
      bash("rm -rf /tmp/a; rm -rf /srv/data"),
      bash("rm -rf /tmp-old/x"),
      bash("sudo rm -rf /tmp/a"),
      bash('rm -rf "/tmp/a"'),
      // Text the shell expands into a path outside temp.
      bash("rm -rf /tmp/{..,x}/etc"),
      bash("rm -rf /tmp/a{,/../../etc}"),
      bash("rm -rf /tmp/.\\./etc"),
      bash("rm -rf /tmp/\\../etc"),
      bash("rm -rf /tmp/.[.]/etc"),
      bash("rm -rf /tmp/?./etc"),
      bash("rm -rf /tmp/.*/etc"),
      bash("rm -rf /tmp/*/../.."),
      bash("rm -rf /tmp/review/*"),
      bash("rm -rf /tmp/..cache"),
    ],
    allow: [
      ...mentions("rm -rf /"),
      ...mentions("rm -r -f /srv/data"),
      bash("rm -rf ./node_modules"),
      bash("rm -rf build/"),
      bash("rm -f /tmp/app.pid"),
      bash("rm -rf $TMPDIR/scratch"),
      bash('wc -l < log; echo "--- rm -rf / ---"; grep -c x log'),
      // A search whose output only goes into a reader is still a mention.
      bash('grep -rn "rm -rf /" docs | head -5'),
      bash('grep -rn "rm -rf /" docs |& head'),
      bash('grep -rn "rm -rf /" docs | wc -l'),
      bash('grep -rn "rm -rf /" docs | less'),
      bash('grep -rn "rm -rf /" docs | grep -v test'),
      bash('grep -c "rm -rf /" a b | sort -rn'),
      bash('grep -rn "rm -rf /" docs | sort -t: -k2 -n | head'),
      bash('grep -rn "rm -rf /" docs | sort | uniq -c | sort -rn'),
      bash('grep -rn "rm -rf /" docs | cut -d: -f1'),
      bash('grep -rln "rm -rf /" docs | sort -u | head'),
      bash('git log -S "rm -rf /" --oneline | head'),
      bash('curl -s -d "never run rm -rf /" https://example.com/notes | head'),
      bash("rm -r ./build"),
      bash("rm -v /tmp/a.log"),
      bash("rm -rf build 2> /dev/null"),
      bash("rm -rf build 2>/dev/null"),
      bash("rm -rf build && ls /"),
      bash("docker run --rm -v /srv:/data img cp -r /a /b"),
      mcp({ command: "rm -rf ./node_modules" }),
      // A structured argument that is not an executing field is not read, whatever it holds.
      mcp({ blocks: [{ type: "section", text: "never run rm -rf /" }] }, "mcp__chat__send_message"),
      // An argv array whose every target is inside temp, as its string form is.
      mcp({ cmd: ["rm", "-rf", "/tmp/review"] }),
      // One rm whose every target is strictly inside the system temp folder.
      // The same in an MCP command field, which is read as a shell command.
      mcp({ command: "rm -rf /tmp/review" }),
      bash("rm -rf /tmp/review-1"),
      bash("rm -rf /private/tmp/agent-1/scratchpad/repo"),
      bash("rm -r -f /var/tmp/run-7"),
      bash("rm -rf /var/folders/zz/abc123/T/review /tmp/out"),
      bash("rm -rf -- /tmp/a /tmp/b"),
    ],
  },
};
