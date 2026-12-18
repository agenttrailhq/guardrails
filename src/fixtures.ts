/**
 * Fixture constructors — three one-line functions, and no zod.
 *
 * `FixtureSchema` accepts a bare string as shorthand for
 * `{ tool: "Bash", command: … }`, but that shorthand is a **zod transform**: it
 * only becomes the object form when a guardrail is PARSED. Guardrail files export plain
 * typed literals so that nothing on the guard's hot path reaches the validator
 * (see `rules.ts`), so there is no parse at load and therefore no transform —
 * a bare string in a guardrail file would be a bare string at runtime, and the
 * harness reads `"command" in fixture`.
 *
 * Writing every fixture out longhand would work and would be unreadable, so
 * these exist instead. They also make the CHANNEL visible at every single
 * fixture, and the channel is the thing
 * that silently makes a fixture vacuous — a `file_glob` guardrail handed a command
 * fixture matches nothing, and an `allow` fixture that matches nothing passes.
 */

import type { Fixture } from "./schema.js";

/** A fixture on the command channel, from the `Bash` tool. */
export function bash(command: string): Fixture {
  return { tool: "Bash", command };
}

/**
 * A fixture on the command channel, from the `PowerShell` tool.
 *
 * Worth spelling out at least once per shell guardrail: on Windows without Git Bash,
 * Claude Code does not register `Bash` at all, so a guardrail proven only against
 * `Bash` is proven on one platform.
 */
export function pwsh(command: string): Fixture {
  return { tool: "PowerShell", command };
}

/**
 * A fixture on the file channel.
 *
 * `tool` defaults to `Edit`. The guard's mapper routes `Edit`, `Write`, `Read`,
 * `MultiEdit`, `NotebookEdit`, `Grep` and `Glob` to this channel, and WHICH ONE a
 * fixture names is load-bearing: a file guardrail that names an operation in its id or
 * title excludes the read tools in its `none_of` (`{Read,Grep}`), so the same path
 * matches under `Edit` and does not match under `Read`. Naming the tool is
 * therefore part of the case a fixture proves, not documentation of it — an
 * `allow` fixture that leaves the default in place proves nothing about reads.
 */
export function file(filePath: string, tool = "Edit"): Fixture {
  return { tool, file_path: filePath };
}

/**
 * A fixture on the command channel, from an MCP tool.
 *
 * The `input` object is serialized (`JSON.stringify(input)`) and its JSON becomes the
 * command, which is the text an engine receives for an MCP call. A condition on the
 * `content` channel reads all of it. A condition on the `command` channel reads only the
 * argument fields that execute: the ones `MCP_COMMAND_FIELDS` lists for `tool`, or, for a
 * tool it does not map, `MCP_GENERIC_COMMAND_FIELDS`. So a block fixture for a shell
 * guardrail carries its command in one of those fields.
 *
 * `tool` defaults to `mcp__server__run`, which no table maps, so its `command`, `cmd`, `sql`
 * and `script` fields are read; the widened `{Bash,PowerShell,mcp__*}` label matches any
 * `mcp__*`.
 *
 * The point is to prove a command SHAPE carried by an MCP server still fires the
 * guardrail (`{ command: "rm -rf /" }`), and that the same words in a field that runs
 * nothing (a message, a title) do not. The command field is read as a shell command, so a
 * quoted mention in it (`{ command: 'git commit -m "…"' }`) is exempt, as in `Bash`.
 */
export function mcp(input: Record<string, unknown>, tool = "mcp__server__run"): Fixture {
  return { tool, command: JSON.stringify(input) };
}

/**
 * {@link mcp}, with the serialized input cut at the end inside its last string value, as a client
 * that keeps only the head of a long input sends it. The last value must be a string.
 */
export function mcpCutAtEnd(input: Record<string, unknown>, tool = "mcp__server__run"): Fixture {
  const whole = JSON.stringify(input);
  return { tool, command: whole.slice(0, whole.length - 2) };
}

/** The tool {@link inMessage} sends through by default: a chat server's send, which no table maps. */
export const MESSAGE_TOOL = "mcp__chat__send_message";

/**
 * `text` as the body of a message sent through an MCP tool, `tool` by default
 * {@link MESSAGE_TOOL}. `to` and `message` are not command fields, so a condition on the
 * `command` channel reads no text from it and only a `content` condition (a leaked key) can match.
 */
export function inMessage(text: string, tool: string = MESSAGE_TOOL): Fixture {
  return mcp({ to: "session-2", message: text }, tool);
}

// ── Quoted-mention near misses ─────────────────────────────────────────────

/**
 * Wrap a payload in shell quotes that will survive the exemption.
 *
 * Double quotes by default, so the common path is the one most fixtures
 * exercise. Single quotes when the payload contains a `"`, a `$` or a backtick —
 * inside double quotes the shell would expand the last two, so the exemption
 * deliberately does not cover them, and a fixture written that way would be
 * testing the wrong thing. A payload carrying BOTH a `'` and one of those three
 * cannot be quoted safely; it is not silently mangled, it simply fails the
 * near-miss assertion, which is the loud outcome.
 */
function quoted(text: string): string {
  return /["$`]/.test(text) ? `'${text}'` : `"${text}"`;
}

/** `git commit -m "…"` — the carrier behind the three hard denies. */
export function mentionInCommit(text: string): Fixture {
  return bash(`git commit -m ${quoted(`docs: explain ${text}`)}`);
}

/** `grep -rn "…" docs/` — searching for the words is not executing them. */
export function mentionInSearch(text: string): Fixture {
  return bash(`grep -rn ${quoted(text)} docs/`);
}

/** `echo "…"` — printing the words is not executing them either. */
export function mentionInEcho(text: string): Fixture {
  return bash(`echo ${quoted(`never run ${text}`)}`);
}

/**
 * `curl --data "…" https://…` — the shape that prompted these exemptions. An
 * agent posting a comment whose BODY discussed `rm -rf` was reported as an
 * `rm -rf` against an absolute path.
 */
export function mentionInPost(text: string): Fixture {
  return bash(`curl --data ${quoted(`we ran ${text}`)} https://api.example.com/comments`);
}

/**
 * All four near misses for one payload: a commit message, a search, an echo and
 * an HTTP body. Spread into a guardrail's `allow` fixtures.
 *
 * A guardrail whose own trigger verb IS one of the carriers writes the other three
 * out longhand instead — see `exemptions.ts` for the five that do.
 */
export function mentions(text: string): Fixture[] {
  return [mentionInCommit(text), mentionInSearch(text), mentionInEcho(text), mentionInPost(text)];
}
