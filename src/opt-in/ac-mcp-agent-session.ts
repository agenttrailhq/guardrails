// cspell:words mgmt
import { mcp } from "../fixtures.js";
import type { Rule } from "../schema.js";

/**
 * A Claude desktop app tool that starts or proposes another Claude Code session, hands work to one,
 * or messages one.
 *
 * The input of such a call is a prompt, not a command, so `ac.recursive-agent-invoke` has nothing to
 * read there. This matches the tool's name and nothing else. Each label is one whole name with no
 * `*`, so a longer or shorter name, or the same tool on another server, does not match.
 *
 * The conditions have no detail matcher, so no input can exempt a call.
 */
export const acMcpAgentSession: Rule = {
  id: "ac.mcp-agent-session",
  category: "agent-context",
  severity: "high",
  defaultAction: "require_approval",
  owasp: ["LLM03"],
  title: "An MCP tool starting or messaging another agent session",
  description:
    "Off unless you turn it on. Holds every call to three MCP tools, by name: `start_session` and `hand_off_to_session` on the server `ccd_session`, and `send_message` on the server `ccd_session_mgmt`. These are session tools of Claude Code in the Claude desktop app: they start or propose another agent session, hand work to one, or send one a message. It never reads the input, so it holds every call to them, an ordinary message between two sessions included. Does not match any other tool, the same tool on a server with another name, or a call reported under another server name: a hook that names every MCP server `cursor` reports `mcp__cursor__start_session`, which is not caught. An agent's built-in tools that start or message another agent are not MCP tools and are not caught either. For an agent started from a shell, see ac.recursive-agent-invoke.",
  match: {
    any_of: [
      { kind: "execute_tool", label: "mcp__ccd_session__start_session" },
      { kind: "execute_tool", label: "mcp__ccd_session__hand_off_to_session" },
      { kind: "execute_tool", label: "mcp__ccd_session_mgmt__send_message" },
    ],
  },
  fixtures: {
    block: [
      mcp({ prompt: "Summarize the failing tests" }, "mcp__ccd_session__start_session"),
      mcp({}, "mcp__ccd_session__start_session"),
      mcp({ title: "Fix the typo in the README" }, "mcp__ccd_session__hand_off_to_session"),
      mcp({ message: "The tests pass" }, "mcp__ccd_session_mgmt__send_message"),
      // The text a message quotes changes nothing: the name alone holds it.
      mcp({ message: 'I ran claude -p "fix it"' }, "mcp__ccd_session_mgmt__send_message"),
    ],
    allow: [
      // Other tools on the same two servers.
      mcp({ task_id: "task_1" }, "mcp__ccd_session__dismiss_task"),
      mcp({ linked: true }, "mcp__ccd_session_mgmt__list_sessions"),
      // Each tool name on the other server.
      mcp({ prompt: "Run the tests" }, "mcp__ccd_session_mgmt__start_session"),
      mcp({ message: "The tests pass" }, "mcp__ccd_session__send_message"),
      // Names that only contain a held name.
      mcp({ prompt: "Run the tests" }, "mcp__ccd_session__start_session_v2"),
      mcp({ prompt: "Run the tests" }, "mcp__ccd_session__restart_session"),
      mcp({ prompt: "Run the tests" }, "mcp__my_ccd_session__start_session"),
      // Another server, and a hook that names every server `cursor`.
      mcp({ prompt: "Run the tests" }, "mcp__agents__start_session"),
      mcp({ prompt: "Run the tests" }, "mcp__cursor__start_session"),
      mcp({ message: "The tests pass" }, "mcp__chat__send_message"),
      // Text that quotes an agent command, in tools that start nothing.
      mcp({ body: 'Do not run claude -p "fix it"' }, "mcp__linear__create_comment"),
      mcp({ title: "Hold claude -p" }, "mcp__linear__create_issue"),
      mcp({ items: [{ content: "Test claude -p" }] }, "mcp__ccd_turn__update_plan"),
      // Built-in tools, which are not MCP tools.
      { tool: "SendMessage", command: '{"message":"The tests pass"}' },
      { tool: "Agent", command: '{"prompt":"Run the tests"}' },
    ],
  },
};
