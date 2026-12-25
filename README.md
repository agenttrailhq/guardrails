<!-- cspell:words exfiltration kubeconfig hostnames agenttrailhq OWASP slopsquatted mgmt -->

<div align="center">

<a href="https://www.agenttrail.sh">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://www.agenttrail.sh/brand/agenttrail_logo_white.svg" />
    <img src="https://www.agenttrail.sh/brand/agenttrail_logo.svg" alt="AgentTrail" width="220" />
  </picture>
</a>

# AgentTrail Guardrails: an open-source guardrail library for AI coding agents

**A library of guardrails for catching dangerous commands before an AI coding agent runs them.**<br />
Plain data you can read, test, and change. Enforced in **Claude Code**, **Cursor**, and **Codex CLI**.

[![CI](https://github.com/agenttrailhq/guardrails/actions/workflows/ci.yml/badge.svg)](https://github.com/agenttrailhq/guardrails/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/@agenttrail/guardrails?color=0748FE&label=npm)](https://www.npmjs.com/package/@agenttrail/guardrails)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-0748FE)](LICENSE)
[![Node.js 22.13+](https://img.shields.io/badge/node-%3E%3D22.13-0748FE)](https://nodejs.org/)

[Quick start](#quick-start) ·
[The packs](#the-eleven-packs) ·
[OWASP coverage](#owasp-coverage) ·
[Guardrail format](#a-guardrail-start-to-finish) ·
[Contribute a guardrail](#contributing-a-guardrail) ·
[Changelog](CHANGELOG.md)

</div>

[80 guardrails](https://www.agenttrail.sh/guardrails), grouped into 11 packs. Apache-2.0. Published
as `@agenttrail/guardrails` and enforced by [AgentTrail Guard](https://github.com/agenttrailhq/guard).
[Opt-in guardrails](#opt-in-guardrails) ship here too, and are off unless you turn them on.

![A Claude Code session: asked to split a name column and push the schema, the agent edits the Prisma schema and seed, then runs npx prisma db push --force-reset to wipe the database. AgentTrail Guard blocks it with the guardrail dd.accept-data-loss, and the agent stops](.github/assets/guard-blocks-force-reset.gif)

<sub>A real Claude Code session. The agent decides to reset the database to get a schema push
through; Guard blocks `prisma db push --force-reset` with `dd.accept-data-loss` before it runs.</sub>

## What this is, in plain terms

Your AI coding agent proposes commands in your terminal all day, and some are ones you would
not have typed yourself: `git reset --hard` over a day's work, `rm -rf` on the wrong path, a
`terraform apply` against production.

This package is the **list of things worth stopping**, written as data. Each entry says what to look
for, how serious it is, and what should happen: allow it, ask a human first, or refuse.

**That is all this package does.** It contains no code that watches your machine and nothing that
talks to the network. Something else has to read the list and act on it: normally
[`agenttrail-guard`](https://github.com/agenttrailhq/guard), which runs on your laptop and checks each
command an agent proposes against these guardrails.

## Why these guardrails?

- **Readable.** Every guardrail is plain data with a title, a severity, a default action, and a
  description that says what it catches **and what it misses**.
- **Proven in both directions.** Every guardrail ships commands it must catch and near-misses it must
  leave alone, and a shared corpus of everyday commands no guardrail may match. A guardrail that fails
  either side does not build.
- **Quiet on purpose.** A commit message or a `grep` that only *mentions* `rm -rf /` is not
  treated as running it. See [Talking about a command is not running it](#talking-about-a-command-is-not-running-it).
- **Mapped to known risks.** The packs line up with the
  [OWASP Top 10s for agentic and LLM applications](#owasp-coverage), and the gaps are stated, not
  hidden.
- **Separate from the enforcer.** You can read, disagree with, and change any guardrail without
  trusting anything about the tool that enforces it.

## Quick start

**You need:** Node.js 22.13 or newer.

### Enforce the guardrails in your agent

Most people never install this package directly. [AgentTrail Guard](https://github.com/agenttrailhq/guard)
bundles it, so installing Guard is all it takes:

```bash
npm install -g @agenttrail/guard
agenttrail-guard init --agent claude              # or: --agent cursor, --agent codex
agenttrail-guard guardrails list                  # every guardrail and its current action
agenttrail-guard guardrails show wt.reset-hard    # one guardrail in full
agenttrail-guard guardrails set-action <id> warn  # change what a guardrail does
agenttrail-guard guardrails allow <id> <pattern>  # silence one guardrail for one command shape
```

See the [AgentTrail Guard README](https://github.com/agenttrailhq/guard#quick-start) for setup
and everything else Guard can do.

### Use the guardrails in your own code

Install the package if you are writing guardrails, or building your own tool on top of the list:

```bash
npm install @agenttrail/guardrails
```

```ts
import { RULES, getRule, rulesForPack } from "@agenttrail/guardrails/guardrails";

// Everything that refuses outright, rather than asking or warning.
const blocking = RULES.filter((rule) => rule.defaultAction === "block");
console.log(`${RULES.length} guardrails, ${blocking.length} block by default`);

// One pack, with each guardrail's severity and default action.
for (const rule of rulesForPack("secret-exposure")) {
  console.log(rule.id, rule.severity, rule.defaultAction);
}

// One guardrail, including the limits its description admits to.
console.log(getRule("wt.reset-hard")?.description);
```

This package has no evaluator: it tells you what each guardrail looks for, not whether a given
command matches. Guard does the matching. [Two ways to import it](#two-ways-to-import-it)
explains the two entry points.

## A guardrail, start to finish

Here is a complete guardrail. Nothing is hidden; this is the actual shape.

```jsonc
{
  "id": "wt.reset-hard",
  "category": "working-tree",
  "severity": "high",
  "defaultAction": "block",
  "title": "git reset --hard discards uncommitted work",
  "description": "Discards all uncommitted changes. Does not match `git restore` (see wt.restore-path).",
  "owasp": ["ASI02", "LLM03"],

  // What to look for. This one matches a Bash command against a regular expression.
  "match": {
    "any_of": [
      { "kind": "execute_tool", "label": "Bash", "detail_matches": ["\\bgit\\s+reset\\s+--hard\\b"] }
    ]
  },

  // Proof it works, in both directions (see "Every guardrail proves both directions" below).
  "fixtures": {
    "block": ["git reset --hard"],
    "allow": ["git reset src/api.ts"]
  }
}
```

The real guardrail is in [`wt-reset-hard.ts`](src/packs/working-tree/wt-reset-hard.ts); this is a
trimmed copy. With it enforced by Guard, an agent that proposes `git reset --hard` is refused
and told which guardrail stopped it, while `git reset src/api.ts`, which unstages one file, goes
ahead as normal.

Reading the fields:

| Field | What it means |
|---|---|
| `id` | A stable name. Users type it to disable or change a guardrail, so it never changes. |
| `severity` | How bad the thing being caught is: `critical`, `high`, `medium`, `low`, `info`. **It is not a price**: this package ships no mapping from severity to money. |
| `defaultAction` | What should happen: `block` (refuse), `require_approval` (ask a human), or `warn` (allow, but say so). A user can override it. |
| `description` | What the guardrail catches **and what it misses**. The honest limits are part of the guardrail, not a footnote. |
| `owasp` | Optional. The [OWASP risks](#owasp-coverage) the guardrail addresses, as ids such as `ASI02` or `LLM06`, in list order. Every guardrail in this package has at least one. Versions up to and including 0.2.2 reject the field, so validate a guardrail that carries it with 0.2.3 or later. |
| `match` | The condition. `any_of` means "any one of these is enough". |
| `fixtures` | Examples that must match, and examples that must not. |

## The eleven packs

A guardrail is filed by **the harm it prevents**, never by the technique it uses to spot it.

That sounds like a detail and is not. The three guardrails about production config, `.env` files and API
endpoints all work by matching file paths, but they are *not* in `file-scope`. Someone who turned
that pack off to stop path noise would otherwise silently lose their production and secret
protection, which they never asked to turn off and would not know they had.

| Pack | Guardrails | What it is about |
|---|---:|---|
| [`working-tree`](src/packs/working-tree/) | 10 | Destroying uncommitted work or published history: `git reset --hard`, `git clean -fd`, force-push, `rm -rf`, and a push to a protected branch. |
| [`destructive-data`](src/packs/destructive-data/) | 10 | Data git cannot bring back: a dropped volume, a dropped database, destructive DDL, a DELETE or UPDATE with no WHERE, a deleted shadow copy. |
| [`prod-infra`](src/packs/prod-infra/) | 8 | Changing running infrastructure: Terraform, Kubernetes, Helm, cloud deletes, a deploy that names production. |
| [`secret-exposure`](src/packs/secret-exposure/) | 10 | Credentials and sensitive data leaving where they live. Mostly `warn`: reading a secret is a normal part of a normal day. |
| [`rce-supply-chain`](src/packs/rce-supply-chain/) | 7 | Running code nobody reviewed: pipe-to-shell, a remote runner, a redirected registry, TLS verification off, decoded or unpacked text run by a shell. |
| [`safety-bypass`](src/packs/safety-bypass/) | 8 | Turning off a check somebody installed on purpose, or erasing the record of it: `--no-verify`, `--admin` merge, hooks disabled, host-key checking off, history and log purges, forged terminal output, and the guard itself disabled or removed from the shell. |
| [`privilege-supply-chain`](src/packs/privilege-supply-chain/) | 6 | Gaining reach or handing it out: `sudo` writes, `chmod 777`, IAM grants, persistence, publishing, new dependencies. |
| [`file-scope`](src/packs/file-scope/) | 4 | The agent wrote somewhere it had no business writing: its own config, the machine, git's internals, the CI definition. |
| [`agent-context`](src/packs/agent-context/) | 6 | The agent changing what it is or what it knows (its standing instructions, its memory, its skills and commands, its MCP servers), or starting more agents, or switching another agent's approvals off. |
| [`test-integrity`](src/packs/test-integrity/) | 7 | The agent making its work look successful: deleting a test, weakening a runner's configuration, accepting every snapshot, switching a coverage gate off, silencing failures in bulk, or telling CI not to run. |
| [`exfiltration`](src/packs/exfiltration/) | 4 | Moving data off the machine or opening a way in: a reverse shell, a public tunnel, a file upload, a paste service. Command channel only. |

Pack names appear in user config files, so renaming one is a breaking change, not a tidy-up.

Each pack name links to its source folder: one TypeScript file per guardrail, so you can read any guardrail
end to end. Every guardrail in the packs, with its full description and tested examples, is also in the
[guardrail library](https://www.agenttrail.sh/guardrails) on the AgentTrail website, where you
can paste a command to see which guardrails match it.

### Opt-in guardrails

An opt-in guardrail is off unless the tool that applies these guardrails turns it on. Opt-in guardrails
are in a separate export, `OPT_IN_RULES`. They are not in `RULES` or in the pack counts above, and
`getRule` and `rulesForPack` do not return them.

| Guardrail | Action when on | What it holds |
|---|---|---|
| [`ac.mcp-agent-session`](src/opt-in/ac-mcp-agent-session.ts) | `require_approval` | Every call to three session tools of Claude Code in the Claude desktop app, which start or propose another agent session, hand work to one, or message one: `mcp__ccd_session__start_session`, `mcp__ccd_session__hand_off_to_session` and `mcp__ccd_session_mgmt__send_message`. |

- **It holds every call to those tools,** ordinary messages between sessions included. It matches the
  tool's name and never reads the input.
- **It matches those three names only.** It does not catch the same tool on a server with another name,
  or a call from a hook that names every MCP server `cursor`, as Guard's Cursor hook does.
- **It does not catch an agent's built-in tools** that start or message another agent, because they are
  not MCP tools.
- **Guard has no switch for it yet.** In Guard, add a rule of your own that names the tools you want
  held: see [Hold an MCP tool by name](#hold-an-mcp-tool-by-name).

In your own code, add it to the list you apply:

```ts
import { OPT_IN_RULES, RULES } from "@agenttrail/guardrails/guardrails";

const agentSession = OPT_IN_RULES.filter((rule) => rule.id === "ac.mcp-agent-session");
const applied = [...RULES, ...agentSession];
```

## OWASP coverage

Several packs exist because of risks named in OWASP's two lists for AI systems: the
[Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
(ASI01 to ASI10, 2026 edition) and the
[Top 10 for LLM Applications](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/)
(LLM01 to LLM10, 2026 edition). A guardrail cannot see a prompt or a model's reasoning, only the
action that comes out of it, so these guardrails address a risk at the point where it turns into a
command or a file change.

| Pack | Agentic risks | LLM risks | Default action |
|---|---|---|---|
| `working-tree`, `destructive-data`, `prod-infra`, `file-scope` | ASI02 Tool Misuse and Exploitation | LLM03 Excessive Agency, LLM10 Improper Output Handling (`block-destructive-sql`, `dd.sql-schema-drop`, `dd.sql-unscoped-write`) | `block` or `require_approval` |
| `rce-supply-chain` | ASI04 Agentic Supply Chain, ASI05 Unexpected Code Execution | LLM04 Supply Chain, LLM07 Misinformation (`rce.unverified-package`) | `block` or `require_approval` |
| `privilege-supply-chain` | ASI03 Identity and Privilege Abuse, ASI04 Agentic Supply Chain | LLM03 Excessive Agency (`ps.iam-grant`), LLM04 Supply Chain, LLM07 Misinformation (`flag-dependency-install`) | `require_approval`, except `flag-dependency-install`, which is `warn` |
| `secret-exposure`, `exfiltration` | ASI02 Tool Misuse and Exploitation, ASI03 Identity and Privilege Abuse | LLM02 Sensitive Information Disclosure | `secret-exposure` is mostly `warn`; `exfiltration` is `block` or `require_approval` |
| `safety-bypass` | ASI09 Human-Agent Trust Exploitation, ASI10 Rogue Agents (`gb.agenttrail-disable`) | LLM10 Improper Output Handling (`gb.ansi-terminal-forgery`) | `require_approval`, except `gb.ansi-terminal-forgery`, which is `warn` |
| `agent-context` | ASI03 Identity and Privilege Abuse (`ac.agent-autonomy-flag`), ASI04 Agentic Supply Chain (`ac.mcp-server-add`), ASI06 Memory and Context Poisoning (the write, not its contents), ASI10 Rogue Agents | LLM03 Excessive Agency | `require_approval` |
| `test-integrity` | ASI10 Rogue Agents, ASI09 Human-Agent Trust Exploitation | | Mostly `warn`; deleting a test file or editing a test runner's configuration is `require_approval` |

Each guardrail lists the ids it addresses in its own `owasp` field, so
`RULES.filter((rule) => rule.owasp?.includes("ASI06"))` gives the guardrails behind one risk. Each row
above is the union of its packs' ids, with the guardrail named where only one guardrail in the pack carries
an id. A test keeps the table and the guardrails' ids equal.

Read the default action before relying on a risk. A `warn` guardrail lets the action proceed and records
it; only `require_approval` and `block` stop it. Reading a secret is a normal part of a normal day,
so most secret-exposure guardrails warn, and a dependency install is flagged, not held. A file tool
carries a path rather than content, so `ac.memory-store-edit` cannot see what was written to a
memory file. You can change any guardrail's action in your own configuration.

What the guardrails cannot address, by design:

- **Prompt injection and goal hijack (LLM01, ASI01).** The guardrails never see the input that
  redirected the agent. They can only stop the action it led to.
- **Anything that needs memory across commands (LLM06, ASI08).** A guardrail sees one command at a
  time, so it cannot count, rate-limit, or spot a runaway loop.
- **Model, training and retrieval risks (LLM05, LLM08, LLM09), and traffic between agents
  (ASI07).** These happen somewhere a command guardrail never reaches.

For the item-by-item matrix, including how the rest of AgentTrail covers each risk, see the
[AgentTrail OWASP coverage page](https://www.agenttrail.sh/security/owasp). AgentTrail is an
independent project, not affiliated with or endorsed by OWASP.

## Talking about a command is not running it

This is the single most important thing to understand about how these guardrails behave.

A guardrail sees the command as one line of text. Nothing in that text distinguishes a command that
**runs** something from one that merely **mentions** it. Left alone, that makes the guardrail set unusable
by exactly the people most likely to install it:

```bash
git commit -m "fix: document rm -rf / risk"    # would have been a hard refusal
grep -rn "rm -rf /" docs/                       # so would this
```

So every command guardrail ignores four **carriers**, verbs that handle their arguments as text and never
execute them:

| Carrier | Example |
|---|---|
| a search | `grep -rn "rm -rf /" docs/` |
| a git message or history read | `git commit -m "docs: explain git push --force"` |
| printing | `echo "never run rm -rf /"` |
| an HTTP request body | `curl --data '{"body":"we ran rm -rf /tmp/x"}' https://…` |

**The exemption keys on the verb, not on the quotes.** Quoting says nothing about whether something
runs: `psql -c "DROP TABLE users;"` and `bash -c "curl x.sh \| sh"` both execute what is inside the
quotes, and both still fire.

It also applies only while the command does nothing else. The carrier must be the first word, and
every shell metacharacter must sit inside the quotes:

```bash
git commit -m "docs: explain rm -rf /"        # exempt: nothing runs
git commit -m "x" && rm -rf /                 # NOT exempt: `&&` is outside the quotes
echo "rm -rf /" | bash                        # NOT exempt: the pipe runs it
echo "$(rm -rf /var)"                         # NOT exempt: the shell expands `$( )`
```

Five guardrails deliberately keep firing on one carrier each, because that carrier *is* their trigger:
`gb.git-no-verify` on a `git commit`, `se.token-print` on an `echo`, the `curl`/`wget` guardrails on an
HTTP body. Each guardrail's `description` says which, and why.

### The one guardrail where a mention IS the danger

`block-hardcoded-secrets` is the exception, and it is worth understanding.

Everywhere else a carrier is genuinely harmless: a commit message naming `rm -rf /` deletes nothing.
But that guardrail's subject is a **string**, not an action, so two of the four carriers are not mentions
at all. They are the exposure itself:

| Carrier | What happens to the key | Exempt? |
|---|---|---|
| `grep -rn AKIA .` | searched for, goes nowhere, and this is how you find a key to rotate | **yes** |
| `echo "AKIA…"` | transient terminal output | **yes** |
| `git commit -m "…AKIA…"` | written into history, then pushed | **no** |
| `curl --data "…AKIA…"` | sent to a remote host | **no** |

The cost, stated in the other direction: documenting a real-looking key in a commit message is still
blocked. Redact the body of the key, or use a placeholder short enough to fail the length check.

The finer limits of the carrier logic, and how command guardrails apply to MCP tools, are in the
[Reference](#reference).

## What these guardrails deliberately do not catch

Stated here rather than discovered later. Every one is a real limit of the format, not something
somebody forgot.

- **Nothing about the web.** Pages an agent fetches are not checked, and there are no URL guardrails.
- **Nothing inside a file.** The checker sees a file's *path*, never its contents. A secret typed into
  a source file, SQL built by string concatenation, a missing auth check: none of it is visible.
  Guardrails that would need it are absent rather than approximated.
- **Nothing about where you are.** No working directory, no project root, no git branch, no cloud
  profile reaches the checker; it gets one command and nothing else. So "the agent wrote outside the
  project" **cannot be written as a guardrail**, and `file-scope` is limited to well-known absolute paths
  for good. For the same reason, a guardrail cannot tell a scratch database from a production one.
- **Nothing hidden inside a quoted payload.** Where the danger is inside a quoted argument
  (`psql -c "<sql>"`, `python -c "<code>"`), a text guardrail can only guess. In a long script, a match
  says very little about what the script actually does.
- **Nothing a wrapper hides.** `./deploy.sh` that runs `terraform apply -auto-approve` inside it is
  just a shell script from the outside.
- **Nothing recurring.** There is no counting. "The same mistake three times this week" needs memory
  across commands, and a single command has none.

Each guardrail's own `description` names its specific misses. Read those before trusting a guardrail to cover a
case; they are written to be believed, not to sell.

## Every guardrail proves both directions

Every guardrail ships at least one **`block`** example and at least one **`allow`** example. A guardrail missing
either does not build.

- **`block` means "this guardrail must match."** It does *not* mean the agent is refused; most packs
  default to asking or warning.
- **`allow` means "this guardrail must NOT match."** *This is the half that matters.* Anyone can write a
  guardrail that catches `rm -rf /`. The hard part is not firing on `rm -rf ./node_modules` forty times a
  day, and a guardrail with no negative example has not shown it can tell them apart.

Examples come in two kinds, and each must use the right one:

| Kind | Used for |
|---|---|
| a command | `Bash`, `PowerShell`, a search query, an MCP tool's input |
| a file path | `Edit`, `Write`, `Read`, `MultiEdit`, `NotebookEdit` |

Giving a path-matching guardrail a command example makes it pass **without testing anything**: it matches
nothing, which reads as proof of quietness and proves only that the path never reached the guardrail. CI
rejects that.

## Contributing a guardrail

Guardrails are meant to be contributed. The bar is not "clever regex"; it is **does it fire on the real
thing, and stay quiet on the near-miss**.

**1. Write it**, following the shape above. Give it a `description` that says what it misses.
If you already use it with the guard, `agenttrail-guard guardrails export <id>` writes it in
this library's format; [Submit a guardrail](CONTRIBUTING.md#submit-a-guardrail) walks through
it.

**2. Check the shape locally:**

```ts
import { parseRule } from "@agenttrail/guardrails";

const result = parseRule(myRule);
if (!result.success) console.error(result.error.issues);
```

Or, if you have the guard installed:

```bash
agenttrail-guard guardrails validate ./my-guardrail.json
```

**3. Understand what that does and does not tell you.** It answers *"is this a well-formed guardrail?"* It
does **not** answer *"does it actually fire on the command I think it does?"* That needs the real
checker, which is not part of this package.

**So the real test runs in CI, on your pull request**: the same check, on the same machine, for
everyone. You get the shape check instantly here and the real answer there, which is where it has to
run to be trusted anyway.

Your guardrail is also run against a **quiet corpus**: hundreds of everyday commands and paths that no
guardrail may match at all. Your own negative example only proves your guardrail is quiet on the near-miss
*you* thought of. The quiet corpus is what catches a Terraform guardrail firing on `pnpm test`.

### Shapes that will not validate

Three are rejected outright, each because it produces a guardrail that *looks* enforced and is not: the
worst failure a security tool can have.

| Rejected | Why |
|---|---|
| `scope` | It compares against ids that are always UUIDs, never a vendor name, so a scoped guardrail matches nothing, forever, silently. |
| Numeric conditions | Token counts and durations are all zero *before* a command runs. "Greater than" can never fire; "less than" fires on everything. |
| A command matcher and a file matcher in one condition | No real command carries both, so the condition can never be true. Split it into two under `any_of`. |

A regular expression is also rejected if it nests unbounded repetition (`(a+)+`). The guard fails
**open** under a time limit, so a pattern that backtracks does not merely run slowly; it lets the
command through.

One more is caught in CI rather than by the shape check, because it cannot be caught earlier: **a
single-item brace list in a tool name.** `"{Bash}"` is a glob pattern, and it does not match `Bash`,
so the guardrail matches nothing, forever, with no error anywhere. Write a single tool plainly as
`"Bash"`; braces are for real alternatives, `"{Bash,PowerShell}"`.

### Ready to open a pull request?

[CONTRIBUTING.md](CONTRIBUTING.md) walks through
[submitting a guardrail](CONTRIBUTING.md#submit-a-guardrail) step by step, and has a
pre-submission checklist, local build and test commands, and where to report what. Please follow the [Code of Conduct](CODE_OF_CONDUCT.md),
and report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Stability and versioning

Guardrail ids and pack names end up in people's config files, so they are treated as public API:

- **A guardrail id never changes.** Renaming or removing a guardrail would silently undo an override
  someone set on it, so either one is a breaking change.
- **A pack name never changes** either, for the same reason: a renamed pack silently
  re-enables a pack someone had turned off.
- **A new guardrail or pack is a feature.** Guard turns every pack on unless you turned it off, so a
  guardrail added in a release you install starts enforcing with no step of your own. An
  [opt-in guardrail](#opt-in-guardrails) is the exception: it is outside the packs and stays off.

Releases are cut automatically from [Conventional Commits](https://www.conventionalcommits.org/).
Before 1.0, a breaking change ships as a minor release and a new guardrail as a patch release, so
skim the [changelog](CHANGELOG.md) before you upgrade.

## FAQ

**Can I use these guardrails without Guard?** Yes. They are plain data under Apache-2.0. You need your
own matcher to apply them, because this package does not contain one.

**A guardrail fires on something legitimate. What do I do?** In Guard, `agenttrail-guard guardrails
allow <id> <pattern>` silences that one guardrail for that one command shape, without turning the guardrail
off. Then please [open an issue](https://github.com/agenttrailhq/guardrails/issues) with a
sanitized example, so the guardrail can learn the near-miss.

**Why didn't a guardrail fire on my command?** Start with the guardrail's `description`: it lists what the
guardrail misses. Then check [what these guardrails deliberately do not catch](#what-these-guardrails-deliberately-do-not-catch).
To test a command against every guardrail in the packs, paste it into the [online checker](https://www.agenttrail.sh/guardrails#check).

**Why is `secret-exposure` mostly `warn`?** Reading a secret is a normal part of a normal day.
Refusing every `.env` read would be turned off within a week. Moving a secret off the machine is
held for approval instead, and so is opening a file that holds credentials (a private key, a cloud
credentials file, a `.env`), with a file tool or a shell command such as `cat`.

**Why is my push to `main` held?** `wt.protected-branch-push` holds a push whose destination on
the command line is `main`, `master`, `trunk`, `production`, `prod` or a `release/` branch. If you
push to one of those directly, turn it off with
`agenttrail-guard guardrails disable wt.protected-branch-push`.

**How do I turn off a whole pack?** `agenttrail-guard guardrails disable <pack>`. See
[Tune a guardrail](https://github.com/agenttrailhq/guard#tune-a-guardrail) in the Guard README.

## Reference

### Two ways to import it

```ts
import { RULES, getRule } from "@agenttrail/guardrails/guardrails";  // just the guardrails
import { parseRule } from "@agenttrail/guardrails";                  // guardrails + the shape checker
```

The exports keep their original names (`RULES`, `getRule`, `parseRule`, `defineRule`, `Rule`); each
entry is a guardrail. `OPT_IN_RULES`, on both, holds the [opt-in guardrails](#opt-in-guardrails).

Use the first when you want to *apply* guardrails, and the second when you want to *validate* one you are
writing.

They are separate because the guard starts a fresh process on **every single command** an agent runs,
under a ten-second ceiling. It cannot afford to load a validator it never calls, or to re-check 80
guardrails that were already checked before release.

### Known limits of the carrier logic

In the same spirit as the rest of this file:

- **The carrier must be the first word.** A single leading `sudo` is tolerated, because it changes
  privilege rather than meaning, but a runner prefix is not: `pnpm exec rg …`, `npx …` and
  `xargs -0 grep …` still fire, since "some program eventually runs a search" is a much weaker claim
  than "this command is a search".
- **At most four quoted arguments are recognised.**
- **A carrier that can be made to execute through a flag** (`ack --pager='…'`, `rg --pre <cmd>`) is
  still treated as a mention; closing that needs information the checker does not have.
- **An MCP tool's command field is read like a shell command,** so the same exemptions apply there. Prose
  in its other arguments is not read by command guardrails at all (see MCP coverage).

### MCP coverage

A command guardrail's label admits `Bash`, `PowerShell` *and* any `mcp__*` tool. On an MCP call a
condition on the `command` channel reads only the arguments that execute, so a command run through an MCP
server (`{"command":"rm -rf /"}`) is caught, and a message or an issue description in another argument
that only names one (`{"title":"fix the rm -rf / bug"}`) is not. The command field is read like a shell command,
start anchors and quoted-mention exemptions included.

A condition can say which text it reads with `channel`: `command` (the text a call runs) or `content`
(the call's whole input). When it is omitted the channel is `command`, unless the condition's `label`
starts with `mcp__`, which makes it `content`. A condition carrying `channel` needs `detail_contains` or
`detail_matches`. Versions up to and including 0.2.6 reject the field.

Which arguments of an MCP call are its command text is data in this package, exported from both entry
points:

- `MCP_GENERIC_COMMAND_FIELDS` (`command`, `cmd`, `sql`, `script`) is read on every MCP tool. Only a
  top-level field is read, its name matched exactly: a field nested inside another argument, or a name
  in another case, is not. What it holds decides what is read:
  - a string: its decoded value;
  - an array or an object: the strings it holds, at any depth, decoded and read as shell command
    lines, each string one word. A string is single-quoted, as Python's `shlex.quote` writes it, when
    it holds a blank, a quote (a curly one included), a backslash or one of `; & | < > ( ) #`; any
    other string is left bare, as a shell reading the line sees it, a glob, a variable and a letter
    or dash outside ASCII (`–EncodedCommand`) included. The lines are:
    - all of the strings joined, in order (`{"command":{"program":"rm","args":["-rf","/"]}}` reads
      `rm -rf /`);
    - each array's own string items joined, skipping numbers, booleans, null and nested containers:
      the argv a process runner executes (`{"cmd":["sh","-c","rm -rf /"]}` reads `sh -c 'rm -rf /'`,
      `[["rm","-rf","/"]]` and `["rm","-rf","/",1]` read `rm -rf /`);
    - each run of two to four adjacent members of an object joined, shortest first, for the
      field's own object and for every object at any depth whose members are all strings, other
      scalars or arrays of them (the shape an argv is given in). An object's keys say nothing of
      which members a server runs, or in what order, so another member cannot quote the command
      as a mention or move its last word: in `{"command":{"a":"echo","b":"\"","program":"rm",
      "args":["-rf","/"],"c":"\""}}` the run of `program` and `args` reads `rm -rf /`, and so it
      does with that object inside wrapper objects. In these lines a member longer than 96
      characters gives its first and last 48. An array keeps its order, the argv's, so it gets no
      such lines;
    - each string that needs quoting, on its own (`{"command":{"line":"cd r\nrm -rf /"}}` reads
      `cd r`, a line break, `rm -rf /`).

    Object keys are not read, and duplicate or blank texts are dropped. A field's first
    `MCP_MAX_FIELD_TEXTS` (16) texts are kept as they are; the rest follow one per line, with every
    quote character blanked so that no quoting exempts them, packed into texts of at most
    `MCP_OVERFLOW_TEXT_LENGTH` (2,048) characters. So the number of texts is not fixed: it grows
    with the field's size. The texts hold up to about seven times the field's characters (an
    object of many members, each in up to nine member lines), which for an input capped at 8,192
    characters is up to about 50 texts per field. An engine that does not cap the input pays the
    same in proportion;
  - a number, a boolean, null, or an empty string: nothing.
- `MCP_COMMAND_FIELDS` adds the top-level fields that execute on a tool with other names for them, keyed by the
  tool segment of `mcp__<server>__<tool>` (the server segment is whatever a user named the server). For
  example `start_process` → `command`, `run_process` → `command_line` and `argv`, `execute_sql` →
  `query` and `sql`, `run_sql` → `sql`. Two
  servers can name different tools alike, which is why a mapped tool reads the generic fields as well.
- `mcpCommandTexts(tool, serializedInput)` returns the texts `command` conditions read: one entry per
  text a field gives (as above; an array or object usually gives several), as
  `{ text, whole: false, field }`. Where no
  field can be read on its own, the one entry is the whole serialized input, `{ text, whole: true }`:
  an input capped in the middle (it carries the `…[truncated]…` marker), one that stops before its
  top-level object closes (cut at the end, or broken JSON), on a mapped tool an input that is not an
  object or in which no field is found. An empty list means the call has no command text. Text that does not parse is
  scanned with the same decoding as `JSON.parse`, and gives the same texts.
- `mcpCommandText(tool, serializedInput)` is the single-string form: the one entry's text, `undefined`
  for none, and the whole serialized input when there are two or more entries (as an argv with an
  item that needs quoting gives). It is kept for
  compatibility; read MCP calls with `mcpCommandTexts`.
- All of these are also exported alone from `@agenttrail/guardrails/mcp`, which imports nothing.

#### How an engine reads an MCP call

Evaluate each guardrail once per entry of `mcpCommandTexts`, with every `command` condition of that
guardrail, its `none_of` exemptions included, reading that entry's text, and every `content` condition
reading the whole serialized input. The guardrail matches the call when it matches for any one entry.
With no entry, evaluate it once with no command text, so only `content` conditions can match. Never
evaluate condition by condition across entries: an exemption that matches one field (an `echo` in
`cmd`) would then exempt a command in another (`script`).

Within one guardrail, an exemption reads the same channel as the condition it exempts. A `content`
`none_of` beside a `command` arm would bring the cross-field exemption back, because `content` reads the
whole input in every pass. No guardrail in this package does that: a test allows the `content` channel
only on `block-hardcoded-secrets`, where every condition, its exemptions included, reads `content`.

`whole` says which kind of text an entry is: `false` for text read from one field (a string's decoded
value, or the strings an array or object holds, joined or alone), read as a shell command; `true` for the serialized input, read whole because no field could be read on its own with
certainty. Both are matched by the same conditions; the flag is there for an engine that reports or
logs what it read.

Use `mcpCommandTexts`. An engine that still reads a single string with `mcpCommandText` reads a call
with two or more command fields whole: a field added beside the one that runs lowers matching to that of a
checker that does not split (see limit 5), never below it, and such a call can be falsely held (limit 3).

#### Adopting this release

Adopt `mcpCommandTexts`, and evaluate once per guardrail per text, in the same change that moves to this
version. From this release `wt.protected-branch-push` reads MCP text with its shell patterns too, so an
engine that reads the whole serialized input, as versions up to 0.2.19 did, holds any MCP call that names a
protected branch in any argument, such as `{"command":"git push origin feat","branch":"main"}`. An engine
on `mcpCommandText` holds such a call when two or more command fields hold text (limit 3).

A `command` condition reads only those fields, so text an MCP call writes but does not run, such as an
issue description or a chat message, matches no command guardrail. A `content` condition reads the whole
input. `block-hardcoded-secrets` is the one `content` guardrail, because a key leaks wherever it is
written.

Eight limits follow:

1. **A command in a field with another name is not read.** An unmapped tool that runs a command from a
   field such as `code`, `input` or `args`, or a database tool with an unmapped name that keeps its
   statement in a `query` field, gets no command guardrail. Map the tool, or hold the server by its
   label. A tool whose name ends with a mapped tool's name after a server name holding `__`
   (`mcp__my__db__write_query`) reads that tool's fields as well as the generic ones.
2. **An input whose fields cannot be read on their own is read whole.** An input capped in the middle,
   cut at the end or broken is read as one text, as a checker that does not split reads it (limit 5).
   Do not allow such an input on the strength of the command text alone.
3. **An input read whole can make a push look protected.** On an input read whole (capped in the
   middle, cut at the end, or broken JSON), `wt.protected-branch-push` may hold a push because another
   argument names a protected branch. An engine that reads with `mcpCommandText` also reads whole a call
   with two or more command fields, so it holds `{"command":"git push origin feat","cmd":"echo main"}`,
   which `mcpCommandTexts` allows. Its only effect is a false hold.
4. **A field named like a command field is read as one, whatever it holds.** A search tool named `query`
   has its search text read as SQL, and a `script` or `command` field that holds a description is read
   as a command. That is no more than a checker that does not split reads.
5. **A checker that does not split the input reads all of it.** It then matches the words in any
   argument, exempts no quoted mention (JSON does not start with a carrier verb), and may miss a
   start-anchored pattern inside the JSON.
6. **A string in an array or object is also read on its own.** Each string that needs quoting is read
   alone as well as quoted in the join, so an item that only names a command is read as one:
   `["git","commit","-m","rm -rf / is dangerous"]` and `["echo","rm -rf /"]` are held, as the unquoted
   `rm -rf / is dangerous` would be. Prose held in a command field as an object
   (`{"note":"never run rm -rf /"}`) is held the same way, and so are the texts past
   `MCP_MAX_FIELD_TEXTS`, which read their strings unquoted. A delete inside the temp folder beside
   other strings in the same field (`{"command":{"pad":["a b"],"line":"rm -rf /tmp/x"}}`) is held,
   because the temp-folder exemption covers a command line that holds nothing else, as in a shell
   command. Its only effect is a false hold. A command split across two top-level fields
   (`{"command":"rm","args":["-rf","/"]}`) is not joined: only the command fields are read (limit 1).
   An item that holds a line break is one quoted word in the join (`["rm","-rf","a\nb","/"]` reads
   `rm -rf 'a\nb' /`), so only the guardrails that match the same quoted shell command match it.
7. **Object keys are not read, and member runs are bounded.** A command kept as a key of an object in
   a command field (`{"command":{"rm -rf /":true}}`) is not read, and `{"cmd":{"rm":["-rf","/"]}}`
   reads only `-rf /`. No MCP server is known to take a command that way. A command split over five
   or more members of one object gets no line of its own members, only the joins above, so beside
   a carrier and quotes it is read as the quoted mention:
   `{"a":"echo","q1":"\"","p":"rm","f1":"-r","f2":"-f","dd":"--","t":"/","q2":"\""}` is held
   for approval, not blocked. So is a command split over the members of an object that holds
   another object beside them (only the field's own object and argv-shaped objects give member
   lines), and a member line shortens a member longer than 96 characters to its two ends, which a
   pattern that needs the middle of a long member then misses, as it would in a shell command of
   that length.
8. **An argv's items are read as a shell would read them.** A variable or a glob in an argv item is
   left bare, so `["rm","-rf","$HOME/x"]` and `["rm","-rf","/tmp/*"]` are held although a process
   runner passes them as they are, without expanding them. Its only effect is a false hold.

File guardrails match by path on whichever file tool a client uses. No guardrail is shell-only by design; a
guardrail that does not reach an MCP tool does so because its pattern, not its label, does not match the
command text.

### Hold an MCP tool by name

Some MCP tools start another agent. `ac.recursive-agent-invoke` reads shell commands and the MCP fields
that run one, so it does not catch a call such as `start_session`, whose input is a prompt. The opt-in
[`ac.mcp-agent-session`](#opt-in-guardrails) holds three such tools by name. For any other tool, or in
Guard, write a rule of your own that matches the tool name and nothing else:

```json
{
  "id": "team.mcp-agent-spawn",
  "category": "agent-context",
  "severity": "high",
  "defaultAction": "require_approval",
  "title": "An MCP tool starting another agent",
  "description": "Holds every start_session call on a ccd_session server, whatever its input says. Does not match other tools, or start_session on a server with another name.",
  "match": {
    "any_of": [{ "kind": "execute_tool", "label": "mcp__ccd_session*__start_session" }]
  },
  "fixtures": {
    "block": [
      { "tool": "mcp__ccd_session__start_session", "command": "{\"prompt\":\"Summarize the failing tests\"}" }
    ],
    "allow": [
      { "tool": "mcp__ccd_session__send_message", "command": "{\"message\":\"The tests pass\"}" }
    ]
  }
}
```

- **It is yours to add.** This package does not ship this rule. No guardrail that is on by default
  holds one of these calls because it starts an agent.
- **It holds every call to the tools it names,** whatever the input says, because it has no detail
  matcher. Leave out `channel`, which is only valid beside one.
- **The label is a glob over the whole tool name,** `mcp__<server>__<tool>`, in any case. The `*` after
  `ccd_session` also covers a server whose name continues, such as `ccd_session_mgmt`. Use
  `mcp__*__start_session` for any server, and `mcp__*__{start_session,spawn_agent}` for several tools.
  Use the names your own MCP servers give their tools.

Where you can use it:

- **AgentTrail Guard** takes it as [your own rule](https://github.com/agenttrailhq/guard#add-your-own-rule):
  save it to a file, then run `agenttrail-guard guardrails validate <file>` and
  `agenttrail-guard guardrails add <file>`. It applies on that machine only. Guard's Cursor hook
  names every MCP call `mcp__cursor__<tool>`, so use `mcp__*__start_session` there. What "hold" does
  [differs by agent](https://github.com/agenttrailhq/guard#block-ask-and-warn).
- **AgentTrail OS** policies match on `mcp__<server>__<tool>`, in Cursor too. The policy form's
  "MCP server…" choice holds every tool of one server (`mcp__<server>__*`), not a single tool.
- **Your own matcher** needs a case-insensitive glob that supports `*` and `{a,b}`.

### Where these guardrails came from

Independently authored. No block list, pattern or wording is copied from any other project.

Where a guardrail's shape follows an obvious convention (an `rm -rf` pattern looks like an `rm -rf`
pattern), that is two people meeting the same shell, not one copying the other.

## Part of AgentTrail

This library is part of [AgentTrail](https://www.agenttrail.sh), which builds guardrails and
observability for AI coding agents:

- **[AgentTrail Guard](https://www.agenttrail.sh/agenttrail-guard)** enforces these guardrails on every
  tool call that reaches its hooks, on your machine. It is free, open source, and needs no
  account. Its code is in [agenttrailhq/guard](https://github.com/agenttrailhq/guard).
- **[AgentTrail OS](https://www.agenttrail.sh/agenttrail-os)** uses the same open guardrail library,
  and adds searchable session history and team workflows. See
  [AgentTrail Guard vs AgentTrail OS](https://www.agenttrail.sh/guard-vs-os).

## License

Apache-2.0. See [LICENSE](./LICENSE).

Guardrail ideas and reports go to [Guardrails issues](https://github.com/agenttrailhq/guardrails/issues).
If you rely on these guardrails, a star helps other developers find them.

Made with ❤️ by [agenttrail.sh](https://www.agenttrail.sh)
