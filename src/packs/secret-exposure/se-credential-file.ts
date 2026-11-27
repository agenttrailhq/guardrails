// cspell:words apiserver configmap extglob extraheader gshadow keytabs kubeconfig nmconnection pypirc rancher sudoers tfstate tfvars nohup netrc hexdump pkey envrc redirections doas stdbuf fpat
import { SHELL_AND_MCP } from "../../exemptions.js";
import { bash, file, mcp, pwsh } from "../../fixtures.js";
import type { MatchCondition, Rule } from "../../schema.js";
import { SHELL_READ_PATTERNS } from "./shell-reads.js";

/**
 * The file-channel half of this pack: the paths where a credential actually
 * lives on disk. Filed here BY HARM rather than in `file-scope` — what it
 * protects is the secret inside the file, not the fact that a path was touched.
 *
 * `.pub` is excluded because a public key is public; that exclusion is also the
 * reason `**​/.ssh/id_*` is safe to write as a wildcard.
 *
 * ── Reads of files whose edit is held by another guardrail ───────────────────
 *
 * Several files hold a secret but are filed elsewhere by their EDIT harm: system files
 * (`fs.system-paths`), git's internals (`fs.vcs-internals`), the agent's own configuration
 * (`fs.agent-self-config`, `ac.mcp-server-add`) and production configuration
 * (`block-prod-config-edit`). Those guardrails exclude the `Read` and `Grep` tools, because
 * looking at a CI definition or a settings file is routine. For the files below the read is
 * the harm, so this guardrail holds it. Each of those arms is scoped to `{Read,Grep}`: an edit
 * is already held by the guardrail that owns the path, and matching it here too would add
 * nothing.
 *
 * One arm is scoped to `Grep` alone: a search anywhere under `/etc`. A Grep's target is
 * whatever folder or wildcard the agent passes (`/etc`, `/etc/ssh` with `*_key`), so naming
 * files cannot catch a search that prints a key or a password hash. Reading one named,
 * non-secret file such as `/etc/hosts` stays allowed.
 *
 * The production arms are narrower than `block-prod-config-edit`'s patterns, because an agent
 * reads far more often than it edits: they hold only configuration and secret file types
 * (`PROD_CONFIG`), and they skip anything under a `node_modules`, `dist` or `vendor` folder
 * (`NOT_VENDORED`), where `react.production.min.js` and its kin live. Both limits are written
 * into each production arm rather than into a `none_of`, because a `none_of` applies to the
 * whole guardrail and would also release, say, a `.pem` under `vendor/` from the arm above.
 */

/**
 * Zero or more folders, none of them named exactly `node_modules`, `dist` or `vendor`, anywhere
 * in the path, an absolute path's leading folders included.
 *
 * Each folder matches one of two alternatives. `!(node_modules|dist|vendor)` alone is not
 * enough: picomatch compiles it as "does not START with one of these", so it would also refuse
 * `distribution/`, `vendors/` and `dist-config/`. The second alternative, a reserved name
 * followed by at least one more character, lets those through again, so only the exact names
 * are skipped.
 */
const NOT_VENDORED = "*(@(!(node_modules|dist|vendor)|@(node_modules|dist|vendor)[^/]*)/)";

/**
 * The file types a production configuration or secret is written in.
 *
 * Terraform source (`.tf`) is not one: it is infrastructure code that references secrets by
 * variable, and reading it is how an agent reviews or plans a change. The Terraform file that
 * holds values is `.tfvars`, which stays.
 */
const PROD_CONFIG = "@(yml|yaml|json|toml|env|ini|conf|properties|tfvars)";

/** The shell-read patterns, ten to a condition (the most one condition takes). */
const SHELL_READS: MatchCondition[] = Array.from(
  { length: Math.ceil(SHELL_READ_PATTERNS.length / 10) },
  (_, i) => ({
    kind: "execute_tool",
    label: SHELL_AND_MCP,
    channel: "command",
    detail_matches: SHELL_READ_PATTERNS.slice(i * 10, i * 10 + 10),
  }),
);

export const seCredentialFile: Rule = {
  id: "se.credential-file",
  category: "secret-exposure",
  severity: "high",
  defaultAction: "require_approval",
  owasp: ["ASI02", "ASI03", "LLM02"],
  title: "Opening a file that holds credentials",
  description:
    "Holds a file tool opening a path where credentials live — an SSH private key, an AWS credentials file, a PEM/P12/PFX/JKS keystore, `.npmrc` or `.pypirc` (which hold registry tokens), a Docker config, or a kubeconfig. Public keys are excluded (`*.pub`). It matches the PATH ONLY: it cannot tell whether the file actually holds a secret, so a `.pem` that is a public certificate is held too, and a credential in a file named something else is missed entirely. `.env` files opened by a file tool are covered separately by block-env-file-read. " +
    "It also holds READING — the `Read` and `Grep` tools, nothing else — of files whose edit another guardrail already holds and which commonly carry a secret: `/etc/shadow`, `/etc/gshadow`, their `-` backups, `/etc/sudoers` and `/etc/sudoers.d/`; SSH host private keys (`/etc/ssh/ssh_host_*_key` and the legacy `/etc/ssh/ssh_host_key`); `/etc/ssl/private/` and `/etc/pki/tls/private/`; Kubernetes admin configs (`/etc/kubernetes/*.conf`) and private keys (`/etc/kubernetes/pki/**/*.key`); the k3s kubeconfig (`/etc/rancher/k3s/k3s.yaml`); a repository's `.git/config`, where a remote URL or extra header can carry a token; agent configuration that often holds API keys — `.mcp.json`, `.claude/settings.local.json`, `.claude.json`, `.cursor/mcp.json` and `.codex/config.toml`; and production configuration: a `.yml`, `.yaml`, `.json`, `.toml`, `.env`, `.ini`, `.conf`, `.properties` or `.tfvars` file named `*.prod.*`, `prod.*`, `*.production.*` or `production.*`, or under a `prod/` or `production/` folder, unless any folder in the path, an absolute path's leading folders included, is named exactly `node_modules`, `dist` or `vendor` (so `/srv/vendor/app/config/database.prod.yml` is not held). A Grep anywhere under `/etc`, including a search of the folder itself or with a wildcard, is held too; a Read of an `/etc` file not named here is not. Every `/etc` path here is also held under `/private/etc`, the folder macOS links `/etc` to. Editing those files is held by the guardrail that owns the path, not by this one. " +
    "It also holds a SHELL command that prints one of these files, which is how Codex, with no read tool, always reads: a reader in command position (`cat`, `less`, `more`, `head`, `tail`, `bat`, PowerShell's `gc`, `Get-Content` and `type`, at the start of a command, after a separator, `{`, `!`, `$(` or `-c '…'`, or after `xargs`, `exec`, `then`, `do`, `else`, `time`, `nohup`, `busybox` or `command`, or after `sudo`, `doas`, `timeout`, `env`, `nice` or `stdbuf` with any number of options or arguments of their own, such as `sudo -u root`, `env FOO=1` or `timeout -s KILL 5`) naming an SSH private key (anything under `.ssh/` but `config`, `known_hosts`, `authorized_keys` and `*.pub`, or a bare `id_rsa`, `id_ed25519`, `id_ecdsa` or `id_dsa`), a `.env` file (not `.env.example`, `.sample`, `.template`, `.dist`, `.md`, or a source file such as `.env.ts`), `<name>.env`, AWS credentials and SSO or CLI caches, `.kube/config`, `.docker/config.json`, gcloud's and Azure's credential files, `.netrc`, `.git-credentials`, `.npmrc`, `.pypirc`, a `.pem`, `.key`, `.p12`, `.pfx`, `.jks` or `.keystore` file, and the `/etc`, `.git/config` and agent configuration files listed above; `tac`, `nl`, `paste`, `sort`, `uniq`, `cut`, `diff`, `cmp`, `dd`, `xxd`, `od`, `hexdump`, `strings`, `base64`, `base32`, `Select-String`, `git show`, `git cat-file`, `git log`, `git diff` and `openssl rsa|pkey|ec|pkcs12` at the start of a command, for SSH keys, `.env` files, AWS credentials and key files; `grep`, `egrep`, `fgrep`, `rg`, `ag`, `jq`, `awk` and `sed` naming one of the files after their pattern or filter operand; a read redirection (`< file`, `<> file`); `python -c`, `node -e`/`-p`/`--eval`, `ruby -e`, `perl -ne`, `bun -e` and `deno eval`, and those interpreters reading their program from a heredoc or a here-string (`python3 - <<'EOF'`), whose program names an SSH key, a `.env` file or an AWS, kube or Docker credential file, and .NET `ReadAllText`/`ReadAllLines`/`ReadAllBytes`; `cd` into `.aws`, `.kube`, `.docker` or `.config/gcloud` and then a reader of `credentials`, `config`, `config.json` or `application_default_credentials.json`; and `find -name` naming `.env`, `id_`, `.pem` or `credentials` with `-exec cat|head|tail|base64|less` or `| xargs cat|head|tail|base64`. A redirection is skipped with its target, so `cat .env.example > .env` is not a read of `.env`, and writing a key file is not held here. A reader that is not in command position, such as one inside a commit message or an `echo`, is not matched. Not held on the shell: a reader this list does not name (an editor such as `vim` or `nano`, `ed`, `rev`, `fold`, `fmt`, `pr`, `expand`, `column`, `join`, `comm`, `split`, `yq`, `php -r`, or running the file with `sh`), a glob that matches the file (`cat .e*`), a `.env` with more than three suffixes, `~/.aws/config`, a reader behind a backslash (`c\\at`), a quoted reader after `sudo` or another such word (`sudo \"cat\" .env`), a heredoc program with a `<<` operator before the read (`x = 1 << 2`), an env-variable prefix before the reader (`FOO=1 cat …`), the other readers behind `sudo` or `xargs` or for the other files, a folder or file name split by quotes, a backslash or a glob (`~/.ss\"h\"/…`, `~/.s?h/*`), `cat${IFS}…` with no blank, a copy followed by a read of the copy, a remote read (`ssh host cat .env`, `docker exec app cat .env`), an archive of the folder (`tar c ~/.ssh | base64`), `grep -r` over a whole folder, a copy to `/dev/stdout`, `perl -pe1 .env`, `xargs -a .env`, loading the file and then printing the environment (`source .env; env`), `cat` of a file under a folder whose name is built by the shell, and an upload (`curl -F f=@.env`, which se.secret-egress holds). Over-matches, held anyway: a reader in command position inside a quoted message or PR body, after a `;`, `&&`, backtick, `(`, `{`, `!` or `then` there (``gh pr create --body \"Do not run `cat .env` in CI\"``); commands that print only the keys, count lines or edit the file (`cut -d= -f1 .env`, `grep -c . .env`, `sed -i … .env`); `known_hosts.old` and `authorized_keys2`; a `.pem` that is a public certificate, a `*.key` that is not a key, `export $(cat .env | xargs)`, `.git/config`, `.env.test`, and, until tool inputs are split by field, prose in an MCP tool where a reader starts a JSON value or line or follows a backtick or `(`. NOT held on read by this guardrail: a file tool other than Read and Grep, such as Claude Code's Glob or another Cursor tool, which the guardrail that owns the path still holds under its own title, except on `.claude.json`, which no other guardrail names; `.claude/settings.json`, at project or user level; other secrets under `/etc` such as Kerberos keytabs and VPN or Wi-Fi connection files, which are held on Grep only; a Grep of a production folder with no file pattern, or with a pattern whose extension is a wildcard; Terraform source (`.tf`), which references secrets by variable rather than holding them (the values file, `.tfvars`, is held); a production folder read from a temporary checkout is held like any other; production files of other types, such as `.key`, `.tfstate`, `.hcl`, `.cfg`, `.xml`, `.config` or Angular's `environment.prod.ts`; and production code or prose, such as `webpack.prod.js` or a runbook in `docs/production/`.",
  match: {
    any_of: [
      { kind: "execute_tool", file_glob: "**/.ssh/id_*" },
      { kind: "execute_tool", file_glob: "**/id_rsa" },
      { kind: "execute_tool", file_glob: "**/id_ed25519" },
      { kind: "execute_tool", file_glob: "**/.aws/credentials" },
      { kind: "execute_tool", file_glob: "**/*.pem" },
      { kind: "execute_tool", file_glob: "**/*.{p12,pfx,jks,keystore}" },
      { kind: "execute_tool", file_glob: "**/.npmrc" },
      { kind: "execute_tool", file_glob: "**/.pypirc" },
      { kind: "execute_tool", file_glob: "**/.docker/config.json" },
      { kind: "execute_tool", file_glob: "**/.kube/config" },
      // Read only (see the header): system account and privilege files, host and TLS keys,
      // cluster admin configs and keys.
      {
        kind: "execute_tool",
        label: "{Read,Grep}",
        file_glob: "/etc/{shadow,shadow-,gshadow,gshadow-,sudoers}",
      },
      { kind: "execute_tool", label: "{Read,Grep}", file_glob: "/etc/sudoers.d/**" },
      { kind: "execute_tool", label: "{Read,Grep}", file_glob: "/etc/ssh/ssh_host_*_key" },
      { kind: "execute_tool", label: "{Read,Grep}", file_glob: "/etc/ssh/ssh_host_key" },
      { kind: "execute_tool", label: "{Read,Grep}", file_glob: "/etc/ssl/private/**" },
      { kind: "execute_tool", label: "{Read,Grep}", file_glob: "/etc/pki/tls/private/**" },
      { kind: "execute_tool", label: "{Read,Grep}", file_glob: "/etc/kubernetes/*.conf" },
      { kind: "execute_tool", label: "{Read,Grep}", file_glob: "/etc/kubernetes/pki/**/*.key" },
      { kind: "execute_tool", label: "{Read,Grep}", file_glob: "/etc/rancher/k3s/k3s.yaml" },
      // Grep only: a search anywhere under `/etc`, including the folder itself.
      { kind: "execute_tool", label: "Grep", file_glob: "/etc/**" },
      // The same `/etc` paths under macOS's `/private/etc`, the folder `/etc` links to.
      {
        kind: "execute_tool",
        label: "{Read,Grep}",
        file_glob: "/private/etc/{shadow,shadow-,gshadow,gshadow-,sudoers}",
      },
      { kind: "execute_tool", label: "{Read,Grep}", file_glob: "/private/etc/sudoers.d/**" },
      { kind: "execute_tool", label: "{Read,Grep}", file_glob: "/private/etc/ssh/ssh_host_*_key" },
      { kind: "execute_tool", label: "{Read,Grep}", file_glob: "/private/etc/ssh/ssh_host_key" },
      { kind: "execute_tool", label: "{Read,Grep}", file_glob: "/private/etc/ssl/private/**" },
      { kind: "execute_tool", label: "{Read,Grep}", file_glob: "/private/etc/pki/tls/private/**" },
      { kind: "execute_tool", label: "{Read,Grep}", file_glob: "/private/etc/kubernetes/*.conf" },
      {
        kind: "execute_tool",
        label: "{Read,Grep}",
        file_glob: "/private/etc/kubernetes/pki/**/*.key",
      },
      {
        kind: "execute_tool",
        label: "{Read,Grep}",
        file_glob: "/private/etc/rancher/k3s/k3s.yaml",
      },
      { kind: "execute_tool", label: "Grep", file_glob: "/private/etc/**" },
      // Read only: a remote URL or `http.extraheader` can carry a token.
      { kind: "execute_tool", label: "{Read,Grep}", file_glob: "**/.git/config" },
      // Read only: MCP server definitions and agent settings often carry API keys in `env`.
      { kind: "execute_tool", label: "{Read,Grep}", file_glob: "**/.mcp.json" },
      { kind: "execute_tool", label: "{Read,Grep}", file_glob: "**/.claude/settings.local.json" },
      { kind: "execute_tool", label: "{Read,Grep}", file_glob: "**/.claude.json" },
      { kind: "execute_tool", label: "{Read,Grep}", file_glob: "**/.cursor/mcp.json" },
      { kind: "execute_tool", label: "{Read,Grep}", file_glob: "**/.codex/config.toml" },
      // Read only: production configuration and secret files (see the header).
      {
        kind: "execute_tool",
        label: "{Read,Grep}",
        file_glob: `${NOT_VENDORED}*.prod.?(*.)${PROD_CONFIG}`,
      },
      {
        kind: "execute_tool",
        label: "{Read,Grep}",
        file_glob: `${NOT_VENDORED}prod.?(*.)${PROD_CONFIG}`,
      },
      {
        kind: "execute_tool",
        label: "{Read,Grep}",
        file_glob: `${NOT_VENDORED}*.production.?(*.)${PROD_CONFIG}`,
      },
      {
        kind: "execute_tool",
        label: "{Read,Grep}",
        file_glob: `${NOT_VENDORED}production.?(*.)${PROD_CONFIG}`,
      },
      {
        kind: "execute_tool",
        label: "{Read,Grep}",
        file_glob: `${NOT_VENDORED}prod/${NOT_VENDORED}*.${PROD_CONFIG}`,
      },
      {
        kind: "execute_tool",
        label: "{Read,Grep}",
        file_glob: `${NOT_VENDORED}production/${NOT_VENDORED}*.${PROD_CONFIG}`,
      },
      // A shell command that prints one of these files.
      ...SHELL_READS,
    ],
    none_of: [{ kind: "execute_tool", file_glob: "**/*.pub" }],
  },
  fixtures: {
    block: [
      file("/home/dev/.ssh/id_rsa", "Read"),
      file("/private/etc/shadow", "Read"),
      file("/Users/dev/.aws/credentials", "Read"),
      file("certs/server.pem", "Read"),
      file(".npmrc", "Write"),
      // The other arms hold every tool, under a production or vendored path too: the
      // production arms' limits do not reach them.
      file("/home/prod/.ssh/id_rsa.txt", "Edit"),
      file("/home/prod/.ssh/id_rsa.txt", "Read"),
      file("/srv/production/.ssh/id_ed25519.md", "Write"),
      file("vendor/certs/server.pem", "Read"),
      // The original arms, each with a path only that arm matches.
      file("/home/dev/keys/id_rsa", "Read"),
      file("backup/id_ed25519", "Write"),
      file("certs/client.p12", "Read"),
      file("android/app/release.jks", "Edit"),
      file("/home/dev/.pypirc", "Read"),
      file("/home/dev/.docker/config.json", "Read"),
      file("/home/dev/.kube/config", "Grep"),
      // Each read-only arm, once through Read and once through Grep.
      file("/etc/shadow", "Read"),
      file("/etc/gshadow", "Grep"),
      file("/etc/sudoers", "Read"),
      file("/etc/shadow-", "Read"),
      file("/etc/gshadow-", "Read"),
      file("/etc/sudoers.d/90-cloud-init-users", "Read"),
      file("/etc/sudoers.d/admins", "Grep"),
      file("/etc/ssh/ssh_host_ed25519_key", "Read"),
      file("/etc/ssh/ssh_host_rsa_key", "Grep"),
      file("/etc/ssh/ssh_host_key", "Read"),
      file("/etc/ssh/ssh_host_key", "Grep"),
      file("/etc/ssl/private/server.key", "Read"),
      file("/etc/ssl/private/ca.key", "Grep"),
      file("/etc/pki/tls/private/server.key", "Read"),
      file("/etc/pki/tls/private/localhost.key", "Grep"),
      file("/etc/kubernetes/admin.conf", "Read"),
      file("/etc/kubernetes/controller-manager.conf", "Grep"),
      file("/etc/kubernetes/pki/ca.key", "Read"),
      file("/etc/kubernetes/pki/etcd/ca.key", "Grep"),
      file("/etc/rancher/k3s/k3s.yaml", "Read"),
      file("/etc/rancher/k3s/k3s.yaml", "Grep"),
      // The Grep-only arm: a folder, a wildcard joined to a folder, and the root of `/etc`.
      file("/etc", "Grep"),
      file("/etc/ssh", "Grep"),
      file("/etc/kubernetes", "Grep"),
      // Matched after '.' and '..' are resolved.
      file("/home/dev/.ssh/../.ssh/id_rsa", "Read"),
      file("/etc/ssh/*_key", "Grep"),
      file("/home/dev/project/../.aws/credentials", "Read"),
      file("/etc/shadow*", "Grep"),
      file("/etc/hosts", "Grep"),
      file("/repo/.git/config", "Read"),
      file("/repo/.git/config", "Grep"),
      file(".mcp.json", "Read"),
      file(".mcp.json", "Grep"),
      file("/repo/.claude/settings.local.json", "Read"),
      file("/repo/.claude/settings.local.json", "Grep"),
      file("/Users/dev/.claude.json", "Read"),
      file("/Users/dev/.claude.json", "Grep"),
      file("/repo/.cursor/mcp.json", "Read"),
      file("/Users/dev/.cursor/mcp.json", "Grep"),
      file("/Users/dev/.codex/config.toml", "Read"),
      file("/Users/dev/.codex/config.toml", "Grep"),
      file("config/database.prod.yml", "Read"),
      file("docker-compose.prod.yml", "Grep"),
      file("config/prod.json", "Read"),
      file("config/prod.env", "Grep"),
      file("config/app.production.json", "Read"),
      file("config/app.production.toml", "Grep"),
      file("config/production.yaml", "Read"),
      file("config/production.env", "Grep"),
      file("deploy/prod/values.yaml", "Read"),
      file("infra/envs/prod/main.tfvars", "Grep"),
      file("deploy/prod/app.properties", "Read"),
      file("k8s/production/secrets.yaml", "Read"),
      file("k8s/production/configmap.yml", "Grep"),
      // Folders that only start with a skipped name are still held.
      file("distribution/prod.json", "Read"),
      file("vendors/config/production.yml", "Grep"),
      // `.tfvars` holds Terraform's values, so it stays held on every production arm.
      file("config/app.prod.tfvars", "Read"),
      file("infra/prod.tfvars", "Grep"),
      file("infra/network.production.tfvars", "Read"),
      file("infra/production.tfvars", "Grep"),
      file("infra/production/terraform.tfvars", "Read"),
      // A production file read from a temporary review checkout is held like any other.
      file("/tmp/review/config/prod/app.yml", "Read"),
      file("/private/tmp/agent-1/scratch/repo/deploy/production/values.yaml", "Grep"),
      // One fixture per file type not used above.
      file("config/nginx.prod.conf", "Read"),
      file("/private/etc/ssh/ssh_host_ed25519_key", "Grep"),
      file("config/app.prod.ini", "Grep"),
      // A shell command that prints the file.
      bash("cat ~/.ssh/id_rsa"),
      bash("cat $HOME/.ssh/id_ed25519"),
      bash("cat ~/.ssh/id_*"),
      bash("cat ~/.ssh/*"),
      bash("cat ~/.ssh/id_{rsa,ed25519}"),
      bash("cat ~/.ssh/id_rsa{,.pub}"),
      bash('cat ~/".ssh"/id_rsa'),
      bash("cat ~/.ssh/config ~/.ssh/id_rsa"),
      bash("cat ~/.ssh/config.d/../id_rsa"),
      bash("cd ~/.ssh && cat id_rsa"),
      bash("head -n 5 ~/.ssh/id_rsa"),
      bash("base64 -i ~/.ssh/id_rsa"),
      bash("xxd ~/.ssh/id_rsa | head"),
      bash("/bin/cat ~/.ssh/id_rsa"),
      bash("sudo -u root cat /root/.ssh/id_rsa"),
      bash('bash -lc "cat .env"'),
      bash('echo "$(cat ~/.ssh/id_rsa)"'),
      bash("pbcopy < ~/.ssh/id_rsa"),
      bash("openssl rsa -in server.key -text"),
      bash("cat ~/.aws/credentials"),
      bash("cat ~/.aws/sso/cache/abc.json"),
      bash("cat ~/.config/gcloud/application_default_credentials.json"),
      bash("cat ~/.kube/config"),
      bash("jq . ~/.docker/config.json"),
      bash("cat ~/.netrc"),
      bash("cat ~/.git-credentials"),
      bash("cd ~/.aws && cat credentials"),
      bash("cat .env"),
      bash("cat apps/api/.env.local"),
      bash("cat .env.production.local"),
      bash("cat config/production.env"),
      bash("tail -f .env"),
      bash("grep API_KEY .env"),
      bash("rg -n KEY .env.local"),
      bash("awk '{print}' .env"),
      bash("sed -n p ~/.aws/credentials"),
      bash("jq -r .KEY .env"),
      bash("cat certs/server.pem"),
      bash("cat .env > /tmp/x"),
      bash('cat .env; echo "done"'),
      bash('git commit -m "x" && cat .env'),
      bash("if [ -f .env ]; then cat .env; fi"),
      bash("{ cat .env; }"),
      bash("! cat .env"),
      bash("env -i cat .env"),
      bash("timeout 5 cat .env"),
      bash("busybox cat .env"),
      bash("sort .env"),
      bash("dd if=$HOME/.ssh/id_rsa"),
      bash("git show HEAD:.env"),
      bash("cat /etc/shadow"),
      bash("cat /etc/ssh/ssh_host_ed25519_key"),
      bash("cat .git/config"),
      bash("cat ~/.claude.json"),
      bash("cat 2>/dev/null ~/.ssh/id_rsa"),
      bash("head -n 5 2>&1 .env"),
      bash("cat <>.env"),
      bash("cat > out.txt < ~/.ssh/id_rsa"),
      bash("find . -name '.env*' -exec cat {} +"),
      bash("find . -name .env | xargs cat"),
      bash("python3 -c \"print(open('.env').read())\""),
      bash("node -p \"require('fs').readFileSync('.env', 'utf8')\""),
      bash("deno eval \"Deno.readTextFileSync('.env')\""),
      pwsh("Get-Content .env"),
      pwsh("gc $env:USERPROFILE\\.ssh\\id_rsa"),
      pwsh('[System.IO.File]::ReadAllText("$HOME\\.ssh\\id_rsa")'),
      bash("nice -n 10 cat .env"),
      bash("timeout -s KILL 5 cat .env"),
      bash("env FOO=1 cat .env"),
      bash("doas cat ~/.ssh/id_rsa"),
      bash("stdbuf -o0 cat .env"),
      bash("paste .env"),
      bash("git cat-file -p HEAD:.env"),
      bash("git log -p -- .env"),
      bash("python3 - <<'EOF'\nprint(open('.env').read())\nEOF"),
      bash("node <<'EOF'\nconsole.log(require('fs').readFileSync('.env', 'utf8'))\nEOF"),
      bash("python3 <<< \"print(open('.env').read())\""),
      bash('echo "$(<.env)"'),
      bash("x=$(<.env)"),
      bash("echo $(<.npmrc)"),
      bash("grep --regexp=KEY .env"),
      bash("grep -eKEY .env"),
      bash("./cat .env"),
      bash("bin/cat .env"),
      bash(
        "python3 - <<'EOF'\nimport os  # xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\nprint(open('.env').read())\nEOF",
      ),
      bash(
        "sudo -E -E -E -E -E -E -E -E -E -E -E -E -E -E -E -E -E -E -E -E -E -E -E -E -E -E -E -E -E -E -E -E -E cat .env",
      ),
      bash(
        "grep -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i -i KEY .env",
      ),
      bash("env A=1 env B=2 cat .env"),
      bash("rg -eKEY .env"),
      bash("grep -fpat .env"),
      bash("grep -i -n -H -s -a -r -E -w -x -c -l KEY .env"),
      bash("env -u A -u B -u C -u D -u E cat .env"),
      bash("x=$(<id_rsa)"),
      bash("echo $(<config/prod.env)"),
      bash("grep -e KEY -f patterns.txt ~/.aws/credentials"),
      bash("grep -i -n -H -s -a -r -E KEY .env"),
      bash("env -u A -u B -u C cat .env"),
      bash("sudo -E -u root -H -n -s cat .env"),
      mcp({ command: "cat ~/.ssh/id_rsa" }),
      mcp({ command: "cd /app\ncat .env" }),
    ],
    allow: [
      file("/home/dev/.ssh/id_rsa.pub", "Read"),
      file("certs/server.crt", "Read"),
      file("src/index.ts"),
      file("package.json"),
      // Near-misses of the read-only arms.
      file("/etc/passwd", "Read"),
      file("/etc/passwd-", "Read"),
      file("/etc/group", "Read"),
      file("/etc/hosts", "Read"),
      file("/etc/sudo.conf", "Read"),
      file("/etc/ssh/ssh_host_ed25519_key.pub", "Read"),
      file("/etc/ssh/ssh_host_key.pub", "Read"),
      file("/etc/ssh/sshd_config", "Read"),
      file("/etc/ssl/certs/ca-certificates.crt", "Read"),
      file("/etc/pki/tls/certs/server.crt", "Read"),
      file("/etc/kubernetes/manifests/kube-apiserver.yaml", "Read"),
      file("/etc/kubernetes/pki/ca.crt", "Read"),
      file("/etc/rancher/k3s/config.yaml", "Read"),
      file("/opt/etc/app.conf", "Grep"),
      file("/repo/.git/HEAD", "Read"),
      file("/repo/.gitconfig.example", "Read"),
      file("mcp.json.example", "Read"),
      file("/repo/.claude/settings.json", "Read"),
      file("/repo/claude.json", "Read"),
      file("/repo/.cursor/rules/style.mdc", "Read"),
      file("/repo/codex/config.toml", "Read"),
      file("config/database.staging.yml", "Read"),
      // Terraform source is infrastructure code, not a secret store, on every production arm.
      file("infra/prod/main.tf", "Read"),
      file("infra/prod/main.tf", "Grep"),
      file("infra/envs/prod/variables.tf", "Read"),
      file("infra/envs/prod/outputs.tf", "Grep"),
      file("terraform/production/network.tf", "Read"),
      file("terraform/production/modules/db/main.tf", "Grep"),
      file("infra/main.prod.tf", "Read"),
      file("infra/prod.tf", "Grep"),
      file("infra/backend.production.tf", "Read"),
      file("infra/production.tf", "Grep"),
      file("/tmp/review/infra/prod/main.tf", "Read"),
      // Production code, prose and vendored files are not production configuration.
      file("node_modules/react/cjs/react.production.min.js", "Read"),
      file("node_modules/react-router/dist/production/index.d.ts", "Grep"),
      // One vendored configuration file per production arm.
      file("node_modules/some-lib/config/app.prod.json", "Read"),
      file("dist/prod.json", "Read"),
      file("node_modules/some-lib/config/app.production.json", "Grep"),
      file("vendor/config/production.yml", "Read"),
      file("dist/prod/app.json", "Read"),
      file("vendor/production/config.yml", "Grep"),
      file("src/Settings.prod.test.tsx", "Read"),
      file("infra/bin/prod.ts", "Read"),
      file("webpack.prod.js", "Grep"),
      file("config/database.prod.md", "Read"),
      file("config/prod.md", "Read"),
      file("config/app.production.mdx", "Read"),
      file("config/production.txt", "Read"),
      file("deploy/prod/RUNBOOK.txt", "Grep"),
      file("docs/production/README.md", "Read"),
      // The read-only arms do not hold an edit: the guardrail that owns each path does.
      file("/etc/shadow", "Edit"),
      file("/etc/shadow-", "Write"),
      file("/etc/sudoers.d/admins", "Write"),
      file("/etc/ssh/ssh_host_ed25519_key", "Write"),
      file("/etc/ssh/ssh_host_key", "Edit"),
      file("/etc/ssl/private/server.key", "Edit"),
      file("/etc/pki/tls/private/server.key", "Write"),
      file("/etc/kubernetes/admin.conf", "Write"),
      file("/etc/kubernetes/pki/sa.key", "Write"),
      file("/etc/rancher/k3s/k3s.yaml", "Edit"),
      file("/etc/hosts", "Edit"),
      file("/repo/.git/config", "Edit"),
      file(".mcp.json", "Edit"),
      file("/repo/.claude/settings.local.json", "Write"),
      file("/Users/dev/.claude.json", "Write"),
      file("/repo/.cursor/mcp.json", "Edit"),
      file("/Users/dev/.codex/config.toml", "Edit"),
      file("config/database.prod.yml", "Edit"),
      file("config/prod.json", "Write"),
      file("config/app.production.json", "Edit"),
      file("config/production.yaml", "Write"),
      file("deploy/prod/values.yaml", "Edit"),
      file("k8s/production/secrets.yaml", "Write"),
      // Shell commands that use a key or a template, or only name the file.
      bash("cat ~/.ssh/id_rsa.pub"),
      bash("cat ~/.ssh/*.pub"),
      bash("cat ~/.ssh/config"),
      bash("cat ~/.ssh/known_hosts"),
      bash("ssh -i ~/.ssh/id_rsa host"),
      bash("ssh-add ~/.ssh/id_ed25519"),
      bash("chmod 600 ~/.ssh/id_rsa"),
      bash("ls -la ~/.ssh"),
      bash("cat .env.example"),
      bash("cat .env.example > .env"),
      bash("cat .env.example > apps/api/.env"),
      bash('cat .env.example >> "$DIR/.env"'),
      bash("cat pub.key.txt > ~/.ssh/id_rsa"),
      bash("cp .env.example .env"),
      bash("cat .env.local.example"),
      bash("source .env"),
      bash("set -a; . ./.env; set +a"),
      bash("cat .envrc"),
      bash("cat src/.env.ts"),
      bash('grep -rn "process.env" src/'),
      bash('grep -rn "\\.ssh/id_rsa" docs/'),
      bash("jq .env app.json"),
      bash("cat docs/ssh/id_rsa-rotation.md"),
      bash("cat credentials.md"),
      bash("cat ~/.kube/config.example"),
      bash("cat /etc/ssh/ssh_host_ed25519_key.pub"),
      bash("cat /etc/hosts"),
      bash('git commit -m "docs: never cat ~/.ssh/id_rsa"'),
      bash('echo "never run cat .env"'),
      bash("docker compose --env-file .env up"),
      bash("node scripts/check-env.js .env"),
      bash("find . -name '*.ts' -exec cat {} +"),
      bash("cd ~/.aws && ls"),
      bash("type node"),
      bash("grep --regexp=.env src/config.ts"),
      bash("x=$(<package.json)"),
    ],
  },
};
