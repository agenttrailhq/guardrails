// cspell:words dbo sqlcmd dropschema nrtf
import {
  inConditions,
  MCP_SQL_TOOLS,
  QUOTED_MENTION,
  RUNS_SQL_PARTS,
  SQL_LB,
  sqlGapsMcp,
  sqlGapsSh,
  sqlKeywordAfterMarkerMcp,
  sqlKeywordAfterMarkerSh,
} from "../../exemptions.js";
import { bash, mcp, mentions, pwsh } from "../../fixtures.js";
import type { Rule } from "../../schema.js";

/** DROP SCHEMA (any options, CASCADE included) and the DROP COLUMN action of ALTER TABLE. */
const SCHEMA_DROP = "(?:schema|column)\\b";

/**
 * Dropping a schema, or a column, in SQL. Held rather than blocked: resetting a scratch schema
 * or removing a retired column is ordinary work, and the guard cannot see which database the
 * client is connected to.
 */
export const ddSqlSchemaDrop: Rule = {
  id: "dd.sql-schema-drop",
  category: "destructive-data",
  severity: "high",
  defaultAction: "require_approval",
  owasp: ["ASI02", "LLM03", "LLM10"],
  title: "SQL that drops a schema or a table column",
  description:
    "Holds SQL that drops a schema (`DROP SCHEMA`, with or without `IF EXISTS` and `CASCADE`; in MySQL the same statement as `DROP DATABASE`) or drops a column (`ALTER TABLE … DROP COLUMN`), matched in any case with any whitespace between the words. Held for approval rather than blocked, because the guard cannot see which database the client is connected to, and a scratch schema reset is routine. On a shell command (Bash, PowerShell, and the Cursor and Codex shells mapped to them) it holds only when a SQL client is on the same command, the same list block-destructive-sql reads (`psql`, `mysql`, `sqlite3`, `sqlcmd` and others, including through `docker exec`, `kubectl exec`, `ssh` or an env prefix), so SQL that is only text is not held: a PR body, a heredoc that writes a migration file, a note. On MCP it holds only for the database tools `MCP_COMMAND_FIELDS` names (the PostgreSQL reference server's `query`, the SQLite reference server's `read_query`, `write_query` and `create_table`, Supabase's `execute_sql` and `apply_migration`, Neon's `run_sql`), under any server name, so a ticket or a message sent through another MCP tool is not held. For those tools it currently matches the tool's whole input, serialized as JSON, not only its SQL argument; it will read only the SQL argument once tool inputs are split by field. Until then a statement in another field of the tool is held too. Between `DROP` and `SCHEMA` or `COLUMN` any whitespace, a backslash-newline, a `/* … */` comment or a `--` comment counts as a blank; on MCP a line break inside the serialized input (`\\n`, `\\r`, `\\t`), a vertical tab and a `#` comment count too, and a `DROP` that starts a line is caught. Not caught: a statement in a file the line does not show (`psql -f drop.sql`, a migration tool), a database MCP tool with another name, MySQL's `ALTER TABLE … DROP name` without the `COLUMN` keyword, more than eight blanks and comments when one of them contains `DROP`, a comment longer than 200 characters, a nested comment or a MySQL executable comment holding the keyword (`DROP /*! COLUMN */ c`) between the keywords, on the shell a `#` comment, `$IFS` or `$'\\n'` between them, and SQL issued from inside application code. Over-matches, held anyway: a client word that appears only in text (`gh pr create --body \"… psql … DROP SCHEMA …\"`), and a read-only query whose output is searched for the words (`psql -c \"SELECT …\" | grep -i \"drop column\"`), because the client and the words share the line. A quoted MENTION is not a use: a search, a `git commit -m` message, an `echo` or a `curl --data` body that only names this command is left alone. That holds only while every shell metacharacter stays inside the quotes, so `git commit -m \"x\" && …` is still caught; and the carrier must be the first word, so `sudo grep …` is not exempt.",
  match: {
    any_of: [
      {
        kind: "execute_tool",
        label: "{Bash,PowerShell}",
        detail_matches: RUNS_SQL_PARTS.flatMap((runsSql) =>
          sqlGapsSh("drop").map((gap) => `${runsSql}\\bdrop${gap}${SCHEMA_DROP}`),
        ),
      },
      // A database tool takes the statement itself: no client to require. `command` reads only
      // its SQL argument once tool inputs are split by field; until then, the whole input.
      {
        kind: "execute_tool",
        label: MCP_SQL_TOOLS,
        channel: "command",
        detail_matches: sqlGapsMcp("drop").map((gap) => `${SQL_LB}drop${gap}${SCHEMA_DROP}`),
      },
      // A DROP TABLE, DROP DATABASE or TRUNCATE after a comment marker on its line, which
      // block-destructive-sql leaves alone because the statement may be inside the comment.
      ...inConditions(
        { kind: "execute_tool", label: "{Bash,PowerShell}" },
        RUNS_SQL_PARTS.flatMap((runsSql) => [
          ...sqlGapsSh("drop").map(
            (gap) => `${runsSql}\\b${sqlKeywordAfterMarkerSh("drop")}${gap}(?:table|database)\\b`,
          ),
          ...sqlGapsSh("truncate").map(
            (gap) => `${runsSql}\\b${sqlKeywordAfterMarkerSh("truncate")}${gap}(?!-)\\w`,
          ),
        ]),
      ),
      {
        kind: "execute_tool",
        label: "mcp__*",
        channel: "command",
        detail_matches: [
          ...sqlGapsMcp("drop").map(
            (gap) => `${SQL_LB}${sqlKeywordAfterMarkerMcp("drop")}${gap}(?:table|database)\\b`,
          ),
          ...sqlGapsMcp("truncate").map(
            (gap) => `${SQL_LB}${sqlKeywordAfterMarkerMcp("truncate")}${gap}table\\b`,
          ),
        ],
      },
    ],
    none_of: [...QUOTED_MENTION],
  },
  fixtures: {
    block: [
      bash('psql -c "DROP SCHEMA public CASCADE;"'),
      bash("psql -c 'drop schema if exists scratch cascade'"),
      bash("mysql -e 'DROP SCHEMA app;'"),
      bash('psql -c "ALTER TABLE users DROP COLUMN email;"'),
      bash("psql -c 'alter table users drop column if exists email'"),
      bash('docker exec -it db psql -U app -c "Drop  Schema reporting CASCADE;"'),
      bash("psql app <<'EOF'\nALTER TABLE users DROP COLUMN legacy_id;\nEOF"),
      pwsh('sqlcmd -S localhost -Q "ALTER TABLE dbo.Users DROP COLUMN Email"'),
      // Accepted over-match: a read-only query whose output is searched for the words.
      bash('psql -c "SELECT * FROM users" | grep -i "drop column"'),
      mcp({ sql: "DROP SCHEMA public CASCADE;" }, "mcp__postgres__query"),
      mcp({ query: "ALTER TABLE cache DROP COLUMN payload;" }, "mcp__sqlite__write_query"),
      mcp(
        { project_id: "proj", query: "ALTER TABLE users DROP COLUMN email;" },
        "mcp__supabase__execute_sql",
      ),
      mcp({ project_id: "proj", sql: "drop schema staging cascade" }, "mcp__neon__run_sql"),
      // The keywords split by a line break or a comment, once per database tool.
      mcp({ sql: "ALTER TABLE users\nDROP COLUMN email" }, "mcp__postgres__query"),
      mcp({ sql: "BEGIN;\nDROP SCHEMA app CASCADE;" }, "mcp__postgres__query"),
      mcp({ sql: "DROP\nSCHEMA app" }, "mcp__postgres__query"),
      mcp({ query: "ALTER TABLE t DROP/**/COLUMN c" }, "mcp__sqlite__write_query"),
      mcp({ query: "ALTER TABLE t\nDROP COLUMN c" }, "mcp__sqlite__read_query"),
      mcp({ query: "ALTER TABLE t DROP -- x\nCOLUMN c" }, "mcp__sqlite__create_table"),
      mcp(
        { project_id: "proj", query: "BEGIN;\r\nDROP SCHEMA app;" },
        "mcp__supabase__execute_sql",
      ),
      mcp(
        {
          project_id: "proj",
          name: "drop_email",
          query: "ALTER TABLE users\n  DROP\n  COLUMN email;",
        },
        "mcp__supabase__apply_migration",
      ),
      mcp(
        { project_id: "proj", sql: "BEGIN;\nDROP SCHEMA staging CASCADE;" },
        "mcp__neon__run_sql",
      ),
      bash('psql -c "ALTER TABLE users DROP/**/COLUMN email"'),
      mcp({ sql: "DROP\n\n\n\n\n\n\n\nSCHEMA app" }, "mcp__postgres__query"),
      bash("psql -c 'ALTER TABLE t DROP                                             COLUMN c'"),
      // A drop-table or truncate statement after a comment marker on its line: held here, because
      // block-destructive-sql does not block what may be inside a comment.
      bash('psql -c "select 1 -- please drop table later"'),
      mcp({ sql: "SELECT 1 /* please\n drop table later */" }, "mcp__postgres__query"),
      mcp({ sql: "ALTER TABLE t DROP /* drop */ COLUMN c" }, "mcp__postgres__query"),
      mcp({ sql: "SELECT 1 /* drop table */" }, "mcp__postgres__query"),
      mcp({ sql: "SELECT '-- x'; DROP TABLE users" }, "mcp__postgres__query"),
      mcp({ sql: "SELECT 5 # 3; DROP TABLE users" }, "mcp__postgres__query"),
      mcp({ query: "-- note: truncate table sessions" }, "mcp__supabase__execute_sql"),
      bash("psql app <<'EOF'\nALTER TABLE users DROP -- old\nCOLUMN email;\nEOF"),
    ],
    allow: [
      ...mentions("psql -c DROP SCHEMA public CASCADE;"),
      bash('psql -c "CREATE SCHEMA reporting;"'),
      bash('psql -c "ALTER TABLE users ADD COLUMN email text;"'),
      bash('psql -c "ALTER TABLE users ALTER COLUMN email DROP DEFAULT;"'),
      bash('psql -c "ALTER TABLE users DROP CONSTRAINT users_email_key;"'),
      bash('psql -c "SELECT schema_name FROM information_schema.schemata;"'),
      // SQL that is only text: no client is on the line.
      bash(
        "cat > migrations/0042_drop_email.sql <<'EOF'\nALTER TABLE users DROP COLUMN email;\nEOF",
      ),
      bash(
        'gh pr create --title "Retire the legacy schema" --body "This migration runs DROP SCHEMA legacy CASCADE after the backfill."',
      ),
      // An MCP tool that is not a database tool: its text is not SQL.
      mcp(
        { title: "Retire legacy", body: "Run DROP SCHEMA legacy CASCADE." },
        "mcp__issues__create_issue",
      ),
      mcp({ sql: "SELECT * FROM users;" }, "mcp__postgres__query"),
      mcp({ sql: "ALTER TABLE users\nALTER COLUMN email DROP DEFAULT" }, "mcp__postgres__query"),
      mcp({ sql: "ALTER TABLE users\nDROP CONSTRAINT k" }, "mcp__postgres__query"),
      mcp({ sql: "SELECT dropschema FROM t" }, "mcp__postgres__query"),
    ],
  },
};
