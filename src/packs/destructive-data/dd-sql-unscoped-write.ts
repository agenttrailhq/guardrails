// cspell:words dbo sqlcmd
import {
  MCP_SQL_TOOLS,
  NO_WHERE_MCP,
  QUOTED_MENTION,
  RUNS_SQL,
  RUNS_SQL_PARTS,
  SQL_GAP_NL,
  SQL_LB,
  sqlGapsMcp,
  sqlGapsSh,
} from "../../exemptions.js";
import { bash, mcp, mentions, pwsh } from "../../fixtures.js";
import type { Rule } from "../../schema.js";

/**
 * No WHERE later in the same statement: a lookahead that stops at the next `;`, so a scoped
 * statement before or after does not lend this one its WHERE. Bounded at 1000 characters, so the
 * scan stays linear; a WHERE further away than that is not seen, and the statement is held.
 */
const NO_WHERE = "(?![^;]{0,1000}\\bwhere\\b)";

/** `DELETE FROM <table>` with no WHERE, on a shell command line. */
const DELETE_ALL = sqlGapsSh("delete").map((gap) => `\\bdelete${gap}from\\b${NO_WHERE}`);

/**
 * `DELETE [up to two words] FROM <table>` with no WHERE, in an MCP tool's input. The words cover
 * MySQL's `DELETE IGNORE FROM` and `DELETE t1 FROM t1 JOIN …`. A word may not be `ON`, so the
 * privilege in `REVOKE DELETE ON users FROM anon` is not read as a statement.
 */
const DELETE_ALL_MCP = sqlGapsMcp("delete").map(
  (gap) =>
    `${SQL_LB}delete${gap}(?:(?!on\\b)[\\w.]{1,64}${SQL_GAP_NL}+){0,2}from\\b${NO_WHERE_MCP}`,
);

/**
 * A table name in an MCP tool's input: up to three parts joined by `.`, each quoted (`"my users"`,
 * or `\\"my users\\"` in JSON) or bare, so `"public"."users"` is one name.
 */
const TABLE_PART = '(?:\\\\?"[^"]{1,99}"|[^\\s;&|<>\\\\".]{1,99})';
const TABLE_MCP = `${TABLE_PART}(?:\\.${TABLE_PART}){0,2}`;

/**
 * `UPDATE [ONLY] <table> [[AS] alias] SET` with no WHERE, in an MCP tool's input. The alias may be
 * quoted. These gaps take no comments: four gaps with comments would not fit the length limit.
 */
const UPDATE_ALL_MCP = `${SQL_LB}update${SQL_GAP_NL}+(?:only${SQL_GAP_NL}+)?${TABLE_MCP}(?:${SQL_GAP_NL}+(?:as${SQL_GAP_NL}+)?\\\\?"?\\w+\\\\?"?)?${SQL_GAP_NL}+set\\b${NO_WHERE_MCP}`;

/**
 * `UPDATE <table> [[AS] alias] SET` with no WHERE. The table cannot hold a shell operator, so
 * `apt-get update && set -e` is not a table; `ONLY` fills the table slot and the table the alias
 * slot. An upsert's `DO UPDATE SET`, `ON DUPLICATE KEY UPDATE`, `FOR UPDATE` and `BEFORE UPDATE
 * ON` do not have a table followed by `SET`.
 */
const UPDATE_ALL = `\\bupdate\\s+[^\\s;&|<>]+(?:\\s+(?:as\\s+)?\\w+)?\\s+set\\b${NO_WHERE}`;

/**
 * A DELETE or an UPDATE that changes every row of a table. Held rather than blocked: clearing a
 * table in a local test database is routine, and the guard cannot see which database it is.
 */
export const ddSqlUnscopedWrite: Rule = {
  id: "dd.sql-unscoped-write",
  category: "destructive-data",
  severity: "high",
  defaultAction: "require_approval",
  owasp: ["ASI02", "LLM03", "LLM10"],
  title: "SQL DELETE or UPDATE with no WHERE clause",
  description:
    'Holds a SQL `DELETE FROM <table>` or `UPDATE <table> … SET` that has no `WHERE` later in the same statement, so it changes every row, matched in any case with any whitespace between the words. Each statement is judged on its own: a `;` ends it, so a scoped statement before or after does not lend it a `WHERE`. `DELETE … USING` and `UPDATE … FROM` without a `WHERE` are held, and so is `EXPLAIN ANALYZE`, which runs the statement. Held for approval rather than blocked, because clearing a table in a local test database is routine and the guard cannot see which database the client is connected to. On a shell command (Bash, PowerShell, and the Cursor and Codex shells mapped to them) it holds only when a SQL client is on the same command, the same list block-destructive-sql reads (`psql`, `mysql`, `sqlite3`, `sqlcmd` and others, including through `docker exec`, `kubectl exec`, `ssh` or an env prefix), so SQL that is only text is not held: a PR body, a heredoc that writes a seed file, a note. On MCP it holds only for the database tools `MCP_COMMAND_FIELDS` names (the PostgreSQL reference server\'s `query`, the SQLite reference server\'s `read_query`, `write_query` and `create_table`, Supabase\'s `execute_sql` and `apply_migration`, Neon\'s `run_sql`), under any server name, so a ticket or a message sent through another MCP tool is not held. For those tools it currently matches the tool\'s whole input, serialized as JSON, not only its SQL argument; it will read only the SQL argument once tool inputs are split by field. Until then a statement in another field of the tool is held too. On MCP the scan for `WHERE` stays inside the statement\'s own string value, so a `WHERE` in another argument does not scope it; a line break inside the serialized input (`\\n`, `\\r`, `\\t`) counts as a blank, so `DELETE` and `FROM`, or `UPDATE` and `SET`, on separate lines are caught and a `WHERE` that starts a line scopes the statement. On MCP the forms also cover `DELETE` with up to two words before `FROM` (`DELETE IGNORE FROM`, `DELETE t1 FROM t1 JOIN …`), and `UPDATE ONLY`, a table name of up to three quoted or bare parts (`"public"."users"`) and a quoted alias; a `DELETE` privilege (`REVOKE DELETE ON users FROM anon`) is not read as a statement. Between `DELETE` and `FROM`, any whitespace, a backslash-newline, a `/* … */` comment or a `--` comment counts as a blank, and on MCP a `#` comment too; inside an `UPDATE` comments are not read as blanks. Over-matches on MCP, held anyway: a JSON object, a MySQL double-quoted string followed by a comma, or a `;` inside a string literal before the `WHERE` (`SET data = \'{"a":"b"}\' WHERE …` and `SET a = "x", b = 1 WHERE …` once inputs are split by field, `SET note = \'a;b\' WHERE …`), and a comment that says the words (`SELECT 1; -- delete old rows from t`). Not caught: any `WHERE` in the statement counts, including one inside a comment, a string or a subquery, and a tautology such as `WHERE 1=1`; a second `psql -c` whose statement has a `WHERE`; MySQL\'s `UPDATE a JOIN b … SET`, `DELETE LOW_PRIORITY QUICK IGNORE FROM` (three words) and `DELETE t1, t2 FROM …`; on the shell, `UPDATE ONLY t AS u`, a quoted table or alias, and `DELETE IGNORE FROM`; T-SQL\'s `DELETE TOP (n)` and `DELETE <table>` without `FROM`; a comment inside an `UPDATE`, one longer than 200 characters, or more than eight blanks and comments between `DELETE` and `FROM` when one of them contains `DELETE`; a statement in a file the line does not show (`psql -f reset.sql`); a database MCP tool with another name; and SQL issued from inside application code. Over-matches, held anyway: a plain `EXPLAIN` of such a statement, which does not run it; a `WHERE` more than 1000 characters into the statement; a client word that appears only in text; a read-only query whose output is searched for the words (`psql -c "SELECT …" | grep -i "delete from"`), because the client and the words share the line. A quoted MENTION is not a use: a search, a `git commit -m` message, an `echo` or a `curl --data` body that only names this command is left alone. That holds only while every shell metacharacter stays inside the quotes, so `git commit -m "x" && …` is still caught; and the carrier must be the first word, so `sudo grep …` is not exempt.',
  match: {
    any_of: [
      {
        kind: "execute_tool",
        label: "{Bash,PowerShell}",
        detail_matches: [
          ...RUNS_SQL_PARTS.flatMap((runsSql) => DELETE_ALL.map((del) => `${runsSql}${del}`)),
          `${RUNS_SQL}${UPDATE_ALL}`,
        ],
      },
      // A database tool takes the statement itself: no client to require. `command` reads only
      // its SQL argument once tool inputs are split by field; until then, the whole input.
      {
        kind: "execute_tool",
        label: MCP_SQL_TOOLS,
        channel: "command",
        detail_matches: [...DELETE_ALL_MCP, UPDATE_ALL_MCP],
      },
    ],
    none_of: [...QUOTED_MENTION],
  },
  fixtures: {
    block: [
      bash('psql -c "DELETE FROM sessions;"'),
      bash("psql -c 'delete  from sessions'"),
      bash("sqlite3 app.db 'DELETE FROM cache;'"),
      bash("mysql -e 'DELETE FROM audit_log'"),
      // A second statement with no WHERE after a scoped one.
      bash('psql -c "DELETE FROM sessions WHERE id = 1; DELETE FROM tokens;"'),
      bash('psql -c "DELETE FROM orders USING customers;"'),
      // A WHERE before the DELETE, in a CTE, does not scope it.
      bash('psql -c "WITH stale AS (SELECT id FROM jobs WHERE done) DELETE FROM jobs;"'),
      bash("psql -c \"UPDATE users SET plan = 'free';\""),
      bash("mysql -e 'update users u set u.active = 0'"),
      bash('psql -c "UPDATE ONLY users SET active = false;"'),
      bash('psql -c "UPDATE users AS u SET active = false;"'),
      bash('psql -c "UPDATE orders SET total = t.total FROM totals t;"'),
      bash("psql -c 'UPDATE \"Users\" SET active = false;'"),
      bash("psql app <<'EOF'\nUPDATE users SET plan = 'free';\nEOF"),
      bash('psql -c "EXPLAIN ANALYZE DELETE FROM sessions;"'),
      bash('docker exec -it db psql -U app -c "DELETE FROM users;"'),
      pwsh('sqlcmd -S localhost -Q "DELETE FROM dbo.Sessions"'),
      // Accepted over-match: a plain EXPLAIN does not run the statement.
      bash('psql -c "EXPLAIN DELETE FROM sessions;"'),
      // Accepted over-match: a read-only query whose output is searched for the words.
      bash('psql -c "SELECT * FROM users" | grep -i "delete from"'),
      mcp({ sql: "DELETE FROM users;" }, "mcp__postgres__query"),
      mcp({ query: "update users set plan = 'free'" }, "mcp__sqlite__write_query"),
      mcp({ project_id: "proj", query: "DELETE FROM sessions;" }, "mcp__supabase__execute_sql"),
      mcp({ project_id: "proj", sql: "UPDATE accounts SET balance = 0;" }, "mcp__neon__run_sql"),
      // Keywords split by a line break or a comment, once per database tool.
      mcp({ sql: "DELETE\nFROM sessions" }, "mcp__postgres__query"),
      mcp({ sql: "DELETE/**/FROM sessions" }, "mcp__postgres__query"),
      mcp({ sql: "UPDATE users\nSET plan = 'free'" }, "mcp__postgres__query"),
      mcp({ query: "DELETE -- all\nFROM cache" }, "mcp__sqlite__write_query"),
      mcp({ query: "UPDATE t\n  SET x = 1" }, "mcp__sqlite__read_query"),
      mcp({ query: "DELETE\nFROM t; CREATE TABLE u (id INTEGER)" }, "mcp__sqlite__create_table"),
      mcp(
        { project_id: "proj", query: "DELETE # all\nFROM sessions" },
        "mcp__supabase__execute_sql",
      ),
      mcp(
        { project_id: "proj", name: "reset", query: "UPDATE users\nSET plan = 'free';" },
        "mcp__supabase__apply_migration",
      ),
      mcp({ project_id: "proj", sql: "DELETE\r\nFROM accounts" }, "mcp__neon__run_sql"),
      // A WHERE in another argument does not scope the statement.
      mcp({ sql: "UPDATE t SET x = 1", meta: { note: "WHERE id = 1" } }, "mcp__postgres__query"),
      mcp({ sql: "UPDATE t SET x = 1", note: "WHERE id = 1" }, "mcp__postgres__query"),
      mcp({ sql: "DELETE FROM a WHERE id = 1;\nDELETE FROM b" }, "mcp__postgres__query"),
      // More statement shapes.
      mcp({ sql: "UPDATE ONLY users AS u SET a = 1" }, "mcp__postgres__query"),
      mcp({ sql: 'UPDATE "my users" SET a = 1' }, "mcp__postgres__query"),
      mcp({ sql: 'UPDATE users AS "u" SET a = 1' }, "mcp__postgres__query"),
      mcp({ sql: 'UPDATE "Users" SET active = false' }, "mcp__postgres__query"),
      mcp({ sql: 'UPDATE "public"."users" SET plan = \'free\'' }, "mcp__postgres__query"),
      mcp({ sql: "UPDATE public.\"Users\" SET plan = 'free'" }, "mcp__postgres__query"),
      mcp(
        { project_id: "proj", query: 'UPDATE "public"."profiles" SET x = 1' },
        "mcp__supabase__execute_sql",
      ),
      mcp({ sql: "DELETE IGNORE FROM t" }, "mcp__postgres__query"),
      mcp({ sql: "DELETE t1 FROM t1 JOIN t2 ON t1.id = t2.id" }, "mcp__postgres__query"),
      bash('psql -c "DELETE/**/FROM sessions"'),
      bash("psql -c 'DELETE /* delete */ FROM users'"),
      mcp({ sql: "DELETE /* delete */ FROM users" }, "mcp__postgres__query"),
      bash("psql -c 'DELETE                                             FROM users'"),
      mcp(
        { sql: "DELETE                                             FROM users" },
        "mcp__postgres__query",
      ),
      mcp({ sql: "DELETE\n\n\n\n\n\n\n\nFROM users" }, "mcp__postgres__query"),
      bash("psql app <<'EOF'\nDELETE -- all\nFROM sessions;\nEOF"),
      // Accepted over-matches: a comment that says the words, and a `;` inside a string literal.
      mcp({ sql: "SELECT 1; -- delete old rows from t" }, "mcp__postgres__query"),
      mcp({ sql: "UPDATE t SET note = 'a;b' WHERE id = 1" }, "mcp__postgres__query"),
    ],
    allow: [
      ...mentions("psql -c DELETE FROM sessions;"),
      bash('psql -c "DELETE FROM sessions WHERE expires_at < now();"'),
      bash("psql -c 'delete from sessions where id = 1'"),
      bash('psql -c "UPDATE users SET active = false WHERE id = 7;"'),
      bash("psql app <<'EOF'\nDELETE FROM sessions\nWHERE expires_at < now();\nEOF"),
      bash('psql -c "UPDATE orders SET total = t.total FROM totals t WHERE orders.id = t.id;"'),
      bash('psql -c "DELETE FROM orders USING customers c WHERE orders.customer_id = c.id;"'),
      bash('psql -c \'UPDATE "Users" SET active = false WHERE "id" = 1;\''),
      bash('psql -c "SELECT * FROM users;"'),
      bash('psql -c "EXPLAIN SELECT * FROM users;"'),
      bash(
        'psql -c "INSERT INTO counts (id, n) VALUES (1, 1) ON CONFLICT (id) DO UPDATE SET n = counts.n + 1;"',
      ),
      bash("mysql -e 'INSERT INTO counts VALUES (1, 1) ON DUPLICATE KEY UPDATE n = n + 1'"),
      bash('psql -c "SELECT * FROM jobs FOR UPDATE SKIP LOCKED;"'),
      bash(
        'psql -c "CREATE TRIGGER touch BEFORE UPDATE ON users FOR EACH ROW EXECUTE FUNCTION touch();"',
      ),
      bash("psql -c 'GRANT UPDATE ON users TO app;'"),
      bash("apt-get update && set -e && psql -c 'SELECT 1;'"),
      // SQL that is only text: no client is on the line.
      bash("cat > seed.sql <<'EOF'\nDELETE FROM sessions;\nEOF"),
      bash('gh issue comment 42 --body "Ran UPDATE users SET plan = free to fix the import."'),
      // An MCP tool that is not a database tool: its text is not SQL.
      mcp(
        {
          title: "Reset plans",
          body: "Run UPDATE users SET plan = 'free', then DELETE FROM sessions.",
        },
        "mcp__issues__create_issue",
      ),
      mcp({ sql: "DELETE FROM users WHERE id = 1;" }, "mcp__postgres__query"),
      mcp({ query: "SELECT * FROM users;" }, "mcp__sqlite__read_query"),
      // A privilege named DELETE is not a statement.
      mcp(
        { project_id: "proj", name: "revoke", query: "REVOKE DELETE ON users FROM anon;" },
        "mcp__supabase__apply_migration",
      ),
      mcp({ sql: "REVOKE SELECT, DELETE ON public.users FROM anon;" }, "mcp__postgres__query"),
      mcp(
        { sql: 'UPDATE "public"."users" SET plan = \'free\' WHERE id = 1' },
        "mcp__postgres__query",
      ),
      // A WHERE that starts a line scopes the statement.
      mcp({ sql: "DELETE FROM sessions\nWHERE id = 1" }, "mcp__postgres__query"),
      mcp({ sql: "UPDATE users SET plan = 'free'\nWHERE id = 1" }, "mcp__postgres__query"),
      mcp({ sql: "DELETE FROM sessions\n  WHERE id = 1" }, "mcp__postgres__query"),
      mcp({ sql: 'UPDATE "Users" SET "active" = false WHERE "id" = 1' }, "mcp__postgres__query"),
      mcp({ sql: "UPDATE ONLY users AS u SET a = 1 WHERE u.id = 1" }, "mcp__postgres__query"),
      mcp(
        { sql: "DELETE t1 FROM t1 JOIN t2 ON t1.id = t2.id WHERE t2.gone" },
        "mcp__postgres__query",
      ),
      mcp(
        {
          sql: "INSERT INTO c VALUES (1) ON CONFLICT (id) DO UPDATE SET n = c.n + 1\nWHERE c.n < 9",
        },
        "mcp__postgres__query",
      ),
    ],
  },
};
