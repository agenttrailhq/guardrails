// cspell:words IOSFODNN pousr
/**
 * Sample credentials in this repository are documented examples or built at runtime.
 *
 * Rules about secrets need secret-shaped fixtures. A secret scanner run over this package, or
 * over anything that bundles it, cannot tell a fixture from a real key, so a literal in the
 * source ends up flagged in every consumer's build. The convention, used throughout
 * `block-hardcoded-secrets`: an AWS access key id is either AWS's documented example key or is
 * assembled at runtime from `"EXAMPLE"` (`` `AKIA${"EXAMPLE".repeat(3).slice(0, 16)}` ``), and a
 * GitHub token is built the same way. No source, fixture or document holds any other literal of
 * those shapes.
 *
 * The patterns below are assembled from parts so this file does not hold the shapes it bans.
 */

import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

/** Build output and installed packages are not this repository's source. */
const SKIPPED_DIRS = new Set(["node_modules", "dist", ".git", "coverage"]);
const TEXT_FILE = /\.(ts|mts|cts|js|mjs|cjs|json|md|ya?ml|txt)$/;

/** AWS's documented example access key id. */
const DOCUMENTED_AWS_KEY_ID = ["AKIA", "IOSFODNN7", "EXAMPLE"].join("");

/** An AWS access key id: a long-term (`AKIA`) or temporary (`ASIA`) prefix and 16 characters. */
const AWS_KEY_ID = new RegExp(`\\b(?:AKI|ASI)A[0-9A-Z]{16}\\b`, "g");

/** A GitHub token: a `gh?_` prefix and at least 36 characters. */
const GITHUB_TOKEN = new RegExp(`\\bgh[pousr]_[A-Za-z0-9]{36,}\\b`, "g");

function sourceFiles(dir: string): string[] {
  const files: string[] = [];
  for (const name of readdirSync(dir)) {
    if (SKIPPED_DIRS.has(name)) continue;
    const path = join(dir, name);
    if (statSync(path).isDirectory()) files.push(...sourceFiles(path));
    else if (TEXT_FILE.test(name)) files.push(path);
  }
  return files;
}

/** Each banned literal in `text`, as `line: kind`. The value itself is never reported. */
function findings(text: string): string[] {
  const found: string[] = [];
  text.split("\n").forEach((line, i) => {
    for (const match of line.matchAll(AWS_KEY_ID)) {
      if (match[0] !== DOCUMENTED_AWS_KEY_ID) found.push(`${i + 1}: AWS access key id`);
    }
    for (const _match of line.matchAll(GITHUB_TOKEN)) found.push(`${i + 1}: GitHub token`);
  });
  return found;
}

describe("sample credentials", () => {
  it("are found when literal, and the documented example and runtime-built values are not", () => {
    // Built here, never written out, as the fixtures are.
    const literalKey = `AKIA${"Q7".repeat(8)}`;
    const literalToken = `ghp_${"a1".repeat(18)}`;
    expect(findings(`export AWS_ACCESS_KEY_ID=${literalKey}`)).toEqual(["1: AWS access key id"]);
    expect(findings(`x\nGH_TOKEN=${literalToken}`)).toEqual(["2: GitHub token"]);
    expect(findings(`export AWS_ACCESS_KEY_ID=${DOCUMENTED_AWS_KEY_ID}`)).toEqual([]);
    expect(findings('`AKIA${"EXAMPLE".repeat(3).slice(0, 16)}`')).toEqual([]);
  });

  it("no source, fixture or document holds a literal AWS key id or GitHub token", () => {
    const files = sourceFiles(ROOT);
    expect(files.length).toBeGreaterThan(50);
    const offenders = files.flatMap((path) =>
      findings(readFileSync(path, "utf8")).map((f) => `${relative(ROOT, path)}:${f}`),
    );
    expect(offenders).toEqual([]);
  });
});
