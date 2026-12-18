/**
 * Label globs, read without a glob library so the corpus entry stays dependency-free. Used to
 * pick the tool a generated fixture is sent through; not part of the package's API.
 */

/**
 * The alternatives a label glob names: each `{a,b}` group expanded, innermost first. The labels
 * in this catalog use only `{…}` groups and `*`.
 */
export function labelAlternatives(label: string): string[] {
  const group = /\{([^{}]*)\}/.exec(label);
  if (group === null) return [label];
  const head = label.slice(0, group.index);
  const tail = label.slice(group.index + group[0].length);
  return (group[1] as string)
    .split(",")
    .flatMap((choice) => labelAlternatives(`${head}${choice}${tail}`));
}

/**
 * Whether a label glob admits `tool`, as the engine's glob match does for the labels in this
 * catalog: `{…}` alternatives, `*` for any run of characters, case ignored. A test holds it to
 * picomatch on every label here.
 */
export function labelAdmits(label: string | undefined, tool: string): boolean {
  if (label === undefined) return true;
  return labelAlternatives(label).some((alternative) => {
    const source = alternative
      .split("*")
      .map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&"))
      .join(".*");
    return new RegExp(`^${source}$`, "i").test(tool);
  });
}
