import { stepFacts } from "./facts.ts";
import type { Step } from "./steps.ts";
import type { Finding } from "./trace.ts";

export interface FactRow {
  label: string;
  good?: string;
  bad?: string;
  same: boolean;
}

export interface StepRow {
  good?: Step;
  bad?: Step;
  facts: FactRow[];
  same: boolean;
}

export interface Comparison {
  steps: StepRow[];
  /** Problems and warnings that only the bad trace has. */
  newFindings: Finding[];
}

function key(step: Step): string {
  return `${step.kind} ${step.saml?.type ?? ""}`;
}

/** Longest common subsequence of step kinds, so a missing step does not shift all later ones. */
function align(
  good: Step[],
  bad: Step[],
): [Step | undefined, Step | undefined][] {
  const width = bad.length + 1;
  const best = new Uint32Array((good.length + 1) * width);
  const at = (i: number, j: number) => best[i * width + j] ?? 0;
  const matches = (i: number, j: number) =>
    key(good[i] as Step) === key(bad[j] as Step);
  for (let i = good.length - 1; i >= 0; i--) {
    for (let j = bad.length - 1; j >= 0; j--) {
      best[i * width + j] = matches(i, j)
        ? at(i + 1, j + 1) + 1
        : Math.max(at(i + 1, j), at(i, j + 1));
    }
  }
  const pairs: [Step | undefined, Step | undefined][] = [];
  let i = 0;
  let j = 0;
  while (i < good.length || j < bad.length) {
    if (i < good.length && j < bad.length && matches(i, j))
      pairs.push([good[i++], bad[j++]]);
    else if (
      j >= bad.length ||
      (i < good.length && at(i + 1, j) >= at(i, j + 1))
    ) {
      pairs.push([good[i++], undefined]);
    } else pairs.push([undefined, bad[j++]]);
  }
  return pairs;
}

function compareFacts(good: Step, bad: Step): FactRow[] {
  const rows: FactRow[] = [];
  const left = [
    { label: "Address", value: good.target, compare: good.target },
    ...stepFacts(good),
  ];
  const right = [
    { label: "Address", value: bad.target, compare: bad.target },
    ...stepFacts(bad),
  ];
  for (const fact of left) {
    const index = right.findIndex((f) => f.label === fact.label);
    const other = index === -1 ? undefined : right.splice(index, 1)[0];
    const row: FactRow = {
      label: fact.label,
      good: fact.value,
      same: other?.compare === fact.compare,
    };
    if (other) row.bad = other.value;
    rows.push(row);
  }
  for (const fact of right)
    rows.push({ label: fact.label, bad: fact.value, same: false });
  return rows;
}

export interface Side {
  steps: Step[];
  findings: Finding[];
}

/** Compares protocol steps only. Ordinary page loads differ too much to be useful. */
export function compareTraces(good: Side, bad: Side): Comparison {
  const protocol = (side: Side) => side.steps.filter((s) => s.kind !== "page");
  const steps = align(protocol(good), protocol(bad)).map(([g, b]): StepRow => {
    const facts = g && b ? compareFacts(g, b) : [];
    const row: StepRow = {
      facts,
      same: g !== undefined && b !== undefined && facts.every((f) => f.same),
    };
    if (g) row.good = g;
    if (b) row.bad = b;
    return row;
  });
  const failed = (f: Finding) =>
    f.severity === "problem" || f.severity === "warning";
  const known = new Set(
    good.findings.filter(failed).map((f) => `${f.id} ${f.title}`),
  );
  return {
    steps,
    newFindings: bad.findings.filter(
      (f) => failed(f) && !known.has(`${f.id} ${f.title}`),
    ),
  };
}
