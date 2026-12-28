import { compareTraces, type StepRow } from "../core/compare.ts";
import { stepFacts } from "../core/facts.ts";
import { openTrace } from "../core/open.ts";
import type { Step } from "../core/steps.ts";
import { stamp } from "../core/time.ts";
import {
  type Finding,
  parseTrace,
  type Severity,
  type Trace,
} from "../core/trace.ts";
import { type Certificate, parseCertificates } from "../core/x509.ts";
import { formatXml } from "../core/xml.ts";
import { TRACE_KEY } from "../extension/messages.ts";
import { h, maskedText } from "./dom.ts";
import { SAMPLE_BAD, SAMPLE_GOOD } from "./samples.ts";
import { createSession, type Session } from "./session.ts";

const $ = <T extends HTMLElement>(id: string) =>
  document.getElementById(id) as T;

let current: Session | null = null;
let good: Session | null = null;
let selected: number | null = null;
let expected: Certificate[] = [];
let expectedText = "";
let showPages = true;
let showEqual = false;
/** The trace on screen is the one being recorded, so it follows the recorder. */
let live = false;
let pickFor: "current" | "good" = "current";

// ------------------------------------------------------------------------------- loading

function message(text: string | null): void {
  $("message").textContent = text;
  $("message").hidden = text === null;
}

function run(action: () => Promise<void> | void): void {
  message(null);
  Promise.resolve()
    .then(action)
    .catch((error: unknown) =>
      message(error instanceof Error ? error.message : String(error)),
    );
}

async function show(
  trace: Trace,
  options: { keep?: boolean } = {},
): Promise<void> {
  current = await createSession(trace, expected);
  if (!options.keep) {
    selected = null;
    good = null;
    $<HTMLInputElement>("secrets").checked = false;
  }
  if (!current.steps.some((_, index) => index === selected)) {
    const wrong = current.findings.find(
      (f) => f.severity === "problem" && f.events.length > 0,
    );
    const seq = wrong?.events.at(-1);
    const index = current.steps.findIndex(
      (s) => s.event.seq === seq && s.kind !== "page",
    );
    selected =
      index >= 0
        ? index
        : Math.max(
            0,
            current.steps.findIndex((s) => s.kind !== "page"),
          );
  }
  render();
}

async function openFile(file: File, target: "current" | "good"): Promise<void> {
  const trace = await openTrace(await file.text());
  if (target === "good" && current) {
    good = await createSession(trace);
    render();
  } else {
    live = false;
    await show(trace);
  }
}

/** Loads the samples that were recorded with the extension against a fake identity provider. */
async function openSample(compare: boolean): Promise<void> {
  live = false;
  await show(parseTrace(SAMPLE_BAD));
  if (!compare) return;
  good = await createSession(parseTrace(SAMPLE_GOOD));
  render();
}

function pick(target: "current" | "good"): void {
  pickFor = target;
  const input = $<HTMLInputElement>("file");
  input.value = "";
  input.click();
}

// ------------------------------------------------------------------------------- rendering

function steps(session: Session): Step[] {
  return $<HTMLInputElement>("secrets").checked
    ? session.steps
    : session.maskedSteps;
}

function render(): void {
  const masked = current?.original.masked ?? false;
  $("name").textContent = current
    ? `${current.masked.name}${current.original.startedAt === null ? "" : `, ${stamp(current.original.startedAt)}`}${masked ? " (masked file)" : ""}`
    : "";
  $("secrets-label").hidden = !current || masked;
  $("compare").hidden = !current;
  $("export").hidden = !current;
  const main = $("main");
  const focus = document.activeElement?.id;
  if (!current) main.replaceChildren(startView());
  else if (good) main.replaceChildren(compareView(good, current));
  else main.replaceChildren(findingsView(current), stepsView(current));
  // Rendering replaces the element that had the focus.
  if (focus) document.getElementById(focus)?.focus({ preventScroll: true });
}

function startView(): HTMLElement {
  const inExtension =
    typeof chrome !== "undefined" && chrome.storage?.session !== undefined;
  return h(
    "section",
    { class: "panel start" },
    h("h2", {}, inExtension ? "No trace yet" : "Open a login trace"),
    h(
      "p",
      {},
      inExtension
        ? "Go to the sign-in page, open ssotrail from the toolbar and press Record this tab. Or open a trace someone sent you."
        : "Open a file exported by ssotrail or SAML-tracer, or drop it on this page. It is read here and goes nowhere: this page cannot make network requests.",
    ),
    h(
      "div",
      {},
      h(
        "button",
        { type: "button", class: "primary", onclick: () => pick("current") },
        "Open a trace file",
      ),
      h(
        "button",
        {
          type: "button",
          id: "sample",
          onclick: () => run(() => openSample(false)),
        },
        "Try a sample: failed SAML login",
      ),
      h(
        "button",
        {
          type: "button",
          id: "sample-compare",
          onclick: () => run(() => openSample(true)),
        },
        "Compare two samples",
      ),
    ),
  );
}

const LEVELS: Record<Severity, string> = {
  problem: "Problem",
  warning: "Warning",
  info: "Note",
  ok: "Passed",
};

function count(findings: Finding[], severity: Severity, word: string): string {
  const n = findings.filter((f) => f.severity === severity).length;
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

function findingItem(finding: Finding, session: Session | null): HTMLElement {
  return h(
    "li",
    { class: "finding" },
    h("span", { class: `level ${finding.severity}` }, LEVELS[finding.severity]),
    h("h3", {}, finding.title),
    session !== null &&
      h(
        "span",
        { class: "refs" },
        ...finding.events.map((seq) =>
          h(
            "button",
            {
              type: "button",
              "aria-label": `Show step ${seq}`,
              onclick: () => {
                const matches = session.steps.flatMap((s, i) =>
                  s.event.seq === seq ? [i] : [],
                );
                select(matches.at(-1) ?? 0);
                document
                  .querySelector(".detail")
                  ?.scrollIntoView({ block: "nearest" });
              },
            },
            `#${seq}`,
          ),
        ),
      ),
    h("p", {}, maskedText(finding.detail)),
  );
}

function findingsView(session: Session): HTMLElement {
  const { findings, original } = session;
  const open = findings.filter((f) => f.severity !== "ok");
  const passed = findings.filter((f) => f.severity === "ok");
  const problems = findings.some((f) => f.severity === "problem");
  const warnings = findings.some((f) => f.severity === "warning");
  return h(
    "section",
    { class: "panel", "aria-label": "Findings" },
    h(
      "div",
      { class: "verdict" },
      h(
        "h2",
        {},
        problems
          ? "This login has problems"
          : warnings
            ? "No clear problem, but check the warnings"
            : "No problems found",
      ),
      h(
        "p",
        {},
        `${count(findings, "problem", "problem")}, ${count(findings, "warning", "warning")}, ${passed.length} passed`,
      ),
    ),
    original.truncated &&
      h(
        "p",
        { class: "level warning" },
        "The recording reached its size limit. Later requests are missing.",
      ),
    h("ul", { class: "findings" }, ...open.map((f) => findingItem(f, session))),
    passed.length > 0 &&
      h(
        "details",
        {},
        h("summary", {}, `Show the ${passed.length} checks that passed`),
        h(
          "ul",
          { class: "findings" },
          ...passed.map((f) => findingItem(f, session)),
        ),
      ),
    !original.masked && certificateForm(session),
  );
}

function certificateForm(session: Session): HTMLElement | null {
  if (!session.steps.some((s) => s.kind === "saml-response")) return null;
  const input = h("textarea", {
    id: "certificate",
    spellcheck: "false",
    "aria-label": "Expected certificate as PEM or metadata XML",
  });
  input.value = expectedText;
  const check = () =>
    run(async () => {
      expected =
        input.value.trim() === "" ? [] : await parseCertificates(input.value);
      expectedText = input.value;
      await show(session.original, { keep: true });
    });
  const file = h("input", {
    type: "file",
    id: "certificate-file",
    hidden: true,
    onchange: () =>
      run(async () => {
        const chosen = file.files?.[0];
        if (!chosen) return;
        input.value = await chosen.text();
        check();
      }),
  });
  return h(
    "details",
    { open: expected.length > 0 },
    h("summary", {}, "Compare with the certificate your app trusts"),
    h(
      "p",
      { class: "note" },
      "Paste or load the certificate as PEM, or the identity provider metadata that is loaded in the app. Signatures are then checked against it, and not only against the certificate in the message.",
    ),
    input,
    h(
      "button",
      {
        type: "button",
        id: "certificate-check",
        onclick: check,
      },
      "Check certificate",
    ),
    " ",
    h(
      "button",
      { type: "button", id: "certificate-load", onclick: () => file.click() },
      "Load a file",
    ),
    file,
  );
}

function protocol(step: Step): "saml" | "oidc" | "page" {
  if (step.kind === "page") return "page";
  return step.kind.startsWith("saml") ? "saml" : "oidc";
}

function select(index: number): void {
  selected = index;
  render();
}

function elapsed(step: Step, first: number | null): string {
  if (step.event.t === null || first === null) return "";
  return `+${((step.event.t - first) / 1000).toFixed(1)} s`;
}

function outcome(step: Step): HTMLElement {
  const { status, error } = step.event;
  if (step.handedOver) return h("span", { class: "code" }, "app");
  if (status === undefined)
    return h(
      "span",
      { class: error ? "code bad" : "code" },
      error ? "failed" : "",
    );
  return h(
    "span",
    { class: status >= 400 ? "code bad" : "code" },
    String(status),
  );
}

function stepsView(session: Session): HTMLElement {
  const all = steps(session);
  const first = all[0]?.event.t ?? null;
  const items = all.map((step, index) => {
    if (step.kind === "page" && !showPages) return null;
    const kind = protocol(step);
    return h(
      "li",
      {},
      h(
        "button",
        {
          type: "button",
          id: `step-${index}`,
          class: kind === "page" ? "step is-page" : "step",
          "aria-current": index === selected ? "true" : "false",
          onclick: () => select(index),
        },
        h("span", { class: `dot ${kind}` }),
        h(
          "span",
          { class: "title" },
          kind !== "page" &&
            h(
              "span",
              { class: `protocol ${kind}` },
              kind === "saml" ? "SAML" : "OIDC",
            ),
          step.title,
        ),
        h("span", { class: "when" }, elapsed(step, first)),
        h(
          "span",
          { class: "target" },
          `#${step.event.seq} ${step.event.method} ${step.target}`,
        ),
        outcome(step),
      ),
    );
  });
  const pages = h("input", {
    type: "checkbox",
    id: "pages",
    checked: showPages,
    onchange: () => {
      showPages = pages.checked;
      render();
    },
  });
  const step = selected === null ? undefined : all[selected];
  return h(
    "div",
    { class: "columns" },
    h(
      "section",
      { class: "panel", "aria-label": "Timeline" },
      h(
        "div",
        { class: "head" },
        h("h2", {}, "Timeline"),
        h("label", { class: "check note" }, pages, "Page loads"),
      ),
      h("ol", { class: "timeline" }, ...items),
    ),
    step ? detailView(step) : null,
  );
}

function table(rows: [string, string][]): HTMLElement {
  return h(
    "table",
    {},
    h(
      "tbody",
      {},
      ...rows.map(([name, value]) =>
        h(
          "tr",
          {},
          h("th", { scope: "row" }, name),
          h("td", {}, maskedText(value)),
        ),
      ),
    ),
  );
}

function detailView(step: Step): HTMLElement {
  const facts = stepFacts(step).map((f): [string, string] => [
    f.label,
    f.value,
  ]);
  const { event } = step;
  if (event.t !== null) facts.push(["Sent", stamp(event.t)]);
  if (event.redirect) facts.push(["Redirects to", event.redirect]);
  const decoded = step.saml
    ? formatXml(step.saml.root)
    : step.idToken
      ? JSON.stringify(step.idToken, null, 2)
      : undefined;
  return h(
    "section",
    { class: "panel detail", "aria-label": "Step detail" },
    h("h2", {}, `#${event.seq} ${step.title}`),
    h("p", { class: "address" }, `${event.method} `, maskedText(event.url)),
    step.error !== undefined &&
      h(
        "p",
        { class: "level problem" },
        `Could not read the message: ${step.error}`,
      ),
    h("section", {}, h("h3", {}, "Facts"), table(facts)),
    step.params.length > 0 &&
      h(
        "section",
        {},
        h("h3", {}, "Parameters"),
        table(
          step.params.map((p) => [
            `${p.name} (${p.place})`,
            p.value || "(empty)",
          ]),
        ),
      ),
    event.otherFields.length > 0 &&
      h(
        "section",
        {},
        h("h3", {}, "Other form fields"),
        h(
          "p",
          { class: "note" },
          `${event.otherFields.join(", ")}. Their values were not recorded.`,
        ),
      ),
    decoded !== undefined &&
      h(
        "section",
        {},
        h("h3", {}, step.saml ? "Decoded message" : "Decoded ID token"),
        h("pre", { tabindex: "0" }, maskedText(decoded)),
      ),
  );
}

// ------------------------------------------------------------------------------- comparison

function cell(value: string | undefined): HTMLElement {
  return value === undefined
    ? h("td", { class: "absent" }, "not present")
    : h("td", {}, maskedText(value));
}

function compareStep(row: StepRow): HTMLElement | null {
  const step = row.good ?? row.bad;
  if (!step || (row.same && !showEqual)) return null;
  const heading = h("h3", {}, step.title);
  if (!row.good || !row.bad) {
    return h(
      "section",
      { class: "steprow" },
      heading,
      h(
        "p",
        { class: "level warning" },
        row.good
          ? "Only in the good trace. This login did not get here."
          : "Only in this trace.",
      ),
    );
  }
  const rows = row.facts.filter((f) => !f.same || showEqual);
  return h(
    "section",
    { class: "steprow" },
    heading,
    h(
      "table",
      {},
      h(
        "thead",
        {},
        h(
          "tr",
          {},
          h("th", {}, ""),
          h("th", { scope: "col" }, "Good trace"),
          h("th", { scope: "col" }, "This trace"),
        ),
      ),
      h(
        "tbody",
        {},
        ...rows.map((f) =>
          h(
            "tr",
            { class: f.same ? "" : "different" },
            h("th", { scope: "row" }, f.label),
            cell(f.good),
            cell(f.bad),
          ),
        ),
      ),
    ),
  );
}

function compareView(goodSession: Session, badSession: Session): HTMLElement {
  const result = compareTraces(
    { steps: steps(goodSession), findings: goodSession.findings },
    { steps: steps(badSession), findings: badSession.findings },
  );
  const changed = result.steps.filter((s) => !s.same).length;
  const equal = h("input", {
    type: "checkbox",
    id: "equal",
    checked: showEqual,
    onchange: () => {
      showEqual = equal.checked;
      render();
    },
  });
  return h(
    "section",
    { class: "panel compare", "aria-label": "Comparison" },
    h(
      "div",
      { class: "verdict" },
      h(
        "h2",
        {},
        changed === 0
          ? "No differences that matter"
          : `${changed} of ${result.steps.length} steps differ`,
      ),
      h(
        "p",
        {},
        `Good trace: ${goodSession.masked.name}. IDs, times and tokens change in every login and are not counted.`,
      ),
    ),
    h(
      "div",
      { class: "tools" },
      h("label", { class: "check" }, equal, "Show equal values"),
      h(
        "button",
        {
          type: "button",
          id: "swap",
          onclick: () => {
            [current, good] = [goodSession, badSession];
            live = false;
            render();
          },
        },
        "Swap",
      ),
      h(
        "button",
        {
          type: "button",
          id: "close-compare",
          onclick: () => {
            good = null;
            render();
          },
        },
        "Close comparison",
      ),
    ),
    ...result.steps.map(compareStep),
    result.newFindings.length > 0 &&
      h(
        "section",
        { class: "steprow" },
        h("h3", {}, "Findings only in this trace"),
        h(
          "ul",
          { class: "findings" },
          ...result.newFindings.map((f) => findingItem(f, null)),
        ),
      ),
  );
}

// ------------------------------------------------------------------------------- export

function updateExport(): void {
  $("export-go").textContent = $<HTMLInputElement>("unmasked").checked
    ? "Save file with secrets"
    : "Save masked file";
}

function saveExport(): void {
  if (!current) return;
  const unmasked =
    $<HTMLInputElement>("unmasked").checked && !current.original.masked;
  const trace = unmasked ? current.original : current.masked;
  const time = new Date(trace.startedAt ?? Date.now())
    .toISOString()
    .slice(0, 19)
    .replace(/[:T]/g, "-");
  const url = URL.createObjectURL(
    new Blob([`${JSON.stringify(trace, null, 2)}\n`], {
      type: "application/json",
    }),
  );
  h("a", {
    href: url,
    download: `ssotrail-${time}${unmasked ? "-UNMASKED" : ""}.json`,
  }).click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
  $<HTMLDialogElement>("export-dialog").close();
}

// ------------------------------------------------------------------------------- wiring

$("open").addEventListener("click", () => pick("current"));
$("compare").addEventListener("click", () => pick("good"));
$("file").addEventListener("change", () => {
  const file = $<HTMLInputElement>("file").files?.[0];
  if (file) run(() => openFile(file, pickFor));
});
$("secrets").addEventListener("change", render);
$("export").addEventListener("click", () => {
  $<HTMLInputElement>("unmasked").checked = false;
  $("unmasked-label").hidden = current?.original.masked ?? false;
  updateExport();
  $<HTMLDialogElement>("export-dialog").showModal();
});
$("unmasked").addEventListener("change", updateExport);
$("export-cancel").addEventListener("click", () =>
  $<HTMLDialogElement>("export-dialog").close(),
);
$("export-go").addEventListener("click", saveExport);

document.addEventListener("dragover", (event) => {
  event.preventDefault();
  document.body.classList.add("dropping");
});
document.addEventListener("dragleave", (event) => {
  if (!event.relatedTarget) document.body.classList.remove("dropping");
});
document.addEventListener("drop", (event) => {
  event.preventDefault();
  document.body.classList.remove("dropping");
  const file = event.dataTransfer?.files[0];
  if (file) run(() => openFile(file, "current"));
});

async function followRecorder(): Promise<void> {
  const stored = await chrome.storage.session.get(TRACE_KEY);
  const trace = stored[TRACE_KEY] as Trace | undefined;
  live = true;
  chrome.storage.session.onChanged.addListener((changes) => {
    const next = changes[TRACE_KEY]?.newValue as Trace | undefined;
    if (!next || !live) return;
    run(() => show(next, { keep: next.id === current?.original.id }));
  });
  if (trace) await show(trace);
}

render();
if (typeof chrome !== "undefined" && chrome.storage?.session)
  run(followRecorder);
