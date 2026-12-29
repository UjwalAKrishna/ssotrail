import { runChecks } from "../core/checks.ts";
import { Masker, maskTrace } from "../core/mask.ts";
import { decodeTrace, type Step } from "../core/steps.ts";
import type { Finding, Trace } from "../core/trace.ts";
import type { Certificate } from "../core/x509.ts";

/** A trace with everything the viewer derives from it. */
export interface Session {
  original: Trace;
  masked: Trace;
  findings: Finding[];
  /** Steps with real values. The same as `maskedSteps` when the file was already masked. */
  steps: Step[];
  maskedSteps: Step[];
}

export async function createSession(
  trace: Trace,
  expectedCertificates: Certificate[] = [],
): Promise<Session> {
  const steps = await decodeTrace(trace);
  if (trace.masked) {
    // Checks need the real values, so a masked file brings its results along.
    return {
      original: trace,
      masked: trace,
      findings: trace.findings ?? [],
      steps,
      maskedSteps: steps,
    };
  }
  const masker = new Masker();
  const findings = await runChecks(steps, { masker, expectedCertificates });
  const masked = await maskTrace(trace, findings, masker);
  return {
    original: trace,
    masked,
    findings,
    steps,
    maskedSteps: await decodeTrace(masked),
  };
}
