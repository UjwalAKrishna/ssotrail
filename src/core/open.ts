import { importSamlTracer, isSamlTracerExport } from "./samltracer.ts";
import { parseTrace, type Trace, TraceFormatError } from "./trace.ts";

/** Opens the text of a trace file: an ssotrail export or a SAML-tracer export. */
export async function openTrace(text: string): Promise<Trace> {
  let raw: unknown;
  try {
    raw = JSON.parse(text.replace(/^\uFEFF/, ""));
  } catch {
    throw new TraceFormatError("This file is not JSON.");
  }
  if (isSamlTracerExport(raw)) return importSamlTracer(raw);
  return parseTrace(raw);
}
