/** Keys in `storage.session`. */
export const TRACE_KEY = "trace";
export const RECORDER_KEY = "recorder";

export type Request =
  | { type: "status" }
  | { type: "start"; tabId: number; name: string }
  | { type: "stop" };

export interface Status {
  recording: boolean;
  /** Events in the current trace. 0 when there is none. */
  events: number;
}
