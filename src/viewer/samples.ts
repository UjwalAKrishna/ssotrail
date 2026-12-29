import good from "../../examples/good-login.json" with { type: "json" };
import bad from "../../examples/wrong-audience.json" with { type: "json" };

/** Typed as unknown on purpose: samples go through the same validation as opened files. */
export const SAMPLE_BAD: unknown = bad;
export const SAMPLE_GOOD: unknown = good;
