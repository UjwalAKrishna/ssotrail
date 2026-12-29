import { fromBase64, utf8 } from "./encoding.ts";

export type Claims = Record<string, unknown>;

export interface Jwt {
  header: Claims;
  claims: Claims;
}

function readPart(part: string): Claims {
  let value: unknown;
  try {
    value = JSON.parse(utf8(fromBase64(part)));
  } catch {
    // JSON.parse quotes its input in the message, and this message ends up in shared traces.
    throw new Error("The token is damaged");
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("The token part is not a JSON object");
  }
  return value as Claims;
}

/** Reads a signed JWT without verifying it. Throws when it is encrypted or malformed. */
export function decodeJwt(token: string): Jwt {
  const parts = token.split(".");
  if (parts.length === 5) throw new Error("The token is encrypted");
  const [header, claims] = parts;
  if (parts.length !== 3 || !header || !claims)
    throw new Error("The token is not a JWT");
  return { header: readPart(header), claims: readPart(claims) };
}

/** Reads the form used in masked traces. */
export function parseDecodedJwt(json: string): Jwt {
  let value: Partial<Jwt> | null = null;
  try {
    value = JSON.parse(json);
  } catch {
    // Handled below.
  }
  if (typeof value?.header !== "object" || typeof value.claims !== "object") {
    throw new Error("The stored token is damaged");
  }
  return { header: value.header ?? {}, claims: value.claims ?? {} };
}
