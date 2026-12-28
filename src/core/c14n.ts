import type { XmlElement } from "./xml.ts";

/** Exclusive XML Canonicalization 1.0 (RFC 3741) of one element. */

export class CanonicalError extends Error {}

export interface CanonicalOptions {
  /** Prefixes of an InclusiveNamespaces PrefixList. "#default" stands for the default namespace. */
  inclusive?: string[];
  comments?: boolean;
  /** An element to leave out with everything in it: what the enveloped signature transform does. */
  without?: XmlElement | undefined;
}

/** Orders strings by code point. The `<` operator compares UTF-16 units, which differs above U+FFFF. */
function byCodePoint(a: string, b: string): number {
  const left = Array.from(a);
  const right = Array.from(b);
  for (let i = 0; i < Math.min(left.length, right.length); i++) {
    const difference =
      (left[i]?.codePointAt(0) ?? 0) - (right[i]?.codePointAt(0) ?? 0);
    if (difference !== 0) return difference;
  }
  return left.length - right.length;
}

const TEXT: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  "\r": "&#xD;",
};
const ATTRIBUTE: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  '"': "&quot;",
  "\t": "&#x9;",
  "\n": "&#xA;",
  "\r": "&#xD;",
};

const escapeText = (text: string) =>
  text.replace(/[&<>\r]/g, (c) => TEXT[c] ?? c);
const escapeAttribute = (text: string) =>
  text.replace(/[&<"\t\n\r]/g, (c) => ATTRIBUTE[c] ?? c);

function prefixOf(name: string): string {
  const colon = name.indexOf(":");
  return colon === -1 ? "" : name.slice(0, colon);
}

const isDeclaration = (name: string) =>
  name === "xmlns" || name.startsWith("xmlns:");

const XML_NAMESPACE = "http://www.w3.org/XML/1998/namespace";

function namespaceOf(element: XmlElement, prefix: string): string {
  if (prefix === "xml") return XML_NAMESPACE;
  const uri = element.scope[prefix];
  // Only the default namespace can be absent or switched off.
  if (!uri && prefix !== "")
    throw new CanonicalError(`the prefix ${prefix} has no namespace`);
  return uri ?? "";
}

export function canonicalize(
  apex: XmlElement,
  { inclusive = [], comments = false, without }: CanonicalOptions = {},
): string {
  const listed = inclusive.map((p) => (p === "#default" ? "" : p));
  let out = "";

  /** `written` has the declarations that the output already carries at this point. */
  const write = (
    element: XmlElement,
    written: ReadonlyMap<string, string>,
  ): void => {
    const attributes = element.attributes.filter((a) => !isDeclaration(a.name));
    const used = new Set([
      prefixOf(element.name),
      ...attributes.map((a) => prefixOf(a.name)).filter((p) => p !== ""),
      ...listed.filter((p) => element.scope[p] !== undefined),
    ]);
    used.delete("xml");

    const now = new Map(written);
    out += `<${element.name}`;
    for (const prefix of [...used].sort(byCodePoint)) {
      const uri = namespaceOf(element, prefix);
      if ((written.get(prefix) ?? "") === uri) continue;
      now.set(prefix, uri);
      out += ` xmlns${prefix === "" ? "" : `:${prefix}`}="${escapeAttribute(uri)}"`;
    }
    const sorted = attributes
      .map((a) => ({
        ...a,
        ns: a.name.includes(":") ? namespaceOf(element, prefixOf(a.name)) : "",
      }))
      .sort((a, b) => byCodePoint(a.ns, b.ns) || byCodePoint(a.local, b.local));
    for (const a of sorted) out += ` ${a.name}="${escapeAttribute(a.value)}"`;
    out += ">";

    for (const node of element.content) {
      if (typeof node === "string") out += escapeText(node);
      else if ("comment" in node) {
        if (comments) out += `<!--${node.comment}-->`;
      } else if ("instruction" in node) {
        out += `<?${node.instruction}${node.data === "" ? "" : ` ${node.data}`}?>`;
      } else if (node !== without) write(node, now);
    }
    out += `</${element.name}>`;
  };

  write(apex, new Map());
  return out;
}
