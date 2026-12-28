/**
 * A small namespace-aware XML reader. It exists because service workers and Node have no DOMParser.
 * Document type declarations are refused, so there are no custom entities and no external references.
 */

export interface XmlAttribute {
  /** Name as written, including the prefix. */
  name: string;
  local: string;
  value: string;
}

/** Comments and processing instructions. Only canonicalisation looks at them. */
export type XmlMisc =
  { comment: string } | { instruction: string; data: string };

export interface XmlElement {
  name: string;
  local: string;
  ns: string;
  attributes: XmlAttribute[];
  children: XmlElement[];
  /** All character data directly inside the element, joined. */
  text: string;
  /** Everything inside the element in document order. */
  content: (XmlElement | XmlMisc | string)[];
  /** Namespace declarations in scope, by prefix. The default namespace has the prefix "". */
  scope: Readonly<Record<string, string>>;
}

/** Messages never quote the document: they end up in shared traces. */
export class XmlError extends Error {}

const MAX_DEPTH = 200;
const NAME = /[^\s/>=<"'&]+/y;
const SPACE = /\s*/y;
const NAMED: Record<string, string> = {
  lt: "<",
  gt: ">",
  amp: "&",
  quot: '"',
  apos: "'",
};

function decodeEntities(text: string): string {
  return text.replace(/&([^;&\s]{0,12});?/g, (match, body: string) => {
    if (match.endsWith(";")) {
      const named = Object.hasOwn(NAMED, body) ? NAMED[body] : undefined;
      if (named !== undefined) return named;
      const number = /^#(?:x([0-9a-fA-F]{1,6})|([0-9]{1,7}))$/.exec(body);
      const code = number
        ? Number.parseInt(number[1] ?? number[2] ?? "", number[1] ? 16 : 10)
        : Number.NaN;
      if (code > 0 && code <= 0x10ffff) return String.fromCodePoint(code);
    }
    throw new XmlError("Unknown entity");
  });
}

type Scope = Record<string, string>;

export function parseXml(source: string): XmlElement {
  // Line ends are normalised as section 2.11 of the XML specification requires.
  const xml = source.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  let at = 0;

  const read = (pattern: RegExp): string => {
    pattern.lastIndex = at;
    const match = pattern.exec(xml)?.[0] ?? "";
    at += match.length;
    return match;
  };
  const skipTo = (end: string, what: string): string => {
    const stop = xml.indexOf(end, at);
    if (stop === -1) throw new XmlError(`Unfinished ${what}`);
    const content = xml.slice(at, stop);
    at = stop + end.length;
    return content;
  };

  let root: XmlElement | null = null;
  const open: XmlElement[] = [];
  const addText = (parent: XmlElement, text: string): void => {
    parent.text += text;
    if (typeof parent.content.at(-1) === "string")
      parent.content.push(`${parent.content.pop()}${text}`);
    else if (text !== "") parent.content.push(text);
  };

  while (at < xml.length) {
    const parent = open.at(-1);
    if (xml[at] !== "<") {
      const next = xml.indexOf("<", at);
      const text = xml.slice(at, next === -1 ? xml.length : next);
      at += text.length;
      if (parent) addText(parent, decodeEntities(text));
      else if (text.trim() !== "")
        throw new XmlError("Text outside the root element");
    } else if (xml.startsWith("<!--", at)) {
      at += 4;
      const comment = skipTo("-->", "comment");
      parent?.content.push({ comment });
    } else if (xml.startsWith("<![CDATA[", at)) {
      if (!parent) throw new XmlError("Text outside the root element");
      at += 9;
      addText(parent, skipTo("]]>", "CDATA section"));
    } else if (xml.startsWith("<?", at)) {
      at += 2;
      const [, instruction = "", data = ""] =
        /^(\S*)\s*([\s\S]*)$/.exec(skipTo("?>", "processing instruction")) ??
        [];
      parent?.content.push({ instruction, data });
    } else if (xml.startsWith("<!", at)) {
      throw new XmlError("Document type declarations are not allowed");
    } else if (xml.startsWith("</", at)) {
      at += 2;
      const name = skipTo(">", "closing tag").trimEnd();
      if (!parent || parent.name !== name) {
        throw new XmlError("Unexpected closing tag");
      }
      open.pop();
    } else {
      at += 1;
      if (root && !parent) throw new XmlError("More than one root element");
      if (open.length >= MAX_DEPTH)
        throw new XmlError("Elements are nested too deeply");
      const name = read(NAME);
      if (name === "") throw new XmlError("Expected an element name");

      const attributes: XmlAttribute[] = [];
      read(SPACE);
      while (at < xml.length && xml[at] !== ">" && xml[at] !== "/") {
        const attribute = read(NAME);
        read(SPACE);
        if (attribute === "" || xml[at] !== "=")
          throw new XmlError("Broken attribute");
        at += 1;
        read(SPACE);
        const quote = xml[at];
        if (quote !== '"' && quote !== "'")
          throw new XmlError("Unquoted attribute");
        at += 1;
        if (attributes.some((a) => a.name === attribute)) {
          throw new XmlError("Duplicate attribute");
        }
        const value = decodeEntities(
          skipTo(quote, "attribute").replace(/[\t\n]/g, " "),
        );
        attributes.push({
          name: attribute,
          local: localName(attribute),
          value,
        });
        read(SPACE);
      }
      const empty = xml[at] === "/";
      if (empty) at += 1;
      if (xml[at] !== ">") throw new XmlError("Unfinished tag");
      at += 1;

      const scope: Scope = Object.create(parent?.scope ?? null);
      for (const a of attributes) {
        if (a.name === "xmlns") scope[""] = a.value;
        else if (a.name.startsWith("xmlns:")) scope[a.local] = a.value;
      }
      const colon = name.indexOf(":");
      const element: XmlElement = {
        name,
        local: localName(name),
        ns: scope[colon === -1 ? "" : name.slice(0, colon)] ?? "",
        attributes,
        children: [],
        text: "",
        content: [],
        scope,
      };
      if (parent) {
        parent.children.push(element);
        parent.content.push(element);
      } else root = element;
      if (!empty) open.push(element);
    }
  }
  if (open.length > 0) throw new XmlError("Missing closing tag");
  if (!root) throw new XmlError("No XML found");
  return root;
}

function localName(name: string): string {
  return name.slice(name.indexOf(":") + 1);
}

export function attr(
  element: XmlElement | undefined,
  name: string,
): string | undefined {
  return element?.attributes.find((a) => a.name === name)?.value;
}

export function children(
  element: XmlElement | undefined,
  ns: string,
  local: string,
): XmlElement[] {
  return (
    element?.children.filter((c) => c.local === local && c.ns === ns) ?? []
  );
}

export function child(
  element: XmlElement | undefined,
  ns: string,
  local: string,
): XmlElement | undefined {
  return children(element, ns, local)[0];
}

function escapeXml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

/** Writes the element back as indented XML. For reading only: whitespace differs from the original. */
export function formatXml(element: XmlElement, depth = 0): string {
  const pad = "  ".repeat(depth);
  const attributes = element.attributes
    .map((a) => ` ${a.name}="${escapeXml(a.value).replaceAll('"', "&quot;")}"`)
    .join("");
  const text = escapeXml(element.text.trim());
  if (element.children.length === 0) {
    return text === ""
      ? `${pad}<${element.name}${attributes}/>`
      : `${pad}<${element.name}${attributes}>${text}</${element.name}>`;
  }
  const lines = element.children.map((c) => formatXml(c, depth + 1));
  if (text !== "") lines.unshift(`${pad}  ${text}`);
  return `${pad}<${element.name}${attributes}>\n${lines.join("\n")}\n${pad}</${element.name}>`;
}
