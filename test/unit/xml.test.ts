import assert from "node:assert/strict";
import { test } from "node:test";
import { attr, child, formatXml, parseXml } from "../../src/core/xml.ts";

test("reads elements, attributes, text and namespaces", () => {
  const root = parseXml(
    `<?xml version="1.0"?>\n<a:R xmlns:a="urn:a" xmlns="urn:d" x='1 &lt; 2'><b>t&#233;xt<!-- c --><![CDATA[<raw>]]></b><a:c/></a:R>`,
  );
  assert.equal(root.ns, "urn:a");
  assert.equal(attr(root, "x"), "1 < 2");
  assert.equal(child(root, "urn:d", "b")?.text, "téxt<raw>");
  assert.ok(child(root, "urn:a", "c"));
});

test("prefixes can be redefined inside an element", () => {
  const root = parseXml(
    `<p:a xmlns:p="urn:1"><p:b xmlns:p="urn:2"/><p:c/></p:a>`,
  );
  assert.deepEqual(
    root.children.map((c) => c.ns),
    ["urn:2", "urn:1"],
  );
});

test("refuses document types, so entities cannot expand or load files", () => {
  assert.throws(
    () =>
      parseXml(
        `<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>`,
      ),
    /not allowed/,
  );
  assert.throws(() => parseXml("<a>&x;</a>"), /Unknown entity/);
});

for (const [name, xml] of [
  ["mismatched tags", "<a><b></a></b>"],
  ["missing end", "<a><b></b>"],
  ["two roots", "<a/><b/>"],
  ["text outside", "<a/>x"],
  ["unquoted attribute", "<a b=c/>"],
  ["duplicate attribute", `<a b="1" b="2"/>`],
  ["unfinished tag", `<a b="1"`],
  ["empty", "  "],
  ["deep nesting", "<a>".repeat(300)],
] as const) {
  test(`refuses broken XML: ${name}`, () => assert.throws(() => parseXml(xml)));
}

test("formats and escapes", () => {
  const xml = formatXml(parseXml(`<a b="&quot;&amp;"><c>1 &lt; 2</c><d/></a>`));
  assert.equal(xml, `<a b="&quot;&amp;">\n  <c>1 &lt; 2</c>\n  <d/>\n</a>`);
  assert.equal(formatXml(parseXml(xml)), xml);
});
