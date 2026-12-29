"use strict";
(() => {
  // src/core/encoding.ts
  var MAX_INFLATED_BYTES = 5 * 1024 * 1024;
  function fromBase64(text2) {
    const clean = text2.replace(/\s+/g, "").replaceAll("-", "+").replaceAll("_", "/").replace(/=+$/, "");
    if (clean === "" || !/^[A-Za-z0-9+/]+$/.test(clean) || clean.length % 4 === 1) {
      throw new Error("The value is not base64");
    }
    const binary = atob(clean);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  }
  function toBase64Url(bytes) {
    return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
  }
  function toHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }
  async function sha256(bytes) {
    return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  }
  async function inflateRaw(bytes) {
    const reader = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("deflate-raw")).getReader();
    const chunks = [];
    let size = 0;
    for (; ; ) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > MAX_INFLATED_BYTES) {
        await reader.cancel();
        throw new Error("The message is too large after inflating");
      }
      chunks.push(value);
    }
    const all = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      all.set(chunk, offset);
      offset += chunk.length;
    }
    return all;
  }
  function utf8(bytes) {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  }

  // src/core/jwt.ts
  function readPart(part) {
    let value;
    try {
      value = JSON.parse(utf8(fromBase64(part)));
    } catch {
      throw new Error("The token is damaged");
    }
    if (typeof value !== "object" || value === null || Array.isArray(value)) {
      throw new Error("The token part is not a JSON object");
    }
    return value;
  }
  function decodeJwt(token) {
    const parts = token.split(".");
    if (parts.length === 5) throw new Error("The token is encrypted");
    const [header2, claims] = parts;
    if (parts.length !== 3 || !header2 || !claims)
      throw new Error("The token is not a JWT");
    return { header: readPart(header2), claims: readPart(claims) };
  }
  function parseDecodedJwt(json) {
    let value = null;
    try {
      value = JSON.parse(json);
    } catch {
    }
    if (typeof value?.header !== "object" || typeof value.claims !== "object") {
      throw new Error("The stored token is damaged");
    }
    return { header: value.header ?? {}, claims: value.claims ?? {} };
  }

  // src/core/params.ts
  var PROTOCOL_PARAMS = /* @__PURE__ */ new Set([
    "SAMLRequest",
    "SAMLResponse",
    "SAMLart",
    "RelayState",
    "SigAlg",
    "Signature",
    "SAMLEncoding",
    "access_token",
    "acr_values",
    "audience",
    "claims",
    "client_assertion",
    "client_assertion_type",
    "client_id",
    "client_secret",
    "code",
    "code_challenge",
    "code_challenge_method",
    "code_verifier",
    "display",
    "error",
    "error_description",
    "error_uri",
    "expires_in",
    "grant_type",
    "id_token",
    "id_token_hint",
    "iss",
    "login_hint",
    "max_age",
    "nonce",
    "post_logout_redirect_uri",
    "prompt",
    "redirect_uri",
    "refresh_token",
    "request",
    "request_uri",
    "resource",
    "response",
    "response_mode",
    "response_type",
    "scope",
    "session_state",
    "state",
    "token_type",
    "ui_locales"
  ]);
  function decodeComponent(value) {
    const spaced = value.replaceAll("+", " ");
    try {
      return decodeURIComponent(spaced);
    } catch {
      return spaced;
    }
  }
  function parseQuery(query) {
    return query.split("&").filter((part) => part !== "").map((part) => {
      const eq = part.indexOf("=");
      return eq === -1 ? { name: decodeComponent(part), value: "" } : {
        name: decodeComponent(part.slice(0, eq)),
        value: decodeComponent(part.slice(eq + 1))
      };
    });
  }
  function splitUrl(url) {
    const hash = url.indexOf("#");
    const beforeHash = hash === -1 ? url : url.slice(0, hash);
    const question = beforeHash.indexOf("?");
    return {
      base: question === -1 ? beforeHash : beforeHash.slice(0, question),
      query: question === -1 ? "" : beforeHash.slice(question + 1),
      fragment: hash === -1 ? "" : url.slice(hash + 1)
    };
  }
  function fragmentParams(fragment) {
    const question = fragment.indexOf("?");
    const source = question === -1 ? fragment : fragment.slice(question + 1);
    return source.includes("=") ? parseQuery(source) : [];
  }
  function eventParams(event) {
    const { query, fragment } = splitUrl(event.url);
    return [
      ...parseQuery(query).map((p) => ({ ...p, place: "query" })),
      ...fragmentParams(fragment).map((p) => ({
        ...p,
        place: "fragment"
      })),
      ...event.params.map((p) => ({ ...p, place: "body" }))
    ];
  }
  function shortUrl(url) {
    const { base } = splitUrl(url);
    const scheme = base.indexOf("://");
    return scheme === -1 ? base : base.slice(scheme + 3);
  }

  // src/core/xml.ts
  var XmlError = class extends Error {
  };
  var MAX_DEPTH = 200;
  var NAME = /[^\s/>=<"'&]+/y;
  var SPACE = /\s*/y;
  var NAMED = {
    lt: "<",
    gt: ">",
    amp: "&",
    quot: '"',
    apos: "'"
  };
  function decodeEntities(text2) {
    return text2.replace(/&([^;&\s]{0,12});?/g, (match, body) => {
      if (match.endsWith(";")) {
        const named2 = Object.hasOwn(NAMED, body) ? NAMED[body] : void 0;
        if (named2 !== void 0) return named2;
        const number = /^#(?:x([0-9a-fA-F]{1,6})|([0-9]{1,7}))$/.exec(body);
        const code = number ? Number.parseInt(number[1] ?? number[2] ?? "", number[1] ? 16 : 10) : Number.NaN;
        if (code > 0 && code <= 1114111) return String.fromCodePoint(code);
      }
      throw new XmlError("Unknown entity");
    });
  }
  function parseXml(source) {
    const xml = source.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
    let at = 0;
    const read = (pattern) => {
      pattern.lastIndex = at;
      const match = pattern.exec(xml)?.[0] ?? "";
      at += match.length;
      return match;
    };
    const skipTo = (end, what) => {
      const stop = xml.indexOf(end, at);
      if (stop === -1) throw new XmlError(`Unfinished ${what}`);
      const content = xml.slice(at, stop);
      at = stop + end.length;
      return content;
    };
    let root = null;
    const open = [];
    const addText = (parent, text2) => {
      parent.text += text2;
      if (typeof parent.content.at(-1) === "string")
        parent.content.push(`${parent.content.pop()}${text2}`);
      else if (text2 !== "") parent.content.push(text2);
    };
    while (at < xml.length) {
      const parent = open.at(-1);
      if (xml[at] !== "<") {
        const next = xml.indexOf("<", at);
        const text2 = xml.slice(at, next === -1 ? xml.length : next);
        at += text2.length;
        if (parent) addText(parent, decodeEntities(text2));
        else if (text2.trim() !== "")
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
        const [, instruction = "", data = ""] = /^(\S*)\s*([\s\S]*)$/.exec(skipTo("?>", "processing instruction")) ?? [];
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
        const attributes = [];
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
            skipTo(quote, "attribute").replace(/[\t\n]/g, " ")
          );
          attributes.push({
            name: attribute,
            local: localName(attribute),
            value
          });
          read(SPACE);
        }
        const empty = xml[at] === "/";
        if (empty) at += 1;
        if (xml[at] !== ">") throw new XmlError("Unfinished tag");
        at += 1;
        const scope = Object.create(parent?.scope ?? null);
        for (const a of attributes) {
          if (a.name === "xmlns") scope[""] = a.value;
          else if (a.name.startsWith("xmlns:")) scope[a.local] = a.value;
        }
        const colon = name.indexOf(":");
        const element = {
          name,
          local: localName(name),
          ns: scope[colon === -1 ? "" : name.slice(0, colon)] ?? "",
          attributes,
          children: [],
          text: "",
          content: [],
          scope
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
  function localName(name) {
    return name.slice(name.indexOf(":") + 1);
  }
  function attr(element, name) {
    return element?.attributes.find((a) => a.name === name)?.value;
  }
  function children(element, ns, local) {
    return element?.children.filter((c) => c.local === local && c.ns === ns) ?? [];
  }
  function child(element, ns, local) {
    return children(element, ns, local)[0];
  }
  function escapeXml(text2) {
    return text2.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
  }
  function formatXml(element, depth = 0) {
    const pad = "  ".repeat(depth);
    const attributes = element.attributes.map((a) => ` ${a.name}="${escapeXml(a.value).replaceAll('"', "&quot;")}"`).join("");
    const text2 = escapeXml(element.text.trim());
    if (element.children.length === 0) {
      return text2 === "" ? `${pad}<${element.name}${attributes}/>` : `${pad}<${element.name}${attributes}>${text2}</${element.name}>`;
    }
    const lines = element.children.map((c) => formatXml(c, depth + 1));
    if (text2 !== "") lines.unshift(`${pad}  ${text2}`);
    return `${pad}<${element.name}${attributes}>
${lines.join("\n")}
${pad}</${element.name}>`;
  }

  // src/core/x509.ts
  var CertificateError = class extends Error {
  };
  function readDer(bytes, start) {
    const tag = bytes[start];
    const first = bytes[start + 1];
    if (tag === void 0 || first === void 0)
      throw new CertificateError("Unexpected end");
    let length = first;
    let at = start + 2;
    if (first >= 128) {
      const count2 = first & 127;
      if (count2 === 0 || count2 > 4)
        throw new CertificateError("Unsupported length");
      length = 0;
      for (let i = 0; i < count2; i++) length = length * 256 + (bytes[at++] ?? 0);
    }
    const end = at + length;
    if (end > bytes.length) throw new CertificateError("Unexpected end");
    const node = {
      tag,
      bytes: bytes.subarray(at, end),
      whole: bytes.subarray(start, end)
    };
    return { node, end };
  }
  function readAll(bytes) {
    const nodes = [];
    for (let at = 0; at < bytes.length; ) {
      const { node, end } = readDer(bytes, at);
      nodes.push(node);
      at = end;
    }
    return nodes;
  }
  var NAMES = {
    "550403": "CN",
    "550406": "C",
    "550407": "L",
    "550408": "ST",
    "55040a": "O",
    "55040b": "OU"
  };
  var RSA = "2a864886f70d010101";
  var EC = "2a8648ce3d0201";
  var CURVES = {
    "2a8648ce3d030107": "P-256",
    "2b81040022": "P-384",
    "2b81040023": "P-521"
  };
  function dotted(bytes) {
    const parts = [];
    let value = 0;
    for (const byte of bytes) {
      value = value * 128 + (byte & 127);
      if (byte < 128) {
        parts.push(value);
        value = 0;
      }
    }
    const first = parts.shift() ?? 0;
    const root = Math.min(2, Math.floor(first / 40));
    return [root, first - root * 40, ...parts].join(".");
  }
  function readPublicKey(node) {
    const algorithm2 = readAll(node.bytes)[0];
    const [oid, parameters] = algorithm2 ? readAll(algorithm2.bytes) : [];
    if (!oid) throw new CertificateError("Not a certificate");
    const name = toHex(oid.bytes);
    const curve = name === EC && parameters ? CURVES[toHex(parameters.bytes)] : void 0;
    const type = name === RSA ? "RSA" : curve;
    return {
      type: type ?? {
        unknown: dotted(name === EC && parameters ? parameters.bytes : oid.bytes)
      },
      spki: new Uint8Array(node.whole)
    };
  }
  function readText(node) {
    if (node.tag === 30) {
      let out = "";
      for (let i = 0; i + 1 < node.bytes.length; i += 2) {
        out += String.fromCharCode(
          (node.bytes[i] ?? 0) << 8 | (node.bytes[i + 1] ?? 0)
        );
      }
      return out;
    }
    try {
      return utf8(node.bytes);
    } catch {
      return Array.from(node.bytes, (b) => String.fromCharCode(b)).join("");
    }
  }
  function readName(node) {
    const parts = [];
    for (const set of readAll(node.bytes)) {
      for (const pair of readAll(set.bytes)) {
        const [oid, value] = readAll(pair.bytes);
        const label = oid && NAMES[toHex(oid.bytes)];
        if (label && value) parts.push(`${label}=${readText(value)}`);
      }
    }
    return parts.join(", ");
  }
  function readTime(node) {
    const text2 = readText(node);
    const match = /^(\d{2}|\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(
      text2
    );
    if (!match) throw new CertificateError("Unsupported date");
    const [, y = "", mo, d, h2, mi, s] = match;
    const year = y.length === 4 ? Number(y) : Number(y) + (Number(y) < 50 ? 2e3 : 1900);
    return Date.UTC(
      year,
      Number(mo) - 1,
      Number(d),
      Number(h2),
      Number(mi),
      Number(s)
    );
  }
  async function parseCertificate(text2) {
    let der;
    try {
      der = fromBase64(text2.replace(/-----(BEGIN|END) CERTIFICATE-----/g, ""));
    } catch {
      throw new CertificateError("The certificate is not base64");
    }
    const outer = readDer(der, 0).node;
    if (outer.tag !== 48) throw new CertificateError("Not a certificate");
    const tbs = readAll(outer.bytes)[0];
    if (tbs?.tag !== 48) throw new CertificateError("Not a certificate");
    const fields = readAll(tbs.bytes);
    if (fields[0]?.tag === 160) fields.shift();
    const [, , issuer, validity, subject, key2] = fields;
    if (!issuer || !validity || !subject || !key2)
      throw new CertificateError("Not a certificate");
    const [from, to] = readAll(validity.bytes);
    if (!from || !to) throw new CertificateError("Not a certificate");
    return {
      subject: readName(subject),
      issuer: readName(issuer),
      notBefore: readTime(from),
      notAfter: readTime(to),
      fingerprint: toHex(await sha256(der)),
      publicKey: readPublicKey(key2)
    };
  }
  var MD = "urn:oasis:names:tc:SAML:2.0:metadata";
  var DS = "http://www.w3.org/2000/09/xmldsig#";
  function metadataBlocks(text2) {
    if (!text2.trimStart().startsWith("<")) return [];
    const blocks = [];
    const visit = (element) => {
      if (element.ns === MD && element.local === "IDPSSODescriptor") {
        for (const key2 of children(element, MD, "KeyDescriptor")) {
          if (attr(key2, "use") === "encryption") continue;
          for (const data of children(child(key2, DS, "KeyInfo"), DS, "X509Data"))
            for (const node of children(data, DS, "X509Certificate"))
              blocks.push(node.text);
        }
      } else element.children.forEach(visit);
    };
    try {
      visit(parseXml(text2));
    } catch {
    }
    return blocks;
  }
  async function parseCertificates(text2) {
    const fromMetadata = metadataBlocks(text2);
    const anywhere = [
      ...text2.matchAll(
        /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g
      ),
      ...text2.matchAll(/<(?:[\w.-]+:)?X509Certificate(?:\s[^>]*)?>([^<]+)</g)
    ].map((m) => m[1] ?? "");
    const blocks = fromMetadata.length > 0 ? fromMetadata : anywhere;
    const found = [];
    for (const block of blocks.length > 0 ? blocks : [text2]) {
      const certificate = await parseCertificate(block);
      if (!found.some((c) => c.fingerprint === certificate.fingerprint))
        found.push(certificate);
    }
    return found;
  }

  // src/core/saml.ts
  var SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol";
  var SAML = "urn:oasis:names:tc:SAML:2.0:assertion";
  var DS2 = "http://www.w3.org/2000/09/xmldsig#";
  async function decodeSamlParam(value) {
    const bytes = fromBase64(value);
    const start = bytes[0];
    if (start === 60 || start === 239) return utf8(bytes);
    try {
      return utf8(await inflateRaw(bytes));
    } catch {
      return utf8(bytes);
    }
  }
  function parseTime(text2) {
    if (!text2) return void 0;
    const zoned = /(?:Z|[+-]\d{2}:\d{2})$/.test(text2) ? text2 : `${text2}Z`;
    const time = Date.parse(zoned);
    return Number.isNaN(time) ? void 0 : time;
  }
  function textOf(element) {
    return element?.text.trim() || void 0;
  }
  function compact(value) {
    return Object.fromEntries(
      Object.entries(value).filter(([, v]) => v !== void 0)
    );
  }
  async function readSignature(element) {
    const signature = child(element, DS2, "Signature");
    if (!signature) return void 0;
    const info = child(signature, DS2, "SignedInfo");
    const certificates = [];
    let unreadable = 0;
    for (const data of children(
      child(signature, DS2, "KeyInfo"),
      DS2,
      "X509Data"
    )) {
      for (const node of children(data, DS2, "X509Certificate")) {
        try {
          certificates.push(await parseCertificate(node.text));
        } catch {
          unreadable += 1;
        }
      }
    }
    return {
      algorithm: attr(child(info, DS2, "SignatureMethod"), "Algorithm") ?? "",
      digest: attr(
        child(child(info, DS2, "Reference"), DS2, "DigestMethod"),
        "Algorithm"
      ) ?? "",
      certificates,
      unreadable
    };
  }
  async function readAssertion(element) {
    const subject = child(element, SAML, "Subject");
    const nameId = child(subject, SAML, "NameID");
    const conditions = child(element, SAML, "Conditions");
    const statement = child(element, SAML, "AuthnStatement");
    return compact({
      id: attr(element, "ID"),
      issuer: textOf(child(element, SAML, "Issuer")),
      nameId: textOf(nameId),
      nameIdFormat: attr(nameId, "Format"),
      audiences: children(conditions, SAML, "AudienceRestriction").flatMap(
        (r) => children(r, SAML, "Audience").map((a) => a.text.trim())
      ),
      notBefore: parseTime(attr(conditions, "NotBefore")),
      notOnOrAfter: parseTime(attr(conditions, "NotOnOrAfter")),
      confirmations: children(subject, SAML, "SubjectConfirmation").map((c) => {
        const data = child(c, SAML, "SubjectConfirmationData");
        return compact({
          recipient: attr(data, "Recipient"),
          notBefore: parseTime(attr(data, "NotBefore")),
          notOnOrAfter: parseTime(attr(data, "NotOnOrAfter")),
          inResponseTo: attr(data, "InResponseTo")
        });
      }),
      authnContext: textOf(
        child(
          child(statement, SAML, "AuthnContext"),
          SAML,
          "AuthnContextClassRef"
        )
      ),
      sessionNotOnOrAfter: parseTime(attr(statement, "SessionNotOnOrAfter")),
      attributes: children(element, SAML, "AttributeStatement").flatMap(
        (s) => children(s, SAML, "Attribute").map((a) => ({
          name: attr(a, "Name") ?? "",
          values: children(a, SAML, "AttributeValue").map((v) => v.text.trim())
        }))
      ),
      signature: await readSignature(element)
    });
  }
  async function readSamlMessage(xml) {
    const root = parseXml(xml);
    if (root.ns !== SAMLP) throw new Error("The XML is not a SAML 2.0 message");
    const status = child(root, SAMLP, "Status");
    const code = child(status, SAMLP, "StatusCode");
    const assertions = [];
    for (const a of children(root, SAML, "Assertion"))
      assertions.push(await readAssertion(a));
    return compact({
      type: root.local,
      root,
      id: attr(root, "ID"),
      issueInstant: parseTime(attr(root, "IssueInstant")),
      destination: attr(root, "Destination"),
      issuer: textOf(child(root, SAML, "Issuer")),
      inResponseTo: attr(root, "InResponseTo"),
      signature: await readSignature(root),
      acsUrl: attr(root, "AssertionConsumerServiceURL"),
      nameIdPolicy: attr(child(root, SAMLP, "NameIDPolicy"), "Format"),
      forceAuthn: /^(true|1)$/.test(attr(root, "ForceAuthn") ?? ""),
      status: code && compact({
        code: attr(code, "Value") ?? "",
        subCode: attr(child(code, SAMLP, "StatusCode"), "Value"),
        message: textOf(child(status, SAMLP, "StatusMessage"))
      }),
      assertions,
      encryptedAssertions: children(root, SAML, "EncryptedAssertion").length
    });
  }

  // src/core/mask.ts
  var PLAIN_PARAMS = /* @__PURE__ */ new Set([
    "SigAlg",
    "SAMLEncoding",
    "acr_values",
    "audience",
    "client_assertion_type",
    "client_id",
    "code_challenge_method",
    "display",
    "error",
    "error_description",
    "expires_in",
    "grant_type",
    "max_age",
    "prompt",
    "resource",
    "response_mode",
    "response_type",
    "scope",
    "token_type",
    "ui_locales"
  ]);
  var URL_PARAMS = /* @__PURE__ */ new Set([
    "error_uri",
    "iss",
    "post_logout_redirect_uri",
    "redirect_uri"
  ]);
  var PLAIN_ELEMENTS = /* @__PURE__ */ new Set([
    "Audience",
    "AuthnContextClassRef",
    "AuthnContextDeclRef",
    "Issuer",
    "RequesterID",
    "StatusMessage",
    "X509Certificate"
  ]);
  var PLAIN_ATTRIBUTES = /* @__PURE__ */ new Set([
    "Algorithm",
    "AllowCreate",
    "AssertionConsumerServiceIndex",
    "AttributeConsumingServiceIndex",
    "AuthnInstant",
    "Comparison",
    "Consent",
    "ForceAuthn",
    "Format",
    "FriendlyName",
    "ID",
    "Id",
    "InResponseTo",
    "IsPassive",
    "IssueInstant",
    "Method",
    "Name",
    "NameFormat",
    "NameQualifier",
    "NotBefore",
    "NotOnOrAfter",
    "PrefixList",
    "ProtocolBinding",
    "ProviderName",
    "Reason",
    "SPNameQualifier",
    "SessionNotOnOrAfter",
    "Type",
    "URI",
    "Value",
    "Version"
  ]);
  var URL_ATTRIBUTES = /* @__PURE__ */ new Set([
    "AssertionConsumerServiceURL",
    "Destination",
    "Recipient"
  ]);
  var PLAIN_CLAIMS = /* @__PURE__ */ new Set([
    "acr",
    "alg",
    "amr",
    "aud",
    "auth_time",
    "azp",
    "enc",
    "exp",
    "iat",
    "iss",
    "kid",
    "nbf",
    "typ",
    "ver"
  ]);
  var MASK = /^MASKED-[0-9a-f]{8}$/;
  var EMAIL = /[^\s@/?&=<>"'(),;:]+(?:@|%40)[^\s@/?&=<>"'(),;:]+\.[^\s@/?&=<>"'(),;:]+/gi;
  var JWT = /\beyJ[\w-]+\.[\w-]+(?:\.[\w-]+)*/g;
  var GUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
  var LONG_NAME = 32;
  function isMask(value) {
    return MASK.test(value);
  }
  function hasMask(value) {
    return /MASKED-[0-9a-f]{8}/.test(value);
  }
  function looksSecret(segment) {
    return segment.length >= 20 && /\d/.test(segment) && /[a-z]/i.test(segment);
  }
  var Masker = class {
    #tags = /* @__PURE__ */ new Map();
    value(value) {
      if (value === "" || isMask(value)) return value;
      let tag = this.#tags.get(value);
      if (!tag) {
        const random = crypto.getRandomValues(new Uint32Array(1))[0] ?? 0;
        tag = `MASKED-${random.toString(16).padStart(8, "0")}`;
        this.#tags.set(value, tag);
      }
      return tag;
    }
    /** Keeps readable text but removes e-mail addresses and tokens found in it. */
    text(text2) {
      return text2.replace(JWT, (m) => this.value(m)).replace(EMAIL, (m) => this.value(m));
    }
    param(name, value, depth = 0) {
      if (PLAIN_PARAMS.has(name)) return this.text(value);
      if (URL_PARAMS.has(name)) return this.url(value, depth + 1);
      return this.value(value);
    }
    #name(name) {
      return name.length >= LONG_NAME || looksSecret(name) ? this.value(name) : this.text(name);
    }
    #query(params, depth) {
      return params.map(({ name, value }) => {
        const key2 = encodeURIComponent(this.#name(name));
        return value === "" ? key2 : `${key2}=${encodeURIComponent(this.param(name, value, depth))}`;
      }).join("&");
    }
    url(url, depth = 0) {
      if (url === "") return url;
      const { base, query, fragment } = splitUrl(url);
      const parts = /^([a-z][a-z0-9+.-]*:\/{0,2})([^/]*)(.*)$/i.exec(base);
      if (!parts || depth > 3) {
        return looksSecret(url) && !url.startsWith("urn:") ? this.value(url) : this.text(url);
      }
      const [, scheme = "", authority = "", path = ""] = parts;
      const host = authority.slice(authority.lastIndexOf("@") + 1);
      const segments = path.split("/").map(
        (segment, index) => (
          // Azure and others put a tenant GUID first in the path. It names a company, not a session.
          looksSecret(segment) && !(index === 1 && GUID.test(segment)) ? this.value(segment) : this.text(segment)
        )
      );
      const opaque = scheme.endsWith(":") && scheme.toLowerCase() !== "urn:";
      let out = `${scheme}${opaque ? this.value(host) : this.text(host)}${segments.join("/")}`;
      if (query !== "") out += `?${this.#query(parseQuery(query), depth)}`;
      if (fragment !== "") {
        const params = fragmentParams(fragment);
        const question = fragment.indexOf("?");
        if (params.length > 0) {
          const route = question === -1 ? "" : `${this.#route(fragment.slice(0, question))}?`;
          out += `#${route}${this.#query(params, depth)}`;
        } else {
          out += `#${this.#route(fragment)}`;
        }
      }
      return out;
    }
    #route(route) {
      return /^[\w!/.-]*$/.test(route) && !route.split("/").some(looksSecret) ? route : this.value(route);
    }
    xml(element) {
      return {
        ...element,
        text: PLAIN_ELEMENTS.has(element.local) ? this.text(element.text) : this.value(element.text.trim()),
        attributes: element.attributes.map((a) => ({
          ...a,
          value: this.#attribute(a.name, a.local, a.value)
        })),
        children: element.children.map((c) => this.xml(c)),
        // The ordered copy holds the same text unmasked, and only signature checks need it.
        content: []
      };
    }
    #attribute(name, local, value) {
      if (name === "xmlns" || name.startsWith("xmlns:") || name === "xsi:type")
        return value;
      if (URL_ATTRIBUTES.has(local)) return this.url(value);
      return PLAIN_ATTRIBUTES.has(local) ? this.text(value) : this.value(value);
    }
    jwt(jwt) {
      const walk2 = (object) => Object.fromEntries(
        Object.entries(object).map(([name, value]) => [
          name,
          this.#claim(name, value)
        ])
      );
      return { header: walk2(jwt.header), claims: walk2(jwt.claims) };
    }
    #claim(name, value) {
      if (!PLAIN_CLAIMS.has(name)) {
        return this.value(
          typeof value === "string" ? value : JSON.stringify(value)
        );
      }
      if (name === "iss" && typeof value === "string") return this.url(value);
      if (typeof value === "string") return this.text(value);
      if (Array.isArray(value)) return value.map((v) => this.text(String(v)));
      return typeof value === "number" ? value : this.value(JSON.stringify(value));
    }
  };
  async function maskDecoded(masker, param2, stored) {
    try {
      if (param2.name === "SAMLRequest" || param2.name === "SAMLResponse") {
        const xml = stored ?? await decodeSamlParam(param2.value);
        const root = parseXml(xml);
        return root.ns === SAMLP ? formatXml(masker.xml(root)) : void 0;
      }
      if (param2.name === "id_token") {
        const jwt = stored === void 0 ? decodeJwt(param2.value) : parseDecodedJwt(stored);
        return JSON.stringify(masker.jwt(jwt));
      }
    } catch {
    }
    return void 0;
  }
  async function maskEvent(masker, event) {
    const masked = {
      seq: event.seq,
      t: event.t,
      method: event.method,
      url: masker.url(event.url),
      type: event.type,
      params: event.params.map((p) => ({
        name: p.name,
        value: masker.param(p.name, p.value)
      })),
      otherFields: event.otherFields.map((name) => masker.text(name))
    };
    if (event.status !== void 0) masked.status = event.status;
    if (event.serverDate !== void 0) masked.serverDate = event.serverDate;
    if (event.respondedAt !== void 0) masked.respondedAt = event.respondedAt;
    if (event.redirect !== void 0)
      masked.redirect = masker.url(event.redirect);
    if (event.error !== void 0) masked.error = masker.text(event.error);
    const { query, fragment } = splitUrl(event.url);
    const decoded = {};
    for (const param2 of [
      ...parseQuery(query),
      ...fragmentParams(fragment),
      ...event.params
    ]) {
      const text2 = await maskDecoded(masker, param2, event.decoded?.[param2.name]);
      if (text2 !== void 0) decoded[param2.name] = text2;
    }
    if (Object.keys(decoded).length > 0) masked.decoded = decoded;
    return masked;
  }
  async function maskTrace(trace, findings, masker = new Masker()) {
    const events = [];
    for (const event of trace.events) events.push(await maskEvent(masker, event));
    return {
      ...trace,
      name: masker.text(trace.name),
      masked: true,
      events,
      findings
    };
  }

  // src/core/steps.ts
  function param(step, name) {
    return step.params.find((p) => p.name === name)?.value;
  }
  var CALLBACK_PARAMS = ["code", "error", "id_token", "access_token"];
  function sameEndpoint(a, b) {
    return splitUrl(a).base === splitUrl(b).base;
  }
  function classify(event, params, redirectUris) {
    const has = (name) => params.some((p) => p.name === name);
    if (has("SAMLResponse")) return "saml-response";
    if (has("SAMLRequest")) return "saml-request";
    if (has("SAMLart")) return "saml-artifact";
    if (event.method === "POST" && has("grant_type")) return "oidc-token";
    if (has("client_id") && (has("response_type") || has("request_uri")))
      return "oidc-authorize";
    if (CALLBACK_PARAMS.some(has) && (has("state") || redirectUris.some((uri) => sameEndpoint(uri, event.url)))) {
      return "oidc-callback";
    }
    if (has("id_token_hint") || has("post_logout_redirect_uri"))
      return "oidc-logout";
    if (splitUrl(event.url).base.endsWith("/.well-known/openid-configuration")) {
      return "oidc-discovery";
    }
    return "page";
  }
  var SAML_TITLES = {
    AuthnRequest: "SAML login request",
    Response: "SAML response",
    LogoutRequest: "SAML logout request",
    LogoutResponse: "SAML logout response"
  };
  function title(step) {
    switch (step.kind) {
      case "saml-request":
        return "SAML login request";
      case "saml-response":
        return "SAML response";
      case "saml-logout":
        return SAML_TITLES[step.saml?.type ?? ""] ?? "SAML message";
      case "saml-artifact":
        return "SAML artifact";
      case "oidc-authorize":
        return param(step, "scope")?.split(" ").includes("openid") ? "OpenID Connect login request" : "OAuth authorization request";
      case "oidc-callback":
        return param(step, "error") === void 0 ? "Callback to the app" : "Callback with an error";
      case "oidc-token":
        return "Token request from the browser";
      case "oidc-logout":
        return "OpenID Connect logout";
      case "oidc-discovery":
        return "Provider configuration";
      case "page":
        if (step.repeated) return "Page of the provider";
        return step.event.type === "frame" ? "Embedded page" : "Page";
    }
  }
  function message(error) {
    return error instanceof Error ? error.message : String(error);
  }
  async function decodeStep(event, redirectUris) {
    const params = eventParams(event);
    const step = {
      kind: classify(event, params, redirectUris),
      event,
      title: "",
      target: shortUrl(event.url),
      params
    };
    if (step.kind === "saml-request" || step.kind === "saml-response") {
      const name = step.kind === "saml-request" ? "SAMLRequest" : "SAMLResponse";
      try {
        const copy = event.decoded?.[name];
        if (copy !== void 0) step.copied = true;
        step.xml = copy ?? await decodeSamlParam(param(step, name) ?? "");
        step.saml = await readSamlMessage(step.xml);
        if (step.saml.type !== "AuthnRequest" && step.saml.type !== "Response") {
          step.kind = "saml-logout";
        }
      } catch (error) {
        step.error = message(error);
      }
    }
    const token = param(step, "id_token");
    if (step.kind === "oidc-callback" && token !== void 0) {
      try {
        const stored = event.decoded?.id_token;
        step.idToken = stored === void 0 ? decodeJwt(token) : parseDecodedJwt(stored);
      } catch (error) {
        step.error = message(error);
      }
    }
    step.title = title(step);
    return step;
  }
  function requestKey(step) {
    if (step.kind === "saml-request") return step.saml?.id;
    if (step.kind !== "oidc-authorize") return void 0;
    const unique = param(step, "state") ?? param(step, "nonce") ?? param(step, "code_challenge");
    return unique && `${param(step, "client_id")} ${unique}`;
  }
  async function decodeTrace(trace) {
    const steps2 = [];
    const redirectUris = [];
    const seen = /* @__PURE__ */ new Set();
    for (const event of trace.events) {
      const step = await decodeStep(event, redirectUris);
      steps2.push(step);
      const key2 = requestKey(step);
      if (key2 !== void 0 && seen.has(key2)) {
        step.kind = "page";
        step.repeated = true;
        step.title = title(step);
      } else if (key2 !== void 0) {
        seen.add(key2);
      }
      const redirectUri = step.kind === "oidc-authorize" ? param(step, "redirect_uri") : void 0;
      if (redirectUri) redirectUris.push(redirectUri);
      if (event.redirect && !/^https?:/i.test(event.redirect)) {
        const next = await decodeStep(
          {
            ...event,
            method: "GET",
            url: event.redirect,
            type: "page",
            params: [],
            otherFields: []
          },
          redirectUris
        );
        if (next.kind !== "page") steps2.push({ ...next, handedOver: true });
      }
    }
    return steps2;
  }

  // src/core/time.ts
  var UNITS = [
    [864e5, "day"],
    [36e5, "hour"],
    [6e4, "minute"],
    [1e3, "second"]
  ];
  function duration(ms) {
    let rest = Math.round(Math.abs(ms) / 1e3) * 1e3;
    const parts = [];
    for (const [size, name] of UNITS) {
      const count2 = Math.floor(rest / size);
      rest -= count2 * size;
      if (count2 > 0) parts.push(`${count2} ${name}${count2 === 1 ? "" : "s"}`);
      else if (parts.length > 0) break;
      if (parts.length === 2) break;
    }
    return parts.join(" ") || "0 seconds";
  }
  function stamp(ms) {
    const date = new Date(ms);
    if (Number.isNaN(date.getTime())) return "invalid date";
    return `${date.toISOString().slice(0, 19).replace("T", " ")} UTC`;
  }
  function day(ms) {
    return stamp(ms).slice(0, 10);
  }

  // src/core/facts.ts
  var Facts = class {
    list = [];
    add(label, value, compare) {
      if (value === void 0 || value === "") return;
      this.list.push({
        label,
        value,
        compare: compare ?? (hasMask(value) ? "present" : value)
      });
    }
    /** A value that is new in every login. */
    unique(label, value) {
      this.add(label, value, "present");
    }
    time(label, value) {
      this.add(label, value === void 0 ? void 0 : stamp(value), "present");
    }
    window(label, from, until) {
      if (from === void 0 && until === void 0) return;
      const text2 = `${from === void 0 ? "any time" : stamp(from)} to ${until === void 0 ? "no end" : stamp(until)}`;
      this.add(
        label,
        text2,
        from === void 0 || until === void 0 ? "one-sided" : duration(until - from)
      );
    }
  };
  function algorithm(uri) {
    return uri.slice(Math.max(uri.lastIndexOf("#"), uri.lastIndexOf("/")) + 1);
  }
  function addSignature(facts, what, signature) {
    facts.add(
      `${what} signature`,
      signature ? algorithm(signature.algorithm) || "unknown" : "none"
    );
    for (const c of signature?.certificates ?? []) {
      facts.add(
        `${what} certificate`,
        `${c.subject || "no subject"}, valid ${day(c.notBefore)} to ${day(c.notAfter)}, SHA-256 ${c.fingerprint}`,
        c.fingerprint
      );
    }
  }
  function addSaml(facts, step) {
    const message3 = step.saml;
    if (!message3) return;
    facts.add("Issuer", message3.issuer);
    facts.add("Destination", message3.destination);
    if (message3.status) {
      facts.add("Status", message3.status.code);
      facts.add("Status detail", message3.status.subCode);
      facts.add("Status message", message3.status.message);
    }
    facts.add("ACS URL", message3.acsUrl);
    facts.add("NameID policy", message3.nameIdPolicy);
    if (message3.forceAuthn) facts.add("ForceAuthn", "true");
    facts.unique("ID", message3.id);
    facts.unique("In response to", message3.inResponseTo);
    facts.time("Issued", message3.issueInstant);
    if (message3.type === "Response")
      addSignature(facts, "Response", message3.signature);
    else if (message3.signature) addSignature(facts, "Request", message3.signature);
    facts.add("Signature algorithm (URL)", param(step, "SigAlg"));
    if (message3.encryptedAssertions > 0) {
      facts.add("Encrypted assertions", String(message3.encryptedAssertions));
    }
    for (const a of message3.assertions) {
      facts.add("Assertion issuer", a.issuer);
      facts.add("NameID format", a.nameIdFormat);
      facts.add("NameID", a.nameId);
      facts.add("Audience", a.audiences.join(", "));
      facts.window("Valid", a.notBefore, a.notOnOrAfter);
      for (const c of a.confirmations) {
        facts.add("Recipient", c.recipient);
        facts.window("Confirmation valid", c.notBefore, c.notOnOrAfter);
      }
      facts.add("Authentication", a.authnContext);
      facts.time("Session ends", a.sessionNotOnOrAfter);
      addSignature(facts, "Assertion", a.signature);
      for (const { name, values } of a.attributes) {
        facts.add(
          `Attribute ${name}`,
          values.join(", ") || "(empty)",
          `${values.length} value${values.length === 1 ? "" : "s"}`
        );
      }
    }
  }
  var UNIQUE_PARAMS = /* @__PURE__ */ new Set([
    "access_token",
    "client_assertion",
    "code",
    "code_challenge",
    "code_verifier",
    "id_token",
    "id_token_hint",
    "nonce",
    "refresh_token",
    "RelayState",
    "SAMLart",
    "SAMLRequest",
    "SAMLResponse",
    "session_state",
    "Signature",
    "state"
  ]);
  function addOidc(facts, step) {
    for (const { name, value } of step.params) {
      if (UNIQUE_PARAMS.has(name)) facts.unique(name, value || "(empty)");
      else facts.add(name, value || "(empty)");
    }
    if (!step.idToken) return;
    const { header: header2, claims } = step.idToken;
    for (const [name, value] of Object.entries(header2)) {
      facts.add(`ID token header ${name}`, printable(value));
    }
    for (const [name, value] of Object.entries(claims)) {
      if (["exp", "iat", "nbf", "auth_time"].includes(name) && typeof value === "number") {
        facts.time(`ID token ${name}`, value * 1e3);
      } else if (["nonce", "at_hash", "c_hash", "jti", "sid"].includes(name)) {
        facts.unique(`ID token ${name}`, printable(value));
      } else {
        facts.add(`ID token ${name}`, printable(value));
      }
    }
  }
  function printable(value) {
    return typeof value === "string" ? value : JSON.stringify(value);
  }
  function stepFacts(step) {
    const facts = new Facts();
    const { event } = step;
    if (step.handedOver) facts.add("Opened outside the browser", "yes");
    else
      facts.add(
        "HTTP status",
        event.status === void 0 ? void 0 : String(event.status)
      );
    facts.add("Network error", event.error);
    if (step.kind.startsWith("saml")) {
      addSaml(facts, step);
      facts.unique("RelayState", param(step, "RelayState"));
    } else if (step.kind !== "page") {
      addOidc(facts, step);
    }
    return facts.list;
  }

  // src/core/compare.ts
  function key(step) {
    return `${step.kind} ${step.saml?.type ?? ""}`;
  }
  function align(good2, bad) {
    const width = bad.length + 1;
    const best = new Uint32Array((good2.length + 1) * width);
    const at = (i2, j2) => best[i2 * width + j2] ?? 0;
    const matches = (i2, j2) => key(good2[i2]) === key(bad[j2]);
    for (let i2 = good2.length - 1; i2 >= 0; i2--) {
      for (let j2 = bad.length - 1; j2 >= 0; j2--) {
        best[i2 * width + j2] = matches(i2, j2) ? at(i2 + 1, j2 + 1) + 1 : Math.max(at(i2 + 1, j2), at(i2, j2 + 1));
      }
    }
    const pairs = [];
    let i = 0;
    let j = 0;
    while (i < good2.length || j < bad.length) {
      if (i < good2.length && j < bad.length && matches(i, j))
        pairs.push([good2[i++], bad[j++]]);
      else if (j >= bad.length || i < good2.length && at(i + 1, j) >= at(i, j + 1)) {
        pairs.push([good2[i++], void 0]);
      } else pairs.push([void 0, bad[j++]]);
    }
    return pairs;
  }
  function compareFacts(good2, bad) {
    const rows = [];
    const left = [
      { label: "Address", value: good2.target, compare: good2.target },
      ...stepFacts(good2)
    ];
    const right = [
      { label: "Address", value: bad.target, compare: bad.target },
      ...stepFacts(bad)
    ];
    for (const fact of left) {
      const index = right.findIndex((f) => f.label === fact.label);
      const other = index === -1 ? void 0 : right.splice(index, 1)[0];
      const row = {
        label: fact.label,
        good: fact.value,
        same: other?.compare === fact.compare
      };
      if (other) row.bad = other.value;
      rows.push(row);
    }
    for (const fact of right)
      rows.push({ label: fact.label, bad: fact.value, same: false });
    return rows;
  }
  function compareTraces(good2, bad) {
    const protocol2 = (side) => side.steps.filter((s) => s.kind !== "page");
    const steps2 = align(protocol2(good2), protocol2(bad)).map(([g, b]) => {
      const facts = g && b ? compareFacts(g, b) : [];
      const row = {
        facts,
        same: g !== void 0 && b !== void 0 && facts.every((f) => f.same)
      };
      if (g) row.good = g;
      if (b) row.bad = b;
      return row;
    });
    const failed = (f) => f.severity === "problem" || f.severity === "warning";
    const known = new Set(
      good2.findings.filter(failed).map((f) => `${f.id} ${f.title}`)
    );
    return {
      steps: steps2,
      newFindings: bad.findings.filter(
        (f) => failed(f) && !known.has(`${f.id} ${f.title}`)
      )
    };
  }

  // src/core/trace.ts
  var TRACE_FORMAT = "ssotrail-trace";
  var TRACE_VERSION = 1;
  function createTrace(id, name, startedAt) {
    return {
      format: TRACE_FORMAT,
      version: TRACE_VERSION,
      id,
      name,
      startedAt,
      endedAt: null,
      masked: false,
      truncated: false,
      events: []
    };
  }
  var TraceFormatError = class extends Error {
  };
  var SEVERITIES = /* @__PURE__ */ new Set(["problem", "warning", "info", "ok"]);
  var TYPES = /* @__PURE__ */ new Set(["page", "frame", "fetch"]);
  function isObject(value) {
    return typeof value === "object" && value !== null && !Array.isArray(value);
  }
  function need(ok, value, what) {
    if (!ok)
      throw new TraceFormatError(
        `This file is not a valid ssotrail trace: ${what}.`
      );
    return value;
  }
  function text(value, what) {
    return need(typeof value === "string", value, `${what} must be text`);
  }
  function numberOrNull(value, what) {
    return need(
      value === null || Number.isFinite(value),
      value,
      `${what} must be a number`
    );
  }
  function optionalNumber(value, what) {
    return need(
      value === void 0 || Number.isFinite(value),
      value,
      `${what} must be a number`
    );
  }
  function list(value, what) {
    return need(Array.isArray(value), value, `${what} must be a list`);
  }
  function parseEvent(raw, index) {
    const at = `event ${index + 1}`;
    const e = need(isObject(raw), raw, `${at} must be an object`);
    const event = {
      seq: need(Number.isInteger(e.seq), e.seq, `${at} needs a number`),
      t: numberOrNull(e.t, `${at} time`),
      method: text(e.method, `${at} method`),
      url: text(e.url, `${at} url`),
      type: need(
        TYPES.has(e.type),
        e.type,
        `${at} has an unknown type`
      ),
      params: list(e.params, `${at} params`).map((p) => {
        const param2 = need(isObject(p), p, `${at} params`);
        return {
          name: text(param2.name, `${at} parameter name`),
          value: text(param2.value, `${at} parameter value`)
        };
      }),
      otherFields: list(e.otherFields, `${at} fields`).map(
        (f) => text(f, `${at} field name`)
      )
    };
    const status = optionalNumber(e.status, `${at} status`);
    const serverDate = optionalNumber(e.serverDate, `${at} server date`);
    const respondedAt = optionalNumber(e.respondedAt, `${at} response time`);
    if (status !== void 0) event.status = status;
    if (serverDate !== void 0) event.serverDate = serverDate;
    if (respondedAt !== void 0) event.respondedAt = respondedAt;
    if (e.redirect !== void 0)
      event.redirect = text(e.redirect, `${at} redirect`);
    if (e.error !== void 0) event.error = text(e.error, `${at} error`);
    if (e.decoded !== void 0) {
      const decoded = need(
        isObject(e.decoded),
        e.decoded,
        `${at} decoded messages`
      );
      event.decoded = Object.fromEntries(
        Object.entries(decoded).map(([name, value]) => [
          name,
          text(value, `${at} decoded message`)
        ])
      );
    }
    return event;
  }
  function parseFinding(raw) {
    const f = need(isObject(raw), raw, "a finding must be an object");
    return {
      id: text(f.id, "finding id"),
      severity: need(
        SEVERITIES.has(f.severity),
        f.severity,
        "unknown finding severity"
      ),
      title: text(f.title, "finding title"),
      detail: text(f.detail, "finding detail"),
      events: list(f.events, "finding events").map(
        (n) => need(Number.isInteger(n), n, "finding events must be numbers")
      )
    };
  }
  function parseTrace(raw) {
    const o = need(isObject(raw), raw, "it is not an object");
    need(o.format === TRACE_FORMAT, o.format, "the format marker is missing");
    if (o.version !== TRACE_VERSION) {
      throw new TraceFormatError(
        `This trace uses format version ${String(o.version)}. This viewer reads version ${TRACE_VERSION}.`
      );
    }
    const trace = {
      format: TRACE_FORMAT,
      version: TRACE_VERSION,
      id: text(o.id, "id"),
      name: text(o.name, "name"),
      startedAt: numberOrNull(o.startedAt, "startedAt"),
      endedAt: numberOrNull(o.endedAt, "endedAt"),
      masked: need(
        typeof o.masked === "boolean",
        o.masked,
        "masked must be true or false"
      ),
      truncated: need(
        typeof o.truncated === "boolean",
        o.truncated,
        "truncated must be true or false"
      ),
      events: list(o.events, "events").map(parseEvent)
    };
    if (o.findings !== void 0)
      trace.findings = list(o.findings, "findings").map(parseFinding);
    return trace;
  }

  // src/core/samltracer.ts
  function isObject2(value) {
    return typeof value === "object" && value !== null && !Array.isArray(value);
  }
  function isSamlTracerExport(raw) {
    return isObject2(raw) && Array.isArray(raw.requests) && raw.format === void 0;
  }
  function readPairs(raw) {
    if (!Array.isArray(raw)) return [];
    return raw.flatMap((item) => {
      const [name, value] = Array.isArray(item) ? item : isObject2(item) ? [item.name, item.value] : [];
      return typeof name === "string" ? [{ name, value: typeof value === "string" ? value : "" }] : [];
    });
  }
  function header(headers, name) {
    return headers.find((h2) => h2.name.toLowerCase() === name)?.value;
  }
  async function isIntact(params) {
    const message3 = params.find(
      (p) => p.name === "SAMLResponse" || p.name === "SAMLRequest"
    );
    if (!message3) return !params.some((p) => /^\*+$/.test(p.value));
    try {
      return (await decodeSamlParam(message3.value)).trimStart().startsWith("<");
    } catch {
      return false;
    }
  }
  async function readRequest(raw, seq) {
    if (!isObject2(raw) || typeof raw.url !== "string" || typeof raw.method !== "string") {
      throw new TraceFormatError(
        `Request ${seq} in this SAML-tracer file has no method or URL.`
      );
    }
    const requestHeaders = readPairs(raw.requestHeaders);
    const responseHeaders = readPairs(raw.responseHeaders);
    const post = readPairs(raw.post);
    const intact = await isIntact(post);
    const known = post.filter((p) => PROTOCOL_PARAMS.has(p.name));
    const messageName = known.find(
      (p) => p.name === "SAMLResponse" || p.name === "SAMLRequest"
    )?.name;
    const event = {
      seq,
      t: null,
      method: raw.method,
      url: raw.url,
      type: "page",
      params: intact ? known : known.filter((p) => p.name === messageName),
      otherFields: post.filter(
        (p) => !PROTOCOL_PARAMS.has(p.name) || !intact && p.name !== messageName
      ).map((p) => p.name)
    };
    const isPage = /text\/html/i.test(header(requestHeaders, "accept") ?? "");
    const isProtocol = eventParams(event).some(
      (p) => PROTOCOL_PARAMS.has(p.name)
    );
    if (!isPage && !isProtocol) return null;
    if (!isPage) event.type = "fetch";
    const date = Date.parse(header(responseHeaders, "date") ?? "");
    if (!Number.isNaN(date)) event.t = date;
    if (typeof raw.responseStatus === "number") event.status = raw.responseStatus;
    const location = header(responseHeaders, "location");
    if (location)
      event.redirect = URL.canParse(location, raw.url) ? new URL(location, raw.url).href : location;
    const message3 = eventParams(event).find(
      (p) => p.name === "SAMLResponse" || p.name === "SAMLRequest"
    );
    if (message3 && typeof raw.saml === "string" && raw.saml !== "" && !await isIntact([message3]))
      event.decoded = { [message3.name]: raw.saml };
    return event;
  }
  async function importSamlTracer(raw) {
    const events = [];
    for (const request of raw.requests) {
      const event = await readRequest(request, events.length + 1);
      if (event) events.push(event);
    }
    if (events.length === 0)
      throw new TraceFormatError("This SAML-tracer file has no page requests.");
    const times = events.flatMap((e) => e.t === null ? [] : [e.t]);
    const trace = createTrace(
      "samltracer-import",
      "SAML-tracer import",
      times[0] ?? null
    );
    trace.endedAt = times.at(-1) ?? null;
    trace.events = events;
    return trace;
  }

  // src/core/open.ts
  async function openTrace(text2) {
    let raw;
    try {
      raw = JSON.parse(text2.replace(/^\uFEFF/, ""));
    } catch {
      throw new TraceFormatError("This file is not JSON.");
    }
    if (isSamlTracerExport(raw)) return importSamlTracer(raw);
    return parseTrace(raw);
  }

  // src/extension/messages.ts
  var TRACE_KEY = "trace";

  // src/viewer/dom.ts
  function h(tag, props = {}, ...children2) {
    const element = document.createElement(tag);
    for (const [name, value] of Object.entries(props)) {
      if (typeof value === "function")
        element.addEventListener(name.slice(2), value);
      else if (value === true) element.setAttribute(name, "");
      else if (value !== false) element.setAttribute(name, value);
    }
    for (const child2 of children2) if (child2) element.append(child2);
    return element;
  }
  function maskedText(text2) {
    const fragment = document.createDocumentFragment();
    for (const part of text2.split(/(MASKED-[0-9a-f]{8})/)) {
      if (part.startsWith("MASKED-"))
        fragment.append(h("span", { class: "masked" }, part));
      else if (part !== "") fragment.append(part);
    }
    return fragment;
  }

  // examples/good-login.json
  var good_login_default = {
    endedAt: 1798470346868,
    events: [
      {
        seq: 1,
        t: 1798470346012,
        method: "GET",
        url: "http://app.localhost:18500/saml/login?case=MASKED-35787bd5",
        type: "page",
        params: [],
        otherFields: [],
        status: 302,
        serverDate: 1798470346e3,
        respondedAt: 1798470346017,
        redirect: "http://idp.localhost:18501/sso?SAMLRequest=MASKED-f895a8ac&RelayState=MASKED-7cf42d96"
      },
      {
        seq: 2,
        t: 1798470346020,
        method: "GET",
        url: "http://idp.localhost:18501/sso?SAMLRequest=MASKED-f895a8ac&RelayState=MASKED-7cf42d96",
        type: "page",
        params: [],
        otherFields: [],
        status: 200,
        serverDate: 1798470346e3,
        respondedAt: 1798470346023,
        decoded: {
          SAMLRequest: '<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req1798470346012" Version="2.0" IssueInstant="2026-12-28T15:05:46.012Z" Destination="http://idp.localhost:18501/sso" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" AssertionConsumerServiceURL="http://app.localhost:18500/saml/acs">\n  <saml:Issuer>http://app.localhost:18500/metadata</saml:Issuer>\n  <samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/>\n</samlp:AuthnRequest>'
        }
      },
      {
        seq: 3,
        t: 1798470346167,
        method: "POST",
        url: "http://idp.localhost:18501/login",
        type: "page",
        params: [
          {
            name: "RelayState",
            value: "MASKED-7cf42d96"
          }
        ],
        otherFields: ["asked", "password", "username"],
        status: 200,
        serverDate: 1798470346e3,
        respondedAt: 1798470346247
      },
      {
        seq: 4,
        t: 1798470346285,
        method: "POST",
        url: "http://app.localhost:18500/saml/acs",
        type: "page",
        params: [
          {
            name: "RelayState",
            value: "MASKED-7cf42d96"
          },
          {
            name: "SAMLResponse",
            value: "MASKED-2e0ad1f6"
          }
        ],
        otherFields: [],
        status: 302,
        serverDate: 1798470346e3,
        respondedAt: 1798470346295,
        redirect: "http://app.localhost:18500/home",
        decoded: {
          SAMLResponse: '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response1" Version="2.0" IssueInstant="2026-12-28T15:05:46.169Z" Destination="http://app.localhost:18500/saml/acs" InResponseTo="_req1798470346012">\n  <saml:Issuer>http://idp.localhost:18501/metadata</saml:Issuer>\n  <samlp:Status>\n    <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>\n  </samlp:Status>\n  <saml:Assertion ID="_assertion1" Version="2.0" IssueInstant="2026-12-28T15:05:46.169Z">\n    <saml:Issuer>http://idp.localhost:18501/metadata</saml:Issuer>\n    <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">\n      <ds:SignedInfo>\n        <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>\n        <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>\n        <ds:Reference URI="#_assertion1">\n          <ds:Transforms>\n            <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>\n            <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>\n          </ds:Transforms>\n          <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>\n          <ds:DigestValue>MASKED-e96fc8fd</ds:DigestValue>\n        </ds:Reference>\n      </ds:SignedInfo>\n      <ds:SignatureValue>MASKED-12e3e4d4</ds:SignatureValue>\n      <ds:KeyInfo>\n        <ds:X509Data>\n          <ds:X509Certificate>MIIDAzCCAeugAwIBAgIBATANBgkqhkiG9w0BAQsFADBDMRswGQYDVQQKDBJGYWtlIElkUCBURVNUIE9OTFkxJDAiBgNVBAMMG2xvZ2luLmlkcC50ZXN0IHNpZ25pbmcgMjAyNjAiGA8yMDI2MDEwMTAwMDAwMFoYDzIwNDYwMTAxMDAwMDAwWjBDMRswGQYDVQQKDBJGYWtlIElkUCBURVNUIE9OTFkxJDAiBgNVBAMMG2xvZ2luLmlkcC50ZXN0IHNpZ25pbmcgMjAyNjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALH+1IKFqj1F0NS6ESQldrv1MeVwf+IP/qWwb8PHLXFzuFp4wqD918ow3nsOg1wwfos0TdoJbiV8Yw3woEuDvh7XKYlWgDzsHxQWieYuYjWWvfEMgEwenvPUDKOZH0zwDy82CAxRarGAFv4Yn3BEyfvh7ljhioTEXXSVeWknToYBt7m9cZ2MwtCCgP7Yjk5hIRFYQbMSFAm1RBYyvWmbYOZZTZqjQaus5BYg5SOzLlFm0guXl9uEOYNWvtp+Je25wUgQa3HXg/WCeGOPESRXRO99ilQv+A8XKb1E6Glav6tsjQWEVJIWIOK6XwfeXpKBqi00iUOxJyJcEHTN5BqHcoUCAwEAATANBgkqhkiG9w0BAQsFAAOCAQEALfthBGc2/FF2nfXnxeahZwMyUe/PHLy/m0Ria+zdr5LnNQyn17B96RkaxRqsfawoN4wE/9/ZqTyFTqsab/RsKznvSL/Glkqh1ju8fAoZrbBiYQMLddAYpdw1Iw60REzLgRPJpwksFKE17FHFTKi0nhGSbs5AUHUVrKeUNAx5sJSgps6vaVyPmnt0srpQr+k821T2+bGJqYhLvIUWVr9YVf96R2+ymcTVGNxpeBPLvrCaS/m6L1DPcKgbG9qELGGLmJbcaZ/QcPeQReotT0zAKaK07k05jYFOgFmzDJ1CzDSKXGAdaDTJRKkcN6R9jWE0DNLEWjnb27ZTUfyJuVlSCA==</ds:X509Certificate>\n        </ds:X509Data>\n      </ds:KeyInfo>\n    </ds:Signature>\n    <saml:Subject>\n      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">MASKED-dc58404c</saml:NameID>\n      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">\n        <saml:SubjectConfirmationData NotOnOrAfter="2026-12-28T15:10:46.169Z" Recipient="http://app.localhost:18500/saml/acs" InResponseTo="_req1798470346012"/>\n      </saml:SubjectConfirmation>\n    </saml:Subject>\n    <saml:Conditions NotBefore="2026-12-28T15:05:16.169Z" NotOnOrAfter="2026-12-28T15:10:46.169Z">\n      <saml:AudienceRestriction>\n        <saml:Audience>http://app.localhost:18500/metadata</saml:Audience>\n      </saml:AudienceRestriction>\n    </saml:Conditions>\n    <saml:AuthnStatement AuthnInstant="2026-12-28T15:05:46.169Z" SessionIndex="MASKED-bf1f7e16">\n      <saml:AuthnContext>\n        <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>\n      </saml:AuthnContext>\n    </saml:AuthnStatement>\n    <saml:AttributeStatement>\n      <saml:Attribute Name="department">\n        <saml:AttributeValue>MASKED-4a768fcf</saml:AttributeValue>\n      </saml:Attribute>\n    </saml:AttributeStatement>\n  </saml:Assertion>\n</samlp:Response>'
        }
      },
      {
        seq: 5,
        t: 1798470346297,
        method: "GET",
        url: "http://app.localhost:18500/home",
        type: "page",
        params: [],
        otherFields: [],
        status: 200,
        serverDate: 1798470346e3,
        respondedAt: 1798470346304
      }
    ],
    format: "ssotrail-trace",
    id: "43bc9432-9a51-4f61-b2d5-8c0458c6b648",
    masked: true,
    name: "Login at app.localhost:18500",
    startedAt: 1798470345493,
    truncated: false,
    version: 1,
    findings: [
      {
        id: "saml-status",
        severity: "ok",
        title: "The identity provider reports success",
        detail: "Status is Success.",
        events: [4]
      },
      {
        id: "saml-in-response-to",
        severity: "ok",
        title: "The response answers the recorded request",
        detail: "InResponseTo equals the ID of the request.",
        events: [2, 4]
      },
      {
        id: "saml-destination",
        severity: "ok",
        title: "The response went to the address it names",
        detail: "Received at http://app.localhost:18500/saml/acs.",
        events: [4]
      },
      {
        id: "saml-relay-state",
        severity: "ok",
        title: "RelayState came back unchanged",
        detail: "The app can continue where the user started.",
        events: [2, 4]
      },
      {
        id: "saml-audience",
        severity: "ok",
        title: "The audience is the app",
        detail: "Audience is http://app.localhost:18500/metadata.",
        events: [4]
      },
      {
        id: "saml-validity",
        severity: "ok",
        title: "The assertion was valid when it arrived",
        detail: "5 minutes were left.",
        events: [4]
      },
      {
        id: "saml-clock-skew",
        severity: "ok",
        title: "No sign of clock skew",
        detail: "The response does not come from the future, and the receiving server agrees with this browser's clock where it could be compared.",
        events: [4]
      },
      {
        id: "saml-signature",
        severity: "ok",
        title: "The response carries a signature",
        detail: "Signed: assertion.",
        events: [4]
      },
      {
        id: "saml-signature-check",
        severity: "ok",
        title: "The signature on the assertion is valid",
        detail: "The content is unchanged since it was signed, and the signature fits the certificate in the message: O=Fake IdP TEST ONLY, CN=login.idp.test signing 2026 (SHA-256 f81f3829af3ac408...). Anyone can put a certificate in a message, so this does not show who signed it. Paste the certificate your app trusts to check that too.",
        events: [4]
      },
      {
        id: "saml-certificate-expired",
        severity: "ok",
        title: "The signing certificate is within its dates",
        detail: "Valid until 2046-01-01.",
        events: [4]
      }
    ]
  };

  // examples/wrong-audience.json
  var wrong_audience_default = {
    endedAt: 1798470349001,
    events: [
      {
        seq: 1,
        t: 1798470348270,
        method: "GET",
        url: "http://app.localhost:18500/saml/login?case=MASKED-1149bbb7",
        type: "page",
        params: [],
        otherFields: [],
        status: 302,
        serverDate: 1798470348e3,
        respondedAt: 1798470348273,
        redirect: "http://idp.localhost:18501/sso?SAMLRequest=MASKED-adc6d7e3&RelayState=MASKED-3a928d13"
      },
      {
        seq: 2,
        t: 1798470348274,
        method: "GET",
        url: "http://idp.localhost:18501/sso?SAMLRequest=MASKED-adc6d7e3&RelayState=MASKED-3a928d13",
        type: "page",
        params: [],
        otherFields: [],
        status: 200,
        serverDate: 1798470348e3,
        respondedAt: 1798470348277,
        decoded: {
          SAMLRequest: '<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req1798470348270" Version="2.0" IssueInstant="2026-12-28T15:05:48.270Z" Destination="http://idp.localhost:18501/sso" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" AssertionConsumerServiceURL="http://app.localhost:18500/saml/acs">\n  <saml:Issuer>http://app.localhost:18500/metadata</saml:Issuer>\n  <samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/>\n</samlp:AuthnRequest>'
        }
      },
      {
        seq: 3,
        t: 1798470348400,
        method: "POST",
        url: "http://idp.localhost:18501/login",
        type: "page",
        params: [
          {
            name: "RelayState",
            value: "MASKED-3a928d13"
          }
        ],
        otherFields: ["asked", "password", "username"],
        status: 200,
        serverDate: 1798470348e3,
        respondedAt: 1798470348404
      },
      {
        seq: 4,
        t: 1798470348439,
        method: "POST",
        url: "http://app.localhost:18500/saml/acs",
        type: "page",
        params: [
          {
            name: "RelayState",
            value: "MASKED-3a928d13"
          },
          {
            name: "SAMLResponse",
            value: "MASKED-d3b35d80"
          }
        ],
        otherFields: [],
        status: 403,
        serverDate: 1798470348e3,
        respondedAt: 1798470348456,
        decoded: {
          SAMLResponse: '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response1" Version="2.0" IssueInstant="2026-12-28T15:05:48.399Z" Destination="http://app.localhost:18500/saml/acs" InResponseTo="_req1798470348270">\n  <saml:Issuer>http://idp.localhost:18501/metadata</saml:Issuer>\n  <samlp:Status>\n    <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>\n  </samlp:Status>\n  <saml:Assertion ID="_assertion1" Version="2.0" IssueInstant="2026-12-28T15:05:48.399Z">\n    <saml:Issuer>http://idp.localhost:18501/metadata</saml:Issuer>\n    <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">\n      <ds:SignedInfo>\n        <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>\n        <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>\n        <ds:Reference URI="#_assertion1">\n          <ds:Transforms>\n            <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>\n            <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>\n          </ds:Transforms>\n          <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>\n          <ds:DigestValue>MASKED-653cb0af</ds:DigestValue>\n        </ds:Reference>\n      </ds:SignedInfo>\n      <ds:SignatureValue>MASKED-fc839436</ds:SignatureValue>\n      <ds:KeyInfo>\n        <ds:X509Data>\n          <ds:X509Certificate>MIIDAzCCAeugAwIBAgIBATANBgkqhkiG9w0BAQsFADBDMRswGQYDVQQKDBJGYWtlIElkUCBURVNUIE9OTFkxJDAiBgNVBAMMG2xvZ2luLmlkcC50ZXN0IHNpZ25pbmcgMjAyNjAiGA8yMDI2MDEwMTAwMDAwMFoYDzIwNDYwMTAxMDAwMDAwWjBDMRswGQYDVQQKDBJGYWtlIElkUCBURVNUIE9OTFkxJDAiBgNVBAMMG2xvZ2luLmlkcC50ZXN0IHNpZ25pbmcgMjAyNjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALH+1IKFqj1F0NS6ESQldrv1MeVwf+IP/qWwb8PHLXFzuFp4wqD918ow3nsOg1wwfos0TdoJbiV8Yw3woEuDvh7XKYlWgDzsHxQWieYuYjWWvfEMgEwenvPUDKOZH0zwDy82CAxRarGAFv4Yn3BEyfvh7ljhioTEXXSVeWknToYBt7m9cZ2MwtCCgP7Yjk5hIRFYQbMSFAm1RBYyvWmbYOZZTZqjQaus5BYg5SOzLlFm0guXl9uEOYNWvtp+Je25wUgQa3HXg/WCeGOPESRXRO99ilQv+A8XKb1E6Glav6tsjQWEVJIWIOK6XwfeXpKBqi00iUOxJyJcEHTN5BqHcoUCAwEAATANBgkqhkiG9w0BAQsFAAOCAQEALfthBGc2/FF2nfXnxeahZwMyUe/PHLy/m0Ria+zdr5LnNQyn17B96RkaxRqsfawoN4wE/9/ZqTyFTqsab/RsKznvSL/Glkqh1ju8fAoZrbBiYQMLddAYpdw1Iw60REzLgRPJpwksFKE17FHFTKi0nhGSbs5AUHUVrKeUNAx5sJSgps6vaVyPmnt0srpQr+k821T2+bGJqYhLvIUWVr9YVf96R2+ymcTVGNxpeBPLvrCaS/m6L1DPcKgbG9qELGGLmJbcaZ/QcPeQReotT0zAKaK07k05jYFOgFmzDJ1CzDSKXGAdaDTJRKkcN6R9jWE0DNLEWjnb27ZTUfyJuVlSCA==</ds:X509Certificate>\n        </ds:X509Data>\n      </ds:KeyInfo>\n    </ds:Signature>\n    <saml:Subject>\n      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">MASKED-b7455b47</saml:NameID>\n      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">\n        <saml:SubjectConfirmationData NotOnOrAfter="2026-12-28T15:10:48.399Z" Recipient="http://app.localhost:18500/saml/acs" InResponseTo="_req1798470348270"/>\n      </saml:SubjectConfirmation>\n    </saml:Subject>\n    <saml:Conditions NotBefore="2026-12-28T15:05:18.399Z" NotOnOrAfter="2026-12-28T15:10:48.399Z">\n      <saml:AudienceRestriction>\n        <saml:Audience>http://app.localhost:18500/metadata/</saml:Audience>\n      </saml:AudienceRestriction>\n    </saml:Conditions>\n    <saml:AuthnStatement AuthnInstant="2026-12-28T15:05:48.399Z" SessionIndex="MASKED-aa37951a">\n      <saml:AuthnContext>\n        <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>\n      </saml:AuthnContext>\n    </saml:AuthnStatement>\n    <saml:AttributeStatement>\n      <saml:Attribute Name="department">\n        <saml:AttributeValue>MASKED-d774acd4</saml:AttributeValue>\n      </saml:Attribute>\n    </saml:AttributeStatement>\n  </saml:Assertion>\n</samlp:Response>'
        }
      }
    ],
    format: "ssotrail-trace",
    id: "369509f9-bce7-486a-a3bc-1e221b7db60d",
    masked: true,
    name: "Login at app.localhost:18500",
    startedAt: 1798470347766,
    truncated: false,
    version: 1,
    findings: [
      {
        id: "saml-audience",
        severity: "problem",
        title: "The assertion is for a different app",
        detail: "Audience is http://app.localhost:18500/metadata/, but the app calls itself http://app.localhost:18500/metadata. Set the audience (SP entity ID) in the identity provider to exactly that value, including case and trailing slash.",
        events: [2, 4]
      },
      {
        id: "saml-rejected",
        severity: "problem",
        title: "The app rejected the response with HTTP 403",
        detail: "The page that received the SAML response returned an error. The other findings show the likely reason; the app's log has the exact one.",
        events: [4]
      },
      {
        id: "saml-status",
        severity: "ok",
        title: "The identity provider reports success",
        detail: "Status is Success.",
        events: [4]
      },
      {
        id: "saml-in-response-to",
        severity: "ok",
        title: "The response answers the recorded request",
        detail: "InResponseTo equals the ID of the request.",
        events: [2, 4]
      },
      {
        id: "saml-destination",
        severity: "ok",
        title: "The response went to the address it names",
        detail: "Received at http://app.localhost:18500/saml/acs.",
        events: [4]
      },
      {
        id: "saml-relay-state",
        severity: "ok",
        title: "RelayState came back unchanged",
        detail: "The app can continue where the user started.",
        events: [2, 4]
      },
      {
        id: "saml-validity",
        severity: "ok",
        title: "The assertion was valid when it arrived",
        detail: "5 minutes were left.",
        events: [4]
      },
      {
        id: "saml-clock-skew",
        severity: "ok",
        title: "No sign of clock skew",
        detail: "The response does not come from the future, and the receiving server agrees with this browser's clock where it could be compared.",
        events: [4]
      },
      {
        id: "saml-signature",
        severity: "ok",
        title: "The response carries a signature",
        detail: "Signed: assertion.",
        events: [4]
      },
      {
        id: "saml-signature-check",
        severity: "ok",
        title: "The signature on the assertion is valid",
        detail: "The content is unchanged since it was signed, and the signature fits the certificate in the message: O=Fake IdP TEST ONLY, CN=login.idp.test signing 2026 (SHA-256 f81f3829af3ac408...). Anyone can put a certificate in a message, so this does not show who signed it. Paste the certificate your app trusts to check that too.",
        events: [4]
      },
      {
        id: "saml-certificate-expired",
        severity: "ok",
        title: "The signing certificate is within its dates",
        detail: "Valid until 2046-01-01.",
        events: [4]
      }
    ]
  };

  // src/viewer/samples.ts
  var SAMPLE_BAD = wrong_audience_default;
  var SAMPLE_GOOD = good_login_default;

  // src/core/c14n.ts
  var CanonicalError = class extends Error {
  };
  function byCodePoint(a, b) {
    const left = Array.from(a);
    const right = Array.from(b);
    for (let i = 0; i < Math.min(left.length, right.length); i++) {
      const difference = (left[i]?.codePointAt(0) ?? 0) - (right[i]?.codePointAt(0) ?? 0);
      if (difference !== 0) return difference;
    }
    return left.length - right.length;
  }
  var TEXT = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    "\r": "&#xD;"
  };
  var ATTRIBUTE = {
    "&": "&amp;",
    "<": "&lt;",
    '"': "&quot;",
    "	": "&#x9;",
    "\n": "&#xA;",
    "\r": "&#xD;"
  };
  var escapeText = (text2) => text2.replace(/[&<>\r]/g, (c) => TEXT[c] ?? c);
  var escapeAttribute = (text2) => text2.replace(/[&<"\t\n\r]/g, (c) => ATTRIBUTE[c] ?? c);
  function prefixOf(name) {
    const colon = name.indexOf(":");
    return colon === -1 ? "" : name.slice(0, colon);
  }
  var isDeclaration = (name) => name === "xmlns" || name.startsWith("xmlns:");
  var XML_NAMESPACE = "http://www.w3.org/XML/1998/namespace";
  function namespaceOf(element, prefix) {
    if (prefix === "xml") return XML_NAMESPACE;
    const uri = element.scope[prefix];
    if (!uri && prefix !== "")
      throw new CanonicalError(`the prefix ${prefix} has no namespace`);
    return uri ?? "";
  }
  function canonicalize(apex, { inclusive = [], comments = false, without } = {}) {
    const listed = inclusive.map((p) => p === "#default" ? "" : p);
    let out = "";
    const write = (element, written) => {
      const attributes = element.attributes.filter((a) => !isDeclaration(a.name));
      const used = /* @__PURE__ */ new Set([
        prefixOf(element.name),
        ...attributes.map((a) => prefixOf(a.name)).filter((p) => p !== ""),
        ...listed.filter((p) => element.scope[p] !== void 0)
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
      const sorted = attributes.map((a) => ({
        ...a,
        ns: a.name.includes(":") ? namespaceOf(element, prefixOf(a.name)) : ""
      })).sort((a, b) => byCodePoint(a.ns, b.ns) || byCodePoint(a.local, b.local));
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
    write(apex, /* @__PURE__ */ new Map());
    return out;
  }

  // src/core/signature.ts
  var DS3 = "http://www.w3.org/2000/09/xmldsig#";
  var SAML2 = "urn:oasis:names:tc:SAML:2.0:assertion";
  var EXCLUSIVE = "http://www.w3.org/2001/10/xml-exc-c14n#";
  var ENVELOPED = `${DS3}enveloped-signature`;
  var DIGESTS = {
    "http://www.w3.org/2001/04/xmlenc#sha256": "SHA-256",
    "http://www.w3.org/2001/04/xmldsig-more#sha384": "SHA-384",
    "http://www.w3.org/2001/04/xmlenc#sha512": "SHA-512"
  };
  var MORE = "http://www.w3.org/2001/04/xmldsig-more#";
  var METHODS = {
    [`${MORE}rsa-sha256`]: { key: "RSA", hash: "SHA-256" },
    [`${MORE}rsa-sha384`]: { key: "RSA", hash: "SHA-384" },
    [`${MORE}rsa-sha512`]: { key: "RSA", hash: "SHA-512" },
    [`${MORE}ecdsa-sha256`]: { key: "EC", hash: "SHA-256" }
  };
  var NotChecked = class extends Error {
  };
  function only(parent, local) {
    const [found, second] = children(parent, DS3, local);
    if (!found) throw new NotChecked(`the signature has no ${local}`);
    if (second) throw new NotChecked(`the signature has more than one ${local}`);
    return found;
  }
  function algorithmOf(element) {
    return attr(element, "Algorithm") ?? "";
  }
  function named(uri) {
    return uri === "" ? "(none given)" : uri;
  }
  function prefixList(element) {
    const list2 = child(element, EXCLUSIVE, "InclusiveNamespaces");
    return (attr(list2, "PrefixList") ?? "").split(/\s+/).filter(Boolean);
  }
  function canonical(...args) {
    return new TextEncoder().encode(canonicalize(...args));
  }
  function decode(element) {
    try {
      return fromBase64(element.text);
    } catch {
      throw new NotChecked(`the ${element.local} is not base64`);
    }
  }
  var ID_NAMES = /* @__PURE__ */ new Set(["ID", "Id", "id", "xml:id"]);
  function walk(element, visit, path = []) {
    visit(element, path);
    for (const c of element.children) walk(c, visit, [...path, element]);
  }
  function findTarget(root, reference) {
    const uri = attr(reference, "URI");
    if (uri === void 0)
      throw new NotChecked("the signature does not name the element it is for");
    if (uri === "") return root;
    if (!uri.startsWith("#") || uri.length === 1 || uri.startsWith("#xpointer("))
      throw new NotChecked(`the reference ${uri} is not supported`);
    const found = [];
    walk(root, (element) => {
      if (element.attributes.some(
        (a) => ID_NAMES.has(a.name) && a.value === uri.slice(1)
      ))
        found.push(element);
    });
    const [target, second] = found;
    if (!target)
      throw new NotChecked(
        "the element that the signature names is not in the message"
      );
    if (second)
      throw new NotChecked(
        "the signature names an ID that more than one element has, so apps can disagree about what was signed"
      );
    return target;
  }
  async function checkDigest(signature, reference, target) {
    const method = algorithmOf(only(reference, "DigestMethod"));
    const hash = DIGESTS[method];
    if (!hash)
      throw new NotChecked(
        `the digest algorithm ${named(method)} is not supported`
      );
    const [list2, second] = children(reference, DS3, "Transforms");
    const transforms = second ? [] : children(list2, DS3, "Transform");
    const names = transforms.map(algorithmOf);
    const strange = names.find((n) => n !== ENVELOPED && !isExclusive(n));
    if (strange !== void 0)
      throw new NotChecked(`the transform ${named(strange)} is not supported`);
    const last = transforms.at(-1);
    if (!last || !isExclusive(algorithmOf(last)))
      throw new NotChecked(
        "the signed content has no exclusive canonicalisation, and the inclusive kind is not supported"
      );
    if (names.length > 2 || names.length === 2 && names[0] !== ENVELOPED)
      throw new NotChecked("this order of transforms is not supported");
    const bytes = canonical(target, {
      inclusive: prefixList(last),
      without: names.length === 2 ? signature : void 0
    });
    const actual = new Uint8Array(await crypto.subtle.digest(hash, bytes));
    const wanted = decode(only(reference, "DigestValue"));
    return actual.length === wanted.length && actual.every((b, i) => b === wanted[i]);
  }
  function isExclusive(uri) {
    return uri === EXCLUSIVE || uri === `${EXCLUSIVE}WithComments`;
  }
  async function verifyWith(certificate, method, value, data) {
    const { type, spki } = certificate.publicKey;
    if (typeof type === "object")
      throw new NotChecked(`the key type ${type.unknown} is not supported`);
    if (type === "RSA" !== (method.key === "RSA"))
      throw new NotChecked(
        `the certificate holds ${type === "RSA" ? "an RSA" : "an elliptic curve"} key, which does not go with the signature algorithm`
      );
    const algorithm2 = type === "RSA" ? { name: "RSASSA-PKCS1-v1_5", hash: method.hash } : { name: "ECDSA", namedCurve: type, hash: method.hash };
    let key2;
    try {
      key2 = await crypto.subtle.importKey("spki", spki, algorithm2, false, [
        "verify"
      ]);
    } catch {
      throw new NotChecked("the browser cannot use the key in the certificate");
    }
    return crypto.subtle.verify(algorithm2, key2, value, data);
  }
  async function checkValue(signature, info, expected2) {
    const method = algorithmOf(only(info, "SignatureMethod"));
    const supported = METHODS[method];
    if (!supported)
      throw new NotChecked(
        `the signature algorithm ${named(method)} is not supported`
      );
    const canonicalization = only(info, "CanonicalizationMethod");
    const form = algorithmOf(canonicalization);
    if (!isExclusive(form))
      throw new NotChecked(
        `the canonicalisation ${named(form)} is not supported`
      );
    const data = canonical(info, {
      inclusive: prefixList(canonicalization),
      comments: form !== EXCLUSIVE
    });
    const value = decode(only(signature, "SignatureValue"));
    const embedded = [];
    for (const holder of children(
      child(signature, DS3, "KeyInfo"),
      DS3,
      "X509Data"
    ))
      for (const node of children(holder, DS3, "X509Certificate"))
        try {
          embedded.push(await parseCertificate(node.text));
        } catch {
        }
    if (embedded.length + expected2.length === 0)
      throw new NotChecked(
        "the message has no certificate to check it with. Paste the one your app trusts below"
      );
    let problem;
    let tried = false;
    for (const [index, certificate] of [...expected2, ...embedded].entries()) {
      try {
        const fits = await verifyWith(certificate, supported, value, data);
        tried = true;
        if (fits)
          return {
            value: true,
            signer: certificate,
            expected: index < expected2.length
          };
      } catch (error) {
        problem = error;
      }
    }
    if (!tried) throw problem;
    return { value: false, expected: false };
  }
  async function checkSignature(root, signature, parent, expected2) {
    const result = {
      enveloped: false,
      expected: false,
      reasons: []
    };
    const attempt = async (part) => {
      try {
        await part();
      } catch (error) {
        if (error instanceof NotChecked) result.reasons.push(error.message);
        else if (error instanceof CanonicalError)
          result.reasons.push(`the XML is not well-formed, ${error.message}`);
        else throw error;
      }
    };
    await attempt(async () => {
      const info = only(signature, "SignedInfo");
      await attempt(async () => {
        Object.assign(result, await checkValue(signature, info, expected2));
      });
      const reference = only(info, "Reference");
      const target = findTarget(root, reference);
      result.target = target;
      result.enveloped = target === parent;
      if (attr(reference, "URI") === "")
        throw new NotChecked(
          "the signature is for the whole document and not for an ID, which SAML does not allow"
        );
      result.digest = await checkDigest(signature, reference, target);
    });
    return result;
  }
  async function verifySignatures(root, expected2 = []) {
    const signatures = [];
    const assertions = [];
    walk(root, (element, path) => {
      if (element.ns === DS3 && element.local === "Signature")
        signatures.push({ element, parent: path.at(-1) });
      else if (element.ns === SAML2 && element.local === "Assertion" && !path.some((p) => p.ns === SAML2 && p.local === "Advice"))
        assertions.push({ element, path });
    });
    const checks = [];
    const covered = /* @__PURE__ */ new Set();
    for (const { element, parent } of signatures) {
      const check = await checkSignature(root, element, parent, expected2);
      checks.push(check);
      if (!check.target || !check.enveloped) continue;
      for (const assertion of assertions) {
        const chain = [...assertion.path, assertion.element];
        if (chain.includes(check.target) && !chain.includes(element))
          covered.add(assertion.element);
      }
    }
    return {
      checks,
      uncovered: assertions.map((a) => a.element).filter((a) => !covered.has(a))
    };
  }

  // src/core/checks.ts
  var SKEW_LIMIT = 6e4;
  var SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success";
  var ORDER = ["problem", "warning", "info", "ok"];
  var Report = class {
    findings = [];
    add(severity, id, title2, detail, ...steps2) {
      const events = [...new Set(steps2.map((s) => s.event.seq))];
      this.findings.push({ id, severity, title: title2, detail, events });
    }
  };
  async function runChecks(steps2, options) {
    const report = new Report();
    checkUnreadable(steps2, report);
    await checkSaml(steps2, report, options);
    await checkOidc(steps2, report, options.masker);
    if (!steps2.some((s) => s.kind !== "page")) {
      report.add(
        "info",
        "no-sso",
        "No SAML or OpenID Connect messages in this trace",
        "Start the recording before you press the sign-in button, and stop it after the login fails or finishes."
      );
    }
    return report.findings.sort(
      (a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity)
    );
  }
  function checkUnreadable(steps2, report) {
    for (const step of steps2) {
      if (step.error === void 0) continue;
      const what = step.kind.startsWith("saml") ? "SAML message" : "ID token";
      report.add(
        "problem",
        "unreadable",
        `The ${what} could not be read`,
        `${step.error}. It may be cut off, encoded twice or encrypted.`,
        step
      );
    }
  }
  var STATUS_HELP = {
    AuthnFailed: "The identity provider could not sign the user in.",
    InvalidNameIDPolicy: "The identity provider cannot supply the NameID format the app asked for. Change the format in the app or in the identity provider.",
    NoAuthnContext: "The identity provider cannot meet the authentication method the app asked for (RequestedAuthnContext).",
    NoPassive: "The app asked for a silent login, but the user has to interact.",
    RequestDenied: "The identity provider refused the request. Check that the user is assigned to the app.",
    RequestUnsupported: "The identity provider does not support this kind of request.",
    Requester: "The identity provider says that the request from the app is wrong.",
    Responder: "The identity provider had an error of its own. Its log has the reason.",
    UnknownPrincipal: "The identity provider does not know this user.",
    VersionMismatch: "The two sides do not agree on the SAML version."
  };
  function lastPart(urn) {
    return urn.slice(urn.lastIndexOf(":") + 1);
  }
  function receiverClock(step) {
    const { t, serverDate, respondedAt } = step.event;
    if (t === null) return { now: null, offset: null };
    if (serverDate === void 0 || respondedAt === void 0)
      return { now: t, offset: null };
    const offset = serverDate + 500 - respondedAt;
    return Math.abs(offset) < 2e3 ? { now: t, offset: 0 } : { now: t + offset, offset };
  }
  async function checkSaml(steps2, report, options) {
    const requests = steps2.filter(
      (s) => s.kind === "saml-request" && s.saml !== void 0
    );
    const responses = steps2.filter((s) => s.saml?.type === "Response");
    for (const request of requests) {
      const answered = responses.some((r) => r.event.seq > request.event.seq);
      const artifact = steps2.some(
        (s) => s.kind === "saml-artifact" && s.event.seq > request.event.seq
      );
      if (!answered && !artifact) {
        report.add(
          "warning",
          "saml-no-response",
          "The identity provider never answered",
          "The trace has a SAML login request but no response after it. The provider may have shown an error page, the user may have stopped, or the recording ended early.",
          request
        );
      }
    }
    for (const step of steps2.filter((s) => s.kind === "saml-artifact")) {
      report.add(
        "info",
        "saml-artifact",
        "The assertion is not in the browser",
        "This login uses the artifact binding: the app fetches the assertion directly from the identity provider, so its contents cannot be checked here.",
        step
      );
    }
    for (const response of responses)
      await checkResponse(response, requests, report, options);
  }
  async function checkResponse(step, requests, report, { masker, expectedCertificates = [] }) {
    const message3 = step.saml;
    if (!message3) return;
    const earlier = requests.filter((r) => r.event.seq <= step.event.seq);
    const matched = earlier.find(
      (r) => r.saml?.id !== void 0 && r.saml.id === message3.inResponseTo
    );
    const request = matched ?? earlier.at(-1);
    const url = (value) => masker.url(value);
    const code = message3.status?.code ?? "";
    const success = code === SUCCESS;
    if (success) {
      report.add(
        "ok",
        "saml-status",
        "The identity provider reports success",
        "Status is Success.",
        step
      );
    } else {
      const reason = lastPart(message3.status?.subCode ?? code) || "no status";
      const said = message3.status?.message ? ` The provider says: "${masker.text(message3.status.message)}".` : "";
      report.add(
        "problem",
        "saml-status",
        `The identity provider refused the login: ${masker.text(reason)}`,
        `${STATUS_HELP[reason] ?? "The response does not carry the Success status."}${said}`,
        step
      );
    }
    if (message3.inResponseTo === void 0) {
      report.add(
        "info",
        "saml-in-response-to",
        "The identity provider started this login",
        "The response does not answer a request (no InResponseTo). Some apps refuse such logins unless IdP-initiated sign-in is allowed.",
        step
      );
    } else if (matched) {
      report.add(
        "ok",
        "saml-in-response-to",
        "The response answers the recorded request",
        "InResponseTo equals the ID of the request.",
        matched,
        step
      );
    } else if (request) {
      report.add(
        "problem",
        "saml-in-response-to",
        "The response answers a different request",
        "InResponseTo does not match the ID of any request in this trace. Typical causes are the back button, a second login in another tab, or a lost session cookie.",
        request,
        step
      );
    } else {
      report.add(
        "info",
        "saml-in-response-to",
        "The request is not in this trace",
        "The response answers a request that was sent before the recording started, so the two cannot be compared.",
        step
      );
    }
    checkAddresses(step, request, report, url);
    checkRelayState(step, request, report);
    if (success && message3.assertions.length === 0) {
      if (message3.encryptedAssertions > 0) {
        report.add(
          "info",
          "saml-encrypted",
          "The assertion is encrypted",
          "Only the app can read it, so audience, validity times and attributes cannot be checked here.",
          step
        );
      } else {
        report.add(
          "problem",
          "saml-no-assertion",
          "The response has no assertion",
          "The status is Success, but there is nothing in the response that identifies the user.",
          step
        );
      }
    }
    for (const assertion of message3.assertions) {
      checkIssuers(step, assertion, report, url);
      checkAudience(step, request, assertion, report, url);
      checkTimes(step, assertion, report);
    }
    checkClocks(step, report);
    if (success)
      await checkSignatures(step, report, expectedCertificates, masker);
    const status = step.event.status;
    if (status !== void 0 && status >= 400) {
      report.add(
        "problem",
        "saml-rejected",
        `The app rejected the response with HTTP ${status}`,
        "The page that received the SAML response returned an error. The other findings show the likely reason; the app's log has the exact one.",
        step
      );
    }
  }
  function checkAddresses(step, request, report, url) {
    const received = splitUrl(step.event.url).base;
    const wrong = [];
    const saml = step.saml;
    if (saml?.destination !== void 0 && splitUrl(saml.destination).base !== received) {
      wrong.push(`Destination is ${url(saml.destination)}`);
    }
    const recipients = new Set(
      saml?.assertions.flatMap((a) => a.confirmations.map((c) => c.recipient))
    );
    for (const recipient of recipients) {
      if (recipient !== void 0 && splitUrl(recipient).base !== received) {
        wrong.push(`Recipient is ${url(recipient)}`);
      }
    }
    const acs = request?.saml?.acsUrl;
    if (acs !== void 0 && splitUrl(acs).base !== received) {
      wrong.push(`the request asked for ${url(acs)}`);
    }
    if (wrong.length > 0) {
      report.add(
        "problem",
        "saml-destination",
        "The response went to a different address than it names",
        `The browser posted it to ${url(received)}, but ${wrong.join(", and ")}. Correct the assertion consumer service (ACS) URL in the identity provider, and check http/https, host name and trailing slash. Behind a reverse proxy, the app may be building the wrong URL.`,
        ...request ? [request, step] : [step]
      );
    } else if (saml?.destination !== void 0 || recipients.size > 0) {
      report.add(
        "ok",
        "saml-destination",
        "The response went to the address it names",
        `Received at ${url(received)}.`,
        step
      );
    }
  }
  function checkRelayState(step, request, report) {
    const sent = request && param(request, "RelayState");
    if (!request || !sent || step.event.otherFields.includes("RelayState"))
      return;
    const returned = param(step, "RelayState");
    if (returned === sent) {
      report.add(
        "ok",
        "saml-relay-state",
        "RelayState came back unchanged",
        "The app can continue where the user started.",
        request,
        step
      );
    } else {
      report.add(
        "warning",
        "saml-relay-state",
        returned ? "RelayState was changed" : "RelayState was lost",
        "The identity provider must return RelayState exactly as it was sent. Without it the app may send the user to the wrong page or refuse the login.",
        request,
        step
      );
    }
  }
  function checkIssuers(step, assertion, report, url) {
    const outer = step.saml?.issuer;
    if (outer !== void 0 && assertion.issuer !== void 0 && outer !== assertion.issuer) {
      report.add(
        "problem",
        "saml-issuer",
        "Response and assertion name different issuers",
        `The response is from ${url(outer)}, the assertion from ${url(assertion.issuer)}. The app expects one identity provider entity ID.`,
        step
      );
    }
  }
  function checkAudience(step, request, assertion, report, url) {
    const entityId = request?.saml?.issuer;
    if (assertion.audiences.length === 0) {
      report.add(
        "warning",
        "saml-audience",
        "The assertion has no audience",
        "Most apps require an audience equal to their entity ID.",
        step
      );
      return;
    }
    const named2 = assertion.audiences.map(url).join(", ");
    if (entityId === void 0) {
      report.add(
        "info",
        "saml-audience",
        "Check the audience by hand",
        `The assertion is for ${named2}. Without the app's request there is nothing to compare it with. It must equal the entity ID of the app.`,
        step
      );
    } else if (assertion.audiences.includes(entityId)) {
      report.add(
        "ok",
        "saml-audience",
        "The audience is the app",
        `Audience is ${named2}.`,
        step
      );
    } else {
      report.add(
        "problem",
        "saml-audience",
        "The assertion is for a different app",
        `Audience is ${named2}, but the app calls itself ${url(entityId)}. Set the audience (SP entity ID) in the identity provider to exactly that value, including case and trailing slash.`,
        ...request ? [request, step] : [step]
      );
    }
  }
  function checkTimes(step, assertion, report) {
    const starts = [
      assertion.notBefore,
      ...assertion.confirmations.map((c) => c.notBefore)
    ].filter((v) => v !== void 0);
    const ends = [
      assertion.notOnOrAfter,
      ...assertion.confirmations.map((c) => c.notOnOrAfter)
    ].filter((v) => v !== void 0);
    if (starts.length === 0 && ends.length === 0) {
      report.add(
        "warning",
        "saml-validity",
        "The assertion has no validity period",
        "NotBefore and NotOnOrAfter are both missing. Many apps refuse such assertions.",
        step
      );
      return;
    }
    const { now } = receiverClock(step);
    if (now === null) {
      report.add(
        "info",
        "saml-validity",
        "The validity period cannot be checked",
        "This file does not say when the response was received.",
        step
      );
      return;
    }
    const from = starts.length > 0 ? Math.max(...starts) : void 0;
    const until = ends.length > 0 ? Math.min(...ends) : void 0;
    if (from !== void 0 && until !== void 0 && from >= until) {
      report.add(
        "problem",
        "saml-validity",
        "The validity period is empty",
        `The assertion is valid from ${stamp(from)} until ${stamp(until)}, so it is never valid.`,
        step
      );
    } else if (from !== void 0 && now < from) {
      report.add(
        "problem",
        "saml-validity",
        "The assertion is not valid yet",
        `It becomes valid at ${stamp(from)}, but the app received it at ${stamp(now)} by its own clock: ${duration(from - now)} too early. Correct the clocks with NTP, or allow a small clock skew in the app.`,
        step
      );
    } else if (until !== void 0 && now >= until) {
      report.add(
        "problem",
        "saml-validity",
        "The assertion had expired",
        `It was valid until ${stamp(until)}, but the app received it at ${stamp(now)} by its own clock: ${duration(now - until)} too late. Check the clocks on both sides and the assertion lifetime in the identity provider.`,
        step
      );
    } else {
      report.add(
        "ok",
        "saml-validity",
        "The assertion was valid when it arrived",
        until === void 0 ? "It has no end time." : `${duration(until - now)} were left.`,
        step
      );
    }
  }
  function checkClocks(step, report) {
    const { now, offset } = receiverClock(step);
    if (now === null || step.event.t === null) return;
    const issued = step.saml?.issueInstant;
    const early = issued === void 0 ? 0 : issued - now;
    if (early > SKEW_LIMIT) {
      report.add(
        "warning",
        "saml-clock-skew",
        "The clocks of the two sides differ",
        `The identity provider stamped the response ${duration(early)} later than the app's clock at the moment it arrived. Synchronise both servers with NTP.`,
        step
      );
    } else if (offset !== null && Math.abs(offset) > SKEW_LIMIT) {
      report.add(
        "warning",
        "saml-clock-skew",
        "The app's clock differs from this computer's",
        `The server that received the response is ${duration(offset)} ${offset > 0 ? "ahead of" : "behind"} this browser, going by its Date header. If this computer's clock is right, correct the server's.`,
        step
      );
    } else if (issued !== void 0) {
      report.add(
        "ok",
        "saml-clock-skew",
        "No sign of clock skew",
        "The response does not come from the future, and the receiving server agrees with this browser's clock where it could be compared.",
        step
      );
    }
  }
  async function checkSignatures(step, report, expected2, masker) {
    const message3 = step.saml;
    if (!message3) return;
    const signatures = [
      message3.signature,
      ...message3.assertions.map((a) => a.signature)
    ].filter((s) => s !== void 0);
    const { checks, uncovered } = await verifySignatures(message3.root, expected2);
    if (checks.length === 0) {
      if (message3.encryptedAssertions === 0) {
        report.add(
          "problem",
          "saml-signature",
          "Nothing in the response is signed",
          "Neither the response nor the assertion has a signature. An app must refuse this. Turn on signing in the identity provider.",
          step
        );
      }
      return;
    }
    if (uncovered.length > 0 || checks.some((c) => c.target && !c.enveloped)) {
      const [first] = uncovered;
      report.add(
        "warning",
        "saml-signature-coverage",
        "A signature does not cover what the app may read",
        `${first ? `${uncovered.length === 1 ? "An assertion is" : `${uncovered.length} assertions are`} in the message without a signature that covers ${uncovered.length === 1 ? "it" : "them"}, next to something that is signed.` : "A signature sits outside the element it refers to."} This is the shape of a signature wrapping attack. An app must take the user only from the element that the signature refers to, and refuse the rest.`,
        step
      );
    }
    if (signatures.length > 0) {
      report.add(
        "ok",
        "saml-signature",
        "The response carries a signature",
        `Signed: ${[message3.signature && "response", message3.assertions.some((a) => a.signature) && "assertion"].filter(Boolean).join(" and ")}.`,
        step
      );
    }
    const inexact = inexactReason(step);
    if (inexact !== void 0) {
      report.add(
        "info",
        "saml-signature-check",
        "The signature was not checked",
        inexact,
        step
      );
    } else {
      for (const check of checks)
        reportSignature(check, step, report, expected2, masker);
    }
    if (signatures.some(
      (s) => /sha1$/i.test(s.algorithm) || /sha1$/i.test(s.digest)
    )) {
      report.add(
        "warning",
        "saml-sha1",
        "The signature uses SHA-1",
        "Many apps no longer accept SHA-1. Switch the identity provider to RSA-SHA256.",
        step
      );
    }
    checkCertificates(
      step,
      signatures,
      inexact === void 0 ? checks : [],
      report,
      expected2,
      masker
    );
  }
  function inexactReason(step) {
    if (step.copied)
      return "This file holds only a decoded copy of the message. A copy can differ from what was sent in ways that break the signature.";
    const declaration = /^\s*<\?xml\s[^>]*?\?>/.exec(step.xml ?? "")?.[0] ?? "";
    if (/version\s*=\s*["']1\.1/.test(declaration))
      return "The message is XML 1.1, which is not supported.";
    const encoding = /encoding\s*=\s*["']([^"']*)/.exec(declaration)?.[1];
    const ascii = /^[\x00-\x7f]*$/.test(step.xml ?? "");
    if (encoding !== void 0 && !/^(utf-?8|us-ascii)$/i.test(encoding) && !ascii)
      return "The message declares a character encoding other than UTF-8, which is not supported.";
    return void 0;
  }
  function signedName(element) {
    if (element?.local === "Response") return "the response";
    return element?.local === "Assertion" ? "the assertion" : "the message";
  }
  function describeCertificate(certificate, masker) {
    return `${masker.text(certificate.subject) || "no subject"} (SHA-256 ${certificate.fingerprint.slice(0, 16)}...)`;
  }
  function reportSignature({ target, digest, value, signer, expected: trusted, reasons }, step, report, expected2, masker) {
    const id = "saml-signature-check";
    const what = signedName(target);
    const by = signer ? describeCertificate(signer, masker) : "";
    const why = masker.text(reasons.join("; "));
    if (digest === false) {
      const signature = value ? `The signature value itself is intact and was made with ${by}, so the content was changed after signing.` : value === false ? "The signature value does not fit the certificate either, so the signature may belong to another message." : `The signature value was not checked: ${why}.`;
      report.add(
        "problem",
        id,
        `The content of ${what} was changed after signing`,
        `Its digest differs from the one that was signed. ${signature} Look for a proxy, gateway or plug-in that rewrites or reformats the XML.`,
        step
      );
    } else if (value === false) {
      report.add(
        "problem",
        id,
        `The signature on ${what} does not match the certificate`,
        `${digest ? "The content still has the digest that was signed" : `The content was not checked (${why})`}, but the signature value was not made with the key of ${expected2.length > 0 ? "the certificate in the message or the one you expect" : "the certificate in the message"}. The identity provider may be sending an old certificate with a new key, or the signature was damaged or replaced.`,
        step
      );
    } else if (reasons.length > 0) {
      const partly = digest || value;
      const passed = digest ? "The content still has the digest that was signed. The signature value was not checked: " : value ? `The signature value was made with ${by}. The content was not compared with it: ` : "It was not checked: ";
      report.add(
        "info",
        id,
        `The signature on ${what} was ${partly ? "only partly checked" : "not checked"}`,
        `${passed}${why}.`,
        step
      );
    } else {
      report.add(
        "ok",
        id,
        `The signature on ${what} is valid`,
        trusted ? `The content is unchanged since it was signed, and the signature was made with the certificate you expect: ${by}.` : `The content is unchanged since it was signed, and the signature fits the certificate in the message: ${by}. Anyone can put a certificate in a message, so this does not show who signed it.${expected2.length === 0 ? " Paste the certificate your app trusts to check that too." : ""}`,
        step
      );
    }
  }
  function checkCertificates(step, signatures, checks, report, expected2, masker) {
    if (signatures.some((s) => s.unreadable > 0)) {
      report.add(
        "warning",
        "saml-certificate-unreadable",
        "A certificate in the signature could not be read",
        "The X509Certificate element does not hold a valid certificate.",
        step
      );
    }
    const signers = checks.flatMap((c) => c.signer ?? []);
    const all = [...signatures.flatMap((s) => s.certificates), ...signers];
    const used = all.filter(
      (c, i) => all.findIndex((o) => o.fingerprint === c.fingerprint) === i
    );
    if (used.length === 0) {
      report.add(
        "info",
        "saml-certificate",
        "The signature does not include its certificate",
        "The app has to know which certificate to use, so expiry and mismatch cannot be checked here.",
        step
      );
      return;
    }
    const describe = (c) => describeCertificate(c, masker);
    const now = step.event.t;
    let healthy = now !== null;
    for (const certificate of used) {
      if (now === null) continue;
      if (now > certificate.notAfter) {
        healthy = false;
        report.add(
          "problem",
          "saml-certificate-expired",
          "The signing certificate has expired",
          `${describe(certificate)} expired on ${day(certificate.notAfter)}. Roll over to a new certificate in the identity provider and update it in the app. Some apps ignore expiry, others refuse the login.`,
          step
        );
      } else if (now < certificate.notBefore) {
        healthy = false;
        report.add(
          "problem",
          "saml-certificate-expired",
          "The signing certificate is not valid yet",
          `${describe(certificate)} becomes valid on ${day(certificate.notBefore)}.`,
          step
        );
      }
    }
    if (expected2.length > 0) {
      const strangers = checks.flatMap(
        (c) => c.signer && !c.expected ? [c.signer] : []
      );
      const known = signers.length > 0 ? strangers.length > 0 ? [] : signers : used.filter(
        (c) => expected2.some((e) => e.fingerprint === c.fingerprint)
      );
      if (known.length === 0) {
        healthy = false;
        report.add(
          "problem",
          "saml-certificate-mismatch",
          "The response was signed with a different certificate",
          `It ${strangers.length > 0 ? `was made with ${strangers.map(describe).join(", ")}` : `names ${used.map(describe).join(", ")}`}, but you expect ${expected2.map(describe).join(", ")}. The identity provider has probably changed its certificate. Load its current metadata into the app.`,
          step
        );
      } else {
        report.add(
          "ok",
          "saml-certificate-mismatch",
          "The certificate is the expected one",
          describe(known[0] ?? expected2[0]),
          step
        );
      }
    } else if (used.length > 1) {
      report.add(
        "warning",
        "saml-certificate-mismatch",
        "The response names more than one certificate",
        `Found ${used.map(describe).join(", ")}. The app has to trust the one that made the signature.`,
        step
      );
    }
    if (healthy) {
      const first = Math.min(...used.map((c) => c.notAfter));
      report.add(
        "ok",
        "saml-certificate-expired",
        "The signing certificate is within its dates",
        `Valid until ${day(first)}.`,
        step
      );
    }
  }
  var ERROR_HELP = {
    access_denied: "The user declined, or is not allowed to use this app.",
    account_selection_required: "A silent login was asked for, but the user has to choose an account.",
    consent_required: "A silent login was asked for, but the user still has to consent.",
    interaction_required: "A silent login was asked for, but the user has to interact.",
    invalid_client: "The provider does not know this client ID, or the client credentials are wrong.",
    invalid_grant: "The code was already used, has expired, or was issued for another client or redirect_uri.",
    invalid_request: "A parameter is missing, repeated or malformed.",
    invalid_scope: "The app asked for a scope that the provider does not offer to it.",
    login_required: "A silent login was asked for, but the user is not signed in at the provider.",
    redirect_uri_mismatch: "The redirect_uri is not registered for this client.",
    server_error: "The provider had an error of its own.",
    temporarily_unavailable: "The provider is overloaded or under maintenance.",
    unauthorized_client: "This client may not use this kind of login. Check its settings at the provider.",
    unsupported_response_type: "The provider does not allow this response_type for the client."
  };
  function isLoopback(url) {
    return /^http:\/\/(?:(?:[\w-]+\.)*localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i.test(
      url
    );
  }
  function findCallback(steps2, request, taken) {
    const index = steps2.indexOf(request);
    const later = steps2.slice(index + 1);
    const free = later.filter((s) => s.kind === "oidc-callback" && !taken.has(s));
    const state = param(request, "state");
    const matching = state === void 0 ? void 0 : free.find((s) => param(s, "state") === state);
    if (matching) return matching;
    const next = later.find(
      (s) => s.kind === "oidc-callback" || s.kind === "oidc-authorize"
    );
    return next?.kind === "oidc-callback" && !taken.has(next) ? next : void 0;
  }
  async function checkOidc(steps2, report, masker) {
    const url = (value) => masker.url(value);
    const taken = /* @__PURE__ */ new Set();
    const usedTokenSteps = /* @__PURE__ */ new Set();
    for (const request of steps2.filter((s) => s.kind === "oidc-authorize")) {
      const callback = findCallback(steps2, request, taken);
      if (callback) taken.add(callback);
      checkAuthorize(request, report, url);
      if (!callback) {
        checkMissingCallback(steps2, request, report, url);
        continue;
      }
      checkRedirectUri(request, callback, report, url);
      checkState(request, callback, report);
      if (param(callback, "error") !== void 0)
        checkError(callback, report, masker);
      else checkIdToken(request, callback, report, url);
      const code = param(callback, "code");
      const token = steps2.find(
        (s) => s.kind === "oidc-token" && code !== void 0 && param(s, "code") === code
      );
      if (token) usedTokenSteps.add(token);
      if (code !== void 0 || param(request, "code_challenge") !== void 0) {
        await checkPkce(request, token, report);
      }
      if (token) checkTokenRedirect(request, token, report, url);
      if (callback.event.status !== void 0 && callback.event.status >= 400) {
        report.add(
          "problem",
          "oidc-callback-failed",
          `The app's callback page returned HTTP ${callback.event.status}`,
          "The provider sent the user back, but the app failed to finish the login. A server-side token request may have failed; the app's log has the reason.",
          callback
        );
      }
    }
    for (const callback of steps2.filter(
      (s) => s.kind === "oidc-callback" && !taken.has(s)
    )) {
      if (param(callback, "error") !== void 0)
        checkError(callback, report, masker);
      report.add(
        "info",
        "oidc-no-request",
        "A callback without its login request",
        "The request that led to this callback is not in the trace, so state, nonce and redirect_uri cannot be compared.",
        callback
      );
    }
    for (const token of steps2.filter((s) => s.kind === "oidc-token")) {
      checkToken(token, usedTokenSteps.has(token), report);
    }
  }
  function checkAuthorize(request, report, url) {
    const redirectUri = param(request, "redirect_uri");
    if (redirectUri && /^http:/i.test(redirectUri) && !isLoopback(redirectUri)) {
      report.add(
        "warning",
        "oidc-insecure-redirect",
        "The callback address is not HTTPS",
        `redirect_uri is ${url(redirectUri)}. Providers usually refuse plain http except for localhost, and codes sent over it can be read on the network.`,
        request
      );
    }
    const types = param(request, "response_type")?.split(" ") ?? [];
    if (types.includes("token")) {
      report.add(
        "warning",
        "oidc-implicit",
        "The access token is sent through the browser's address bar",
        "This is the implicit flow (response_type contains token). Providers are removing it. Use the code flow with PKCE.",
        request
      );
    }
  }
  function checkMissingCallback(steps2, request, report, url) {
    const host = (step) => step.target.split("/")[0];
    const redirectUri = param(request, "redirect_uri");
    const after = steps2.slice(steps2.indexOf(request) + 1);
    const end = after.findIndex((s) => s.kind !== "page");
    const refused = [request, ...end === -1 ? after : after.slice(0, end)].find(
      (s) => host(s) === host(request) && (s.event.status ?? 0) >= 400
    );
    if (refused) {
      report.add(
        "problem",
        "oidc-redirect-uri",
        `The provider refused the login request with HTTP ${refused.event.status}`,
        redirectUri === void 0 ? "It did not send the user back. The request has no redirect_uri; most providers require one." : `It did not send the user back, which is what providers do when they do not trust the redirect_uri. Check that ${url(redirectUri)} is registered for this client, character for character, and that the client ID is right.`,
        request,
        refused
      );
    } else {
      report.add(
        "warning",
        "oidc-no-callback",
        "The provider never sent the user back",
        `The trace has a login request but no callback${redirectUri === void 0 ? "" : ` to ${url(redirectUri)}`}. The provider may have shown an error page (often an unregistered redirect_uri), the user may have stopped, or the recording ended early.`,
        request
      );
    }
  }
  function checkRedirectUri(request, callback, report, url) {
    const asked = param(request, "redirect_uri");
    if (asked === void 0) return;
    const got = splitUrl(callback.event.url).base;
    if (normalise(asked) === normalise(got)) {
      report.add(
        "ok",
        "oidc-redirect-uri",
        "The user came back to the requested address",
        `redirect_uri is ${url(asked)}.`,
        request,
        callback
      );
    } else {
      report.add(
        "problem",
        "oidc-redirect-uri",
        "The callback went to a different address than requested",
        `The app asked for ${url(asked)}, but the browser arrived at ${url(got)}. Compare http/https, host, port, path and trailing slash with what is registered at the provider.`,
        request,
        callback
      );
    }
  }
  function normalise(url) {
    const { base } = splitUrl(url);
    try {
      const parsed = new URL(base);
      return `${parsed.protocol}//${parsed.host}${parsed.pathname}`;
    } catch {
      return base;
    }
  }
  function checkState(request, callback, report) {
    const sent = param(request, "state");
    const returned = param(callback, "state");
    if (!sent) {
      report.add(
        "warning",
        "oidc-state",
        "The login request has no state",
        "Without state (or PKCE or nonce in its place) the app cannot tell its own login from one started by an attacker.",
        request
      );
    } else if (returned === sent) {
      report.add(
        "ok",
        "oidc-state",
        "State matches",
        "The callback returned the state that was sent.",
        request,
        callback
      );
    } else {
      report.add(
        "problem",
        "oidc-state",
        returned ? "State does not match" : "State is missing from the callback",
        "The app must refuse this callback. Typical causes are two logins at once, the back button, or a proxy that drops parameters.",
        request,
        callback
      );
    }
  }
  function checkError(callback, report, masker) {
    const error = param(callback, "error") ?? "";
    const description = param(callback, "error_description");
    report.add(
      "problem",
      "oidc-error",
      `The provider returned an error: ${masker.text(error) || "no code"}`,
      `${ERROR_HELP[error] ?? "This is not one of the standard error codes; see the provider's documentation."}${description ? ` The provider says: "${masker.text(description)}".` : ""}`,
      callback
    );
  }
  function numberClaim(claims, name) {
    const value = claims[name];
    return typeof value === "number" && Number.isFinite(value) ? value * 1e3 : void 0;
  }
  function checkIdToken(request, callback, report, url) {
    const openid = param(request, "scope")?.split(" ").includes("openid") ?? false;
    const wantsIdToken = param(request, "response_type")?.split(" ").includes("id_token") ?? false;
    const nonce = param(request, "nonce");
    const token = callback.idToken;
    if (!token) {
      if (wantsIdToken && !nonce) {
        report.add(
          "problem",
          "oidc-nonce",
          "The login request has no nonce",
          "nonce is required when the ID token is sent through the browser.",
          request
        );
      } else if (openid && !nonce && !wantsIdToken) {
        report.add(
          "info",
          "oidc-nonce",
          "The login request has no nonce",
          "nonce is optional in the code flow, but it ties the ID token to this login and protects against replay.",
          request
        );
      } else if (openid && nonce) {
        report.add(
          "info",
          "oidc-nonce",
          "Nonce was sent; the answer is not visible",
          "The ID token does not pass through the browser in this flow, so the app has to compare the nonce.",
          request
        );
      }
      return;
    }
    const { claims, header: header2 } = token;
    if (!nonce) {
      report.add(
        "problem",
        "oidc-nonce",
        "The login request has no nonce",
        "nonce is required when the ID token is sent through the browser. Without it a stolen token can be replayed.",
        request,
        callback
      );
    } else if (claims.nonce === nonce) {
      report.add(
        "ok",
        "oidc-nonce",
        "Nonce matches",
        "The ID token carries the nonce that was sent.",
        request,
        callback
      );
    } else {
      report.add(
        "problem",
        "oidc-nonce",
        claims.nonce === void 0 ? "The ID token has no nonce" : "Nonce does not match",
        "The ID token does not belong to this login request. The app must refuse it.",
        request,
        callback
      );
    }
    const clientId = param(request, "client_id") ?? "";
    const audiences = (Array.isArray(claims.aud) ? claims.aud : [claims.aud]).map(
      String
    );
    if (audiences.includes(clientId)) {
      report.add(
        "ok",
        "oidc-audience",
        "The ID token is for this client",
        `aud contains ${url(clientId)}.`,
        callback
      );
    } else {
      report.add(
        "problem",
        "oidc-audience",
        "The ID token is for a different client",
        `aud is ${audiences.map(url).join(", ")}, but the request came from client ${url(clientId)}.`,
        request,
        callback
      );
    }
    const issuer = param(callback, "iss");
    if (issuer !== void 0 && claims.iss !== issuer) {
      report.add(
        "problem",
        "oidc-issuer",
        "Two different issuers",
        `The callback says ${url(issuer)}, the ID token says ${url(String(claims.iss))}.`,
        callback
      );
    }
    if (header2.alg === "none") {
      report.add(
        "problem",
        "oidc-unsigned",
        "The ID token is not signed",
        "Its algorithm is none. The app must refuse it when it comes through the browser.",
        callback
      );
    }
    const { now } = receiverClock(callback);
    if (now === null) return;
    const expires = numberClaim(claims, "exp");
    const issued = numberClaim(claims, "iat");
    if (expires === void 0) {
      report.add(
        "problem",
        "oidc-lifetime",
        "The ID token has no expiry",
        "The exp claim is required.",
        callback
      );
    } else if (now >= expires) {
      report.add(
        "problem",
        "oidc-lifetime",
        "The ID token had expired",
        `It expired at ${stamp(expires)}, ${duration(now - expires)} before the app received it. Check the clocks of both servers.`,
        callback
      );
    } else if (issued !== void 0 && issued - now > SKEW_LIMIT) {
      report.add(
        "warning",
        "oidc-lifetime",
        "The ID token comes from the future",
        `The provider stamped it ${duration(issued - now)} later than the app's clock when it arrived. Synchronise both servers with NTP.`,
        callback
      );
    } else {
      report.add(
        "ok",
        "oidc-lifetime",
        "The ID token was valid when it arrived",
        `${duration(expires - now)} were left.`,
        callback
      );
    }
  }
  async function checkPkce(request, token, report) {
    const challenge = param(request, "code_challenge");
    const method = param(request, "code_challenge_method") ?? "plain";
    const verifier = token && param(token, "code_verifier");
    if (!challenge) {
      report.add(
        "warning",
        "oidc-pkce",
        "The login does not use PKCE",
        "The request has no code_challenge. PKCE is required for browser and mobile apps and recommended for all others.",
        request
      );
      return;
    }
    if (token && !verifier) {
      report.add(
        "problem",
        "oidc-pkce",
        "The token request lacks the PKCE verifier",
        "The login request sent a code_challenge, so the provider will refuse the token request without code_verifier.",
        request,
        token
      );
      return;
    }
    if (token && verifier) {
      const expected2 = method === "S256" ? toBase64Url(await sha256(new TextEncoder().encode(verifier))) : verifier;
      if (expected2 !== challenge) {
        report.add(
          "problem",
          "oidc-pkce",
          "The PKCE verifier does not fit the challenge",
          "code_verifier does not produce the code_challenge that was sent. Two logins may have overwritten each other's stored verifier, or it was hashed or encoded wrongly.",
          request,
          token
        );
        return;
      }
    }
    if (method !== "S256") {
      report.add(
        "warning",
        "oidc-pkce",
        "PKCE is used without hashing",
        "code_challenge_method is plain or missing, so the verifier itself is visible in the login request. Use S256.",
        request
      );
      return;
    }
    report.add(
      "ok",
      "oidc-pkce",
      "PKCE is used",
      token ? "The verifier in the token request fits the challenge." : "The challenge uses S256. The token request is made by the server, so the verifier is not visible here.",
      ...token ? [request, token] : [request]
    );
  }
  function checkTokenRedirect(request, token, report, url) {
    const asked = param(request, "redirect_uri");
    const sent = param(token, "redirect_uri");
    if (asked === void 0 || sent === asked) return;
    report.add(
      "problem",
      "oidc-token-redirect-uri",
      "The token request names a different redirect_uri",
      `The login request used ${url(asked)}, the token request ${sent === void 0 ? "none" : url(sent)}. They must be identical.`,
      request,
      token
    );
  }
  function checkToken(token, paired, report) {
    if (param(token, "client_secret") !== void 0) {
      report.add(
        "problem",
        "oidc-secret-in-browser",
        "The client secret is in the browser",
        "The page sends client_secret itself, so every visitor can read it. Use PKCE without a secret, or make the token request on the server. Replace the secret.",
        token
      );
    }
    const status = token.event.status;
    if (status !== void 0 && status >= 400) {
      report.add(
        "problem",
        "oidc-token-failed",
        `The token request failed with HTTP ${status}`,
        `The usual reasons are a code that was already used or has expired, a wrong verifier, or a different redirect_uri.${paired ? "" : " No matching callback is in this trace."}`,
        token
      );
    } else if (token.event.error !== void 0) {
      report.add(
        "problem",
        "oidc-token-failed",
        "The browser could not complete the token request",
        "The request was blocked or the connection failed. If the address is right, the provider may not allow this origin (CORS).",
        token
      );
    }
  }

  // src/viewer/session.ts
  async function createSession(trace, expectedCertificates = []) {
    const steps2 = await decodeTrace(trace);
    if (trace.masked) {
      return {
        original: trace,
        masked: trace,
        findings: trace.findings ?? [],
        steps: steps2,
        maskedSteps: steps2
      };
    }
    const masker = new Masker();
    const findings = await runChecks(steps2, { masker, expectedCertificates });
    const masked = await maskTrace(trace, findings, masker);
    return {
      original: trace,
      masked,
      findings,
      steps: steps2,
      maskedSteps: await decodeTrace(masked)
    };
  }

  // src/viewer/viewer.ts
  var $ = (id) => document.getElementById(id);
  var current = null;
  var good = null;
  var selected = null;
  var expected = [];
  var expectedText = "";
  var showPages = true;
  var showEqual = false;
  var live = false;
  var pickFor = "current";
  function message2(text2) {
    $("message").textContent = text2;
    $("message").hidden = text2 === null;
  }
  function run(action) {
    message2(null);
    Promise.resolve().then(action).catch(
      (error) => message2(error instanceof Error ? error.message : String(error))
    );
  }
  async function show(trace, options = {}) {
    current = await createSession(trace, expected);
    if (!options.keep) {
      selected = null;
      good = null;
      $("secrets").checked = false;
    }
    if (!current.steps.some((_, index) => index === selected)) {
      const wrong = current.findings.find(
        (f) => f.severity === "problem" && f.events.length > 0
      );
      const seq = wrong?.events.at(-1);
      const index = current.steps.findIndex(
        (s) => s.event.seq === seq && s.kind !== "page"
      );
      selected = index >= 0 ? index : Math.max(
        0,
        current.steps.findIndex((s) => s.kind !== "page")
      );
    }
    render();
  }
  async function openFile(file, target) {
    const trace = await openTrace(await file.text());
    if (target === "good" && current) {
      good = await createSession(trace);
      render();
    } else {
      live = false;
      await show(trace);
    }
  }
  async function openSample(compare) {
    live = false;
    await show(parseTrace(SAMPLE_BAD));
    if (!compare) return;
    good = await createSession(parseTrace(SAMPLE_GOOD));
    render();
  }
  function pick(target) {
    pickFor = target;
    const input = $("file");
    input.value = "";
    input.click();
  }
  function steps(session) {
    return $("secrets").checked ? session.steps : session.maskedSteps;
  }
  function render() {
    const masked = current?.original.masked ?? false;
    $("name").textContent = current ? `${current.masked.name}${current.original.startedAt === null ? "" : `, ${stamp(current.original.startedAt)}`}${masked ? " (masked file)" : ""}` : "";
    $("secrets-label").hidden = !current || masked;
    $("compare").hidden = !current;
    $("export").hidden = !current;
    const main = $("main");
    const focus = document.activeElement?.id;
    if (!current) main.replaceChildren(startView());
    else if (good) main.replaceChildren(compareView(good, current));
    else main.replaceChildren(findingsView(current), stepsView(current));
    if (focus) document.getElementById(focus)?.focus({ preventScroll: true });
  }
  function startView() {
    const inExtension = typeof chrome !== "undefined" && chrome.storage?.session !== void 0;
    return h(
      "section",
      { class: "panel start" },
      h("h2", {}, inExtension ? "No trace yet" : "Open a login trace"),
      h(
        "p",
        {},
        inExtension ? "Go to the sign-in page, open ssotrail from the toolbar and press Record this tab. Or open a trace someone sent you." : "Open a file exported by ssotrail or SAML-tracer, or drop it on this page. It is read here and goes nowhere: this page cannot make network requests."
      ),
      h(
        "div",
        {},
        h(
          "button",
          { type: "button", class: "primary", onclick: () => pick("current") },
          "Open a trace file"
        ),
        h(
          "button",
          {
            type: "button",
            id: "sample",
            onclick: () => run(() => openSample(false))
          },
          "Try a sample: failed SAML login"
        ),
        h(
          "button",
          {
            type: "button",
            id: "sample-compare",
            onclick: () => run(() => openSample(true))
          },
          "Compare two samples"
        )
      )
    );
  }
  var LEVELS = {
    problem: "Problem",
    warning: "Warning",
    info: "Note",
    ok: "Passed"
  };
  function count(findings, severity, word) {
    const n = findings.filter((f) => f.severity === severity).length;
    return `${n} ${word}${n === 1 ? "" : "s"}`;
  }
  function findingItem(finding, session) {
    return h(
      "li",
      { class: "finding" },
      h("span", { class: `level ${finding.severity}` }, LEVELS[finding.severity]),
      h("h3", {}, finding.title),
      session !== null && h(
        "span",
        { class: "refs" },
        ...finding.events.map(
          (seq) => h(
            "button",
            {
              type: "button",
              "aria-label": `Show step ${seq}`,
              onclick: () => {
                const matches = session.steps.flatMap(
                  (s, i) => s.event.seq === seq ? [i] : []
                );
                select(matches.at(-1) ?? 0);
                document.querySelector(".detail")?.scrollIntoView({ block: "nearest" });
              }
            },
            `#${seq}`
          )
        )
      ),
      h("p", {}, maskedText(finding.detail))
    );
  }
  function findingsView(session) {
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
          problems ? "This login has problems" : warnings ? "No clear problem, but check the warnings" : "No problems found"
        ),
        h(
          "p",
          {},
          `${count(findings, "problem", "problem")}, ${count(findings, "warning", "warning")}, ${passed.length} passed`
        )
      ),
      original.truncated && h(
        "p",
        { class: "level warning" },
        "The recording reached its size limit. Later requests are missing."
      ),
      h("ul", { class: "findings" }, ...open.map((f) => findingItem(f, session))),
      passed.length > 0 && h(
        "details",
        {},
        h("summary", {}, `Show the ${passed.length} checks that passed`),
        h(
          "ul",
          { class: "findings" },
          ...passed.map((f) => findingItem(f, session))
        )
      ),
      !original.masked && certificateForm(session)
    );
  }
  function certificateForm(session) {
    if (!session.steps.some((s) => s.kind === "saml-response")) return null;
    const input = h("textarea", {
      id: "certificate",
      spellcheck: "false",
      "aria-label": "Expected certificate as PEM or metadata XML"
    });
    input.value = expectedText;
    const check = () => run(async () => {
      expected = input.value.trim() === "" ? [] : await parseCertificates(input.value);
      expectedText = input.value;
      await show(session.original, { keep: true });
    });
    const file = h("input", {
      type: "file",
      id: "certificate-file",
      hidden: true,
      onchange: () => run(async () => {
        const chosen = file.files?.[0];
        if (!chosen) return;
        input.value = await chosen.text();
        check();
      })
    });
    return h(
      "details",
      { open: expected.length > 0 },
      h("summary", {}, "Compare with the certificate your app trusts"),
      h(
        "p",
        { class: "note" },
        "Paste or load the certificate as PEM, or the identity provider metadata that is loaded in the app. Signatures are then checked against it, and not only against the certificate in the message."
      ),
      input,
      h(
        "button",
        {
          type: "button",
          id: "certificate-check",
          onclick: check
        },
        "Check certificate"
      ),
      " ",
      h(
        "button",
        { type: "button", id: "certificate-load", onclick: () => file.click() },
        "Load a file"
      ),
      file
    );
  }
  function protocol(step) {
    if (step.kind === "page") return "page";
    return step.kind.startsWith("saml") ? "saml" : "oidc";
  }
  function select(index) {
    selected = index;
    render();
  }
  function elapsed(step, first) {
    if (step.event.t === null || first === null) return "";
    return `+${((step.event.t - first) / 1e3).toFixed(1)} s`;
  }
  function outcome(step) {
    const { status, error } = step.event;
    if (step.handedOver) return h("span", { class: "code" }, "app");
    if (status === void 0)
      return h(
        "span",
        { class: error ? "code bad" : "code" },
        error ? "failed" : ""
      );
    return h(
      "span",
      { class: status >= 400 ? "code bad" : "code" },
      String(status)
    );
  }
  function stepsView(session) {
    const all = steps(session);
    const first = all[0]?.event.t ?? null;
    const items = all.map((step2, index) => {
      if (step2.kind === "page" && !showPages) return null;
      const kind = protocol(step2);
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
            onclick: () => select(index)
          },
          h("span", { class: `dot ${kind}` }),
          h(
            "span",
            { class: "title" },
            kind !== "page" && h(
              "span",
              { class: `protocol ${kind}` },
              kind === "saml" ? "SAML" : "OIDC"
            ),
            step2.title
          ),
          h("span", { class: "when" }, elapsed(step2, first)),
          h(
            "span",
            { class: "target" },
            `#${step2.event.seq} ${step2.event.method} ${step2.target}`
          ),
          outcome(step2)
        )
      );
    });
    const pages = h("input", {
      type: "checkbox",
      id: "pages",
      checked: showPages,
      onchange: () => {
        showPages = pages.checked;
        render();
      }
    });
    const step = selected === null ? void 0 : all[selected];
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
          h("label", { class: "check note" }, pages, "Page loads")
        ),
        h("ol", { class: "timeline" }, ...items)
      ),
      step ? detailView(step) : null
    );
  }
  function table(rows) {
    return h(
      "table",
      {},
      h(
        "tbody",
        {},
        ...rows.map(
          ([name, value]) => h(
            "tr",
            {},
            h("th", { scope: "row" }, name),
            h("td", {}, maskedText(value))
          )
        )
      )
    );
  }
  function detailView(step) {
    const facts = stepFacts(step).map((f) => [
      f.label,
      f.value
    ]);
    const { event } = step;
    if (event.t !== null) facts.push(["Sent", stamp(event.t)]);
    if (event.redirect) facts.push(["Redirects to", event.redirect]);
    const decoded = step.saml ? formatXml(step.saml.root) : step.idToken ? JSON.stringify(step.idToken, null, 2) : void 0;
    return h(
      "section",
      { class: "panel detail", "aria-label": "Step detail" },
      h("h2", {}, `#${event.seq} ${step.title}`),
      h("p", { class: "address" }, `${event.method} `, maskedText(event.url)),
      step.error !== void 0 && h(
        "p",
        { class: "level problem" },
        `Could not read the message: ${step.error}`
      ),
      h("section", {}, h("h3", {}, "Facts"), table(facts)),
      step.params.length > 0 && h(
        "section",
        {},
        h("h3", {}, "Parameters"),
        table(
          step.params.map((p) => [
            `${p.name} (${p.place})`,
            p.value || "(empty)"
          ])
        )
      ),
      event.otherFields.length > 0 && h(
        "section",
        {},
        h("h3", {}, "Other form fields"),
        h(
          "p",
          { class: "note" },
          `${event.otherFields.join(", ")}. Their values were not recorded.`
        )
      ),
      decoded !== void 0 && h(
        "section",
        {},
        h("h3", {}, step.saml ? "Decoded message" : "Decoded ID token"),
        h("pre", { tabindex: "0" }, maskedText(decoded))
      )
    );
  }
  function cell(value) {
    return value === void 0 ? h("td", { class: "absent" }, "not present") : h("td", {}, maskedText(value));
  }
  function compareStep(row) {
    const step = row.good ?? row.bad;
    if (!step || row.same && !showEqual) return null;
    const heading = h("h3", {}, step.title);
    if (!row.good || !row.bad) {
      return h(
        "section",
        { class: "steprow" },
        heading,
        h(
          "p",
          { class: "level warning" },
          row.good ? "Only in the good trace. This login did not get here." : "Only in this trace."
        )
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
            h("th", { scope: "col" }, "This trace")
          )
        ),
        h(
          "tbody",
          {},
          ...rows.map(
            (f) => h(
              "tr",
              { class: f.same ? "" : "different" },
              h("th", { scope: "row" }, f.label),
              cell(f.good),
              cell(f.bad)
            )
          )
        )
      )
    );
  }
  function compareView(goodSession, badSession) {
    const result = compareTraces(
      { steps: steps(goodSession), findings: goodSession.findings },
      { steps: steps(badSession), findings: badSession.findings }
    );
    const changed = result.steps.filter((s) => !s.same).length;
    const equal = h("input", {
      type: "checkbox",
      id: "equal",
      checked: showEqual,
      onchange: () => {
        showEqual = equal.checked;
        render();
      }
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
          changed === 0 ? "No differences that matter" : `${changed} of ${result.steps.length} steps differ`
        ),
        h(
          "p",
          {},
          `Good trace: ${goodSession.masked.name}. IDs, times and tokens change in every login and are not counted.`
        )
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
            }
          },
          "Swap"
        ),
        h(
          "button",
          {
            type: "button",
            id: "close-compare",
            onclick: () => {
              good = null;
              render();
            }
          },
          "Close comparison"
        )
      ),
      ...result.steps.map(compareStep),
      result.newFindings.length > 0 && h(
        "section",
        { class: "steprow" },
        h("h3", {}, "Findings only in this trace"),
        h(
          "ul",
          { class: "findings" },
          ...result.newFindings.map((f) => findingItem(f, null))
        )
      )
    );
  }
  function updateExport() {
    $("export-go").textContent = $("unmasked").checked ? "Save file with secrets" : "Save masked file";
  }
  function saveExport() {
    if (!current) return;
    const unmasked = $("unmasked").checked && !current.original.masked;
    const trace = unmasked ? current.original : current.masked;
    const time = new Date(trace.startedAt ?? Date.now()).toISOString().slice(0, 19).replace(/[:T]/g, "-");
    const url = URL.createObjectURL(
      new Blob([`${JSON.stringify(trace, null, 2)}
`], {
        type: "application/json"
      })
    );
    h("a", {
      href: url,
      download: `ssotrail-${time}${unmasked ? "-UNMASKED" : ""}.json`
    }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1e4);
    $("export-dialog").close();
  }
  $("open").addEventListener("click", () => pick("current"));
  $("compare").addEventListener("click", () => pick("good"));
  $("file").addEventListener("change", () => {
    const file = $("file").files?.[0];
    if (file) run(() => openFile(file, pickFor));
  });
  $("secrets").addEventListener("change", render);
  $("export").addEventListener("click", () => {
    $("unmasked").checked = false;
    $("unmasked-label").hidden = current?.original.masked ?? false;
    updateExport();
    $("export-dialog").showModal();
  });
  $("unmasked").addEventListener("change", updateExport);
  $("export-cancel").addEventListener(
    "click",
    () => $("export-dialog").close()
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
  async function followRecorder() {
    const stored = await chrome.storage.session.get(TRACE_KEY);
    const trace = stored[TRACE_KEY];
    live = true;
    chrome.storage.session.onChanged.addListener((changes) => {
      const next = changes[TRACE_KEY]?.newValue;
      if (!next || !live) return;
      run(() => show(next, { keep: next.id === current?.original.id }));
    });
    if (trace) await show(trace);
  }
  render();
  if (typeof chrome !== "undefined" && chrome.storage?.session)
    run(followRecorder);
})();
