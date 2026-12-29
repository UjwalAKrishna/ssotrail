// Builds dist/chrome, dist/firefox and dist/ssotrail-viewer.html. With --zip, also writes
// release/. With --site, also updates the copy of the viewer in website/viewer/.
import { createHash } from "node:crypto";
import { cp, mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { zip } from "./zip.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const at = (...parts) => path.join(root, ...parts);
const { version, description } = JSON.parse(
  await readFile(at("package.json"), "utf8"),
);

const EXTENSION_CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

function manifest(browser) {
  const icons = Object.fromEntries(
    [16, 32, 48, 128].map((s) => [s, `icons/icon-${s}.png`]),
  );
  return {
    manifest_version: 3,
    name: "ssotrail: SAML and OIDC login recorder",
    short_name: "ssotrail",
    version,
    description,
    homepage_url: "https://github.com/UjwalAKrishna/ssotrail",
    icons,
    action: {
      default_title: "ssotrail",
      default_popup: "popup.html",
      default_icon: icons,
    },
    permissions: ["storage", "webNavigation", "webRequest"],
    host_permissions: ["http://*/*", "https://*/*"],
    content_security_policy: { extension_pages: EXTENSION_CSP },
    ...(browser === "chrome"
      ? {
          minimum_chrome_version: "120",
          background: { service_worker: "background.js" },
        }
      : {
          background: { scripts: ["background.js"] },
          browser_specific_settings: {
            gecko: {
              id: "ssotrail@ujwalakrishna.github.io",
              strict_min_version: "140.0",
              data_collection_permissions: { required: ["none"] },
            },
          },
        }),
  };
}

async function bundle(entry) {
  const result = await build({
    absWorkingDir: root,
    entryPoints: [entry],
    bundle: true,
    write: false,
    format: "iife",
    target: ["chrome120", "firefox140"],
    // Readable output: store reviewers and users can read what they install.
    minify: false,
    charset: "utf8",
    legalComments: "none",
  });
  return result.outputFiles[0].text;
}

const sha256 = (text) =>
  `'sha256-${createHash("sha256").update(text).digest("base64")}'`;

/** One HTML file with inline script and style. Its policy allows exactly those two and no network. */
function standalone(html, script, style) {
  if (/<\/script/i.test(script) || /<\/style/i.test(style))
    throw new Error("Cannot inline");
  const csp = `default-src 'none'; script-src ${sha256(script)}; style-src ${sha256(style)}; base-uri 'none'; form-action 'none'`;
  const swap = (text, from, to) => {
    if (!text.includes(from))
      throw new Error(`viewer.html must contain ${from}`);
    return text.replace(from, () => to);
  };
  let out = swap(
    html,
    '<meta charset="utf-8">',
    `<meta charset="utf-8">\n    <meta http-equiv="Content-Security-Policy" content="${csp}">`,
  );
  out = swap(
    out,
    '<link rel="stylesheet" href="viewer.css">',
    `<style>${style}</style>`,
  );
  out = swap(out, '    <script src="viewer.js" defer></script>\n', "");
  return swap(out, "</body>", `<script>${script}</script>\n  </body>`);
}

async function listFiles(dir, prefix = "") {
  const files = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const name = prefix + entry.name;
    if (entry.isDirectory())
      files.push(...(await listFiles(path.join(dir, entry.name), `${name}/`)));
    else files.push({ name, data: await readFile(path.join(dir, entry.name)) });
  }
  return files.sort((a, b) => (a.name < b.name ? -1 : 1));
}

await rm(at("dist"), { recursive: true, force: true });
const read = async (file) =>
  (await readFile(at(file), "utf8")).replaceAll("\r\n", "\n");
const pages = {
  "background.js": await bundle("src/extension/background.ts"),
  "popup.js": await bundle("src/extension/popup.ts"),
  "popup.html": await read("src/extension/popup.html"),
  "popup.css": await read("src/extension/popup.css"),
  "viewer.js": await bundle("src/viewer/viewer.ts"),
  "viewer.html": await read("src/viewer/viewer.html"),
  "viewer.css": await read("src/viewer/viewer.css"),
};
for (const browser of ["chrome", "firefox"]) {
  const out = at("dist", browser);
  await mkdir(path.join(out, "icons"), { recursive: true });
  for (const [name, text] of Object.entries(pages))
    await writeFile(path.join(out, name), text);
  await writeFile(
    path.join(out, "manifest.json"),
    `${JSON.stringify(manifest(browser), null, 2)}\n`,
  );
  for (const size of [16, 32, 48, 128]) {
    await cp(
      at("src/icons", `icon-${size}.png`),
      path.join(out, "icons", `icon-${size}.png`),
    );
  }
  await cp(at("LICENSE"), path.join(out, "LICENSE"));
}
const viewer = standalone(
  pages["viewer.html"],
  pages["viewer.js"],
  pages["viewer.css"],
);
await writeFile(at("dist/ssotrail-viewer.html"), viewer);

if (process.argv.includes("--site")) {
  // Files on the site are cached for 30 days, so their address changes with their content.
  const tag = (name) =>
    createHash("sha256").update(pages[name]).digest("hex").slice(0, 8);
  const html = pages["viewer.html"]
    .replace("viewer.css", () => `viewer.css?v=${tag("viewer.css")}`)
    .replace("viewer.js", () => `viewer.js?v=${tag("viewer.js")}`)
    .replace(
      "<title>",
      '<link rel="icon" href="../favicon.svg?v=1" type="image/svg+xml">\n    <title>',
    );
  await mkdir(at("website/viewer"), { recursive: true });
  await writeFile(at("website/viewer/index.html"), html);
  await writeFile(at("website/viewer/viewer.css"), pages["viewer.css"]);
  await writeFile(at("website/viewer/viewer.js"), pages["viewer.js"]);
}

if (process.argv.includes("--zip")) {
  await rm(at("release"), { recursive: true, force: true });
  await mkdir(at("release"));
  const outputs = { "ssotrail-viewer.html": Buffer.from(viewer) };
  for (const browser of ["chrome", "firefox"]) {
    outputs[`ssotrail-${browser}-${version}.zip`] = zip(
      await listFiles(at("dist", browser)),
    );
  }
  const sums = Object.entries(outputs).map(
    ([name, data]) =>
      `${createHash("sha256").update(data).digest("hex")}  ${name}\n`,
  );
  outputs.SHA256SUMS = Buffer.from(sums.join(""));
  for (const [name, data] of Object.entries(outputs))
    await writeFile(at("release", name), data);
}
