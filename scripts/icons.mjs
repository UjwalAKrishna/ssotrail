// Renders src/icons/icon.svg to the PNG sizes browsers ask for. Run by hand after changing the SVG.
import { readFile, writeFile } from "node:fs/promises";
import { chromium } from "playwright";

const dir = new URL("../src/icons/", import.meta.url);
const svg = await readFile(new URL("icon.svg", dir), "utf8");
const browser = await chromium.launch();
for (const size of [16, 32, 48, 128]) {
  const page = await browser.newPage({
    viewport: { width: size, height: size },
  });
  await page.setContent(
    `<style>body{margin:0}svg{display:block}</style>${svg}`,
  );
  const image = await page.screenshot({ omitBackground: true });
  await writeFile(new URL(`icon-${size}.png`, dir), image);
}
await browser.close();
