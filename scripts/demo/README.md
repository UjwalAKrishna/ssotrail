# Demo media

`npm run demo` regenerates `assets/demo.mp4`, `assets/demo.gif`, `assets/og-preview.png` and their copies in `website/`.
It needs `ffmpeg` on PATH and Chromium from `npx playwright install chromium`.

`record.ts` drives the built extension through a failed SAML login against the fake providers in `test/support`. Each
frame is a screenshot with a fixed duration. The popup is drawn into the page from a screenshot of the real popup, because
browsers do not include it in page screenshots. The cursor and the captions are drawn by the script.

`npm run samples` regenerates the traces in `examples/`.
