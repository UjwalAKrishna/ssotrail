import { type ChildProcess, spawn } from "node:child_process";
import path from "node:path";

const PORT = 18510;
const ELEMENT = "element-6066-11e4-a52e-4f735466cecf";

/** The few WebDriver commands the Firefox test needs. Playwright cannot load Firefox extensions. */
export class Firefox {
  readonly #driver: ChildProcess;
  readonly #session: string;

  private constructor(driver: ChildProcess, session: string) {
    this.#driver = driver;
    this.#session = session;
  }

  static async launch(prefs: Record<string, string>): Promise<Firefox> {
    const command = process.env.GECKOWEBDRIVER
      ? path.join(process.env.GECKOWEBDRIVER, "geckodriver")
      : "geckodriver";
    const args = [
      ...["--port", String(PORT), "--marionette-port", String(PORT + 1)],
      ...["--websocket-port", String(PORT + 2)],
      // Extension pages can only be opened with browser privileges.
      "--allow-system-access",
    ];
    const driver = spawn(command, args, {
      stdio: ["ignore", "ignore", "inherit"],
    });
    const failed = new Promise<never>((_, reject) =>
      driver.once("error", reject),
    );
    try {
      await Promise.race([failed, waitUntilReady()]);
      const binary = process.env.FIREFOX_BINARY;
      const options = {
        args: ["-headless"],
        prefs,
        ...(binary ? { binary } : {}),
      };
      const created = (await call("POST", "/session", {
        capabilities: { alwaysMatch: { "moz:firefoxOptions": options } },
      })) as { sessionId: string };
      return new Firefox(driver, created.sessionId);
    } catch (error) {
      driver.kill();
      throw error;
    }
  }

  #send(method: string, command: string, body?: object): Promise<unknown> {
    return call(method, `/session/${this.#session}${command}`, body);
  }

  async installAddon(file: string): Promise<void> {
    await this.#send("POST", "/moz/addon/install", {
      path: file,
      temporary: true,
    });
  }

  async goto(url: string): Promise<void> {
    await this.#send("POST", "/url", { url });
  }

  /** Loads an extension page in the current tab. */
  async openExtensionPage(url: string): Promise<void> {
    await this.#send("POST", "/moz/context", { context: "chrome" });
    await this.#send("POST", "/execute/sync", {
      script: `gBrowser.selectedBrowser.loadURI(Services.io.newURI(arguments[0]), {
        triggeringPrincipal: Services.scriptSecurityManager.getSystemPrincipal(),
      });`,
      args: [url],
    });
    await this.#send("POST", "/moz/context", { context: "content" });
  }

  async url(): Promise<string> {
    return String(await this.#send("GET", "/url"));
  }

  async #find(selector: string): Promise<string> {
    const found = (await this.#send("POST", "/element", {
      using: "css selector",
      value: selector,
    })) as Record<string, string>;
    return `/element/${found[ELEMENT]}`;
  }

  async click(selector: string): Promise<void> {
    await this.#send("POST", `${await this.#find(selector)}/click`, {});
  }

  /** Visible text of an element, or an empty string while it does not exist. */
  async text(selector: string): Promise<string> {
    try {
      return String(
        await this.#send("GET", `${await this.#find(selector)}/text`),
      );
    } catch (error) {
      if (String(error).includes("no such element")) return "";
      throw error;
    }
  }

  /** Opens a tab and makes it the current one. */
  async newTab(): Promise<void> {
    const { handle } = (await this.#send("POST", "/window/new", {
      type: "tab",
    })) as {
      handle: string;
    };
    await this.#send("POST", "/window", { handle });
  }

  async close(): Promise<void> {
    await this.#send("DELETE", "").catch(() => undefined);
    this.#driver.kill();
  }
}

async function call(
  method: string,
  command: string,
  body?: object,
): Promise<unknown> {
  const response = await fetch(`http://127.0.0.1:${PORT}${command}`, {
    method,
    headers: { "content-type": "application/json" },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  const { value } = (await response.json()) as { value: unknown };
  if (!response.ok) {
    throw new Error(
      `WebDriver ${method} ${command}: ${JSON.stringify(value).slice(0, 600)}`,
    );
  }
  return value;
}

async function waitUntilReady(): Promise<void> {
  for (let i = 0; i < 100; i++) {
    try {
      await call("GET", "/status");
      return;
    } catch {
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
  throw new Error("geckodriver did not start");
}
