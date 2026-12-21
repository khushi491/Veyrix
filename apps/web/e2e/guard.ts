import { expect, test as base } from "@playwright/test";
import { ORIGIN } from "./origin";

type Watch = {
  consoleErrors: string[];
  failedRequests: string[];
  externalRequests: string[];
};

type GuardOptions = {
  // Pathnames whose HTTP error responses are the behavior under test.
  // An unknown scenario id is a 404. Other tests leave this empty.
  allowFailedPaths: RegExp[];
};

function isDemoOrigin(url: string) {
  try {
    const parsed = new URL(url);
    return (
      parsed.origin === ORIGIN ||
      (parsed.hostname === "localhost" && parsed.port === new URL(ORIGIN).port)
    );
  } catch {
    return false;
  }
}

export const test = base.extend<GuardOptions & { watch: Watch }>({
  allowFailedPaths: [[], { option: true }],
  watch: [
    async ({ page, allowFailedPaths }, use) => {
      const watch: Watch = {
        consoleErrors: [],
        failedRequests: [],
        externalRequests: [],
      };
      const failedPathAllowed = (pathname: string) =>
        allowFailedPaths.some((pattern) => pattern.test(pathname));
      page.on("console", (message) => {
        if (message.type() !== "error") return;
        const text = message.text();
        if (
          allowFailedPaths.length > 0 &&
          /Failed to load resource: the server responded with a status of 404/.test(text)
        ) {
          return;
        }
        watch.consoleErrors.push(text);
      });
      page.on("pageerror", (error) => {
        watch.consoleErrors.push(error.message);
      });
      page.on("response", (response) => {
        if (!isDemoOrigin(response.url()) || response.status() < 400) return;
        const path = new URL(response.url()).pathname;
        if (failedPathAllowed(path)) return;
        watch.failedRequests.push(`${response.status()} ${path}`);
      });
      page.on("requestfailed", (request) => {
        const failure = request.failure()?.errorText ?? "failed";
        if (failure === "net::ERR_ABORTED") return;
        if (!isDemoOrigin(request.url())) {
          watch.externalRequests.push(`FAILED ${request.method()} ${request.url()} (${failure})`);
          return;
        }
        watch.failedRequests.push(`${failure} ${new URL(request.url()).pathname}`);
      });
      page.on("request", (request) => {
        if (isDemoOrigin(request.url())) return;
        if (request.url().startsWith("data:") || request.url().startsWith("blob:")) return;
        watch.externalRequests.push(`${request.method()} ${request.url()}`);
      });
      await use(watch);
      expect(watch.consoleErrors, "console errors").toEqual([]);
      expect(watch.failedRequests, "failed same-origin requests").toEqual([]);
      expect(watch.externalRequests, "requests left the demo origin").toEqual([]);
    },
    { auto: true },
  ],
});

export { expect };
