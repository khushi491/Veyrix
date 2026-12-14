import { defineConfig, devices } from "@playwright/test";
import { serverEnv } from "./e2e/demo-server";
import { ORIGIN } from "./e2e/origin";

// Production demo build only. serverEnv() is shared with the screenshot config.

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  workers: 1,
  timeout: 60_000,
  expect: { timeout: 15_000 },
  outputDir: "test-results",
  reporter: [
    ["list"],
    ["html", { open: "never", outputFolder: "playwright-report" }],
  ],
  use: {
    baseURL: ORIGIN,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    ...devices["Desktop Chrome"],
  },
  webServer: {
    command: "npm run build && npm run start",
    url: ORIGIN,
    reuseExistingServer: !process.env.CI,
    timeout: 300_000,
    env: serverEnv(),
  },
});
