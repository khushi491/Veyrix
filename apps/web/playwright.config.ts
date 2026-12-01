import { defineConfig, devices } from "@playwright/test";
import { ORIGIN, PORT } from "./e2e/origin";

// Production demo build only. NEXT_PUBLIC_* is inlined by `next build`, so the
// web server command builds and then starts. VEYRIX_KIT_SCAN_URL=off keeps
// /kit on demo/kit-scan.json. VEYRIX_DEV_MODE is stripped and never set.
function serverEnv(): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (typeof value === "string") env[key] = value;
  }
  delete env.VEYRIX_DEV_MODE;
  delete env.VERCEL;
  delete env.VEYRIX_REFRESH_KIT_SCAN;
  env.NEXT_PUBLIC_VEYRIX_DEMO = "true";
  env.VEYRIX_KIT_SCAN_URL = "off";
  env.NEXT_TELEMETRY_DISABLED = "1";
  env.PORT = String(PORT);
  return env;
}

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
