import { defineConfig, devices } from "@playwright/test";
import { serverEnv } from "./e2e/demo-server";
import { ORIGIN } from "./e2e/origin";

// Same static demo server as playwright.config.ts. Viewport is fixed so
// docs/images/*.png stay comparable. Height is a little over 900 so the
// findings count and the blocked attempt in the first table row both fit.
// deviceScaleFactor 2 keeps the README images sharp at the 880px display
// width. /kit stays on the committed fallback because serverEnv sets
// VEYRIX_KIT_SCAN_URL=off.
export const SCREENSHOT_VIEWPORT = { width: 1440, height: 1120 } as const;
export const SCREENSHOT_DEVICE_SCALE = 2;

export default defineConfig({
  testDir: "./screenshots",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 60_000,
  expect: { timeout: 15_000 },
  reporter: [["list"]],
  use: {
    ...devices["Desktop Chrome"],
    baseURL: ORIGIN,
    viewport: SCREENSHOT_VIEWPORT,
    deviceScaleFactor: SCREENSHOT_DEVICE_SCALE,
    locale: "en-US",
    timezoneId: "UTC",
    colorScheme: "dark",
    reducedMotion: "reduce",
    trace: "off",
    video: "off",
    screenshot: "off",
  },
  webServer: {
    command: "npm run build && npm run start",
    url: ORIGIN,
    // Always rebuild. The snapshot is inlined at build time, and a reused
    // server would keep the previous catalog in the pictures.
    reuseExistingServer: false,
    timeout: 300_000,
    env: serverEnv(),
  },
});
