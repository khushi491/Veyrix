import { PORT } from "./origin";

// Production demo build only. NEXT_PUBLIC_* is inlined by `next build`, so the
// web server command builds and then starts. VEYRIX_KIT_SCAN_URL=off keeps
// /kit on demo/kit-scan.json. VEYRIX_DEV_MODE is stripped and never set.
// The screenshot config imports this same environment.
export function serverEnv(): Record<string, string> {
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
