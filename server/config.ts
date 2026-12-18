import fs from "node:fs";
import path from "node:path";

export type SandboxMode = "local" | "e2b" | "docker";

export interface AppSettings {
  apiKey: string;
  scoutModel: string;
  reasoningModel: string;
  sandboxMode: SandboxMode;
  e2bApiKey: string;
  e2bTemplate: string;
  e2bTimeoutSeconds: number;
  maxRetries: number;
  maxFileWindowLines: number;
  maxAuditFiles: number;
  maxHotspotsPerAudit: number;
  maxSessionTokens: number;
  maxConcurrentAudits: number;
  flakinessRepeatCount: number;
  sandboxTimeoutSeconds: number;
  sandboxBootstrapTimeoutSeconds: number;
  allowLocalSandboxFallback: boolean;
  workspaceRoot: string;
  projectRoot: string;
  apiHost: string;
  apiPort: number;
}

export interface SandboxReadiness {
  ready: boolean;
  mode: "e2b" | "docker" | "local_fallback" | "unavailable";
  reason: string;
  e2bConfigured: boolean;
  dockerAvailable: boolean;
  localFallbackEnabled: boolean;
}

function parseIntEnv(val: string | undefined, fallback: number, min: number, max: number): number {
  const n = Number.parseInt(val ?? "", 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, n));
}

function parseBoolEnv(val: string | undefined, fallback: boolean): boolean {
  if (val === undefined || val === "") return fallback;
  const low = val.trim().toLowerCase();
  if (["1", "true", "yes", "on"].includes(low)) return true;
  if (["0", "false", "no", "off"].includes(low)) return false;
  return fallback;
}

function parseSandboxMode(val: string | undefined, allowLocalFallback: boolean): SandboxMode {
  const low = (val || "").trim().toLowerCase();
  if (low === "e2b") return "e2b";
  if (low === "docker") return "docker";
  if (low === "local" || low === "local_fallback") return "local";
  return allowLocalFallback ? "local" : "docker";
}

function readArgValue(flag: string): string | undefined {
  const idx = process.argv.indexOf(flag);
  if (idx !== -1 && idx + 1 < process.argv.length) {
    return process.argv[idx + 1];
  }
  const prefix = `${flag}=`;
  const eqArg = process.argv.find((a) => a.startsWith(prefix));
  return eqArg ? eqArg.slice(prefix.length) : undefined;
}

function resolveApiPort(): number {
  const cliPort = readArgValue("--port");
  if (cliPort) {
    return parseIntEnv(cliPort, 3000, 1, 65535);
  }
  const controlPlanePort = parseIntEnv(process.env.CONTROL_PLANE_PORT, 8000, 1, 65535);
  const defaultAppPort = parseIntEnv(process.env.DEFAULT_APP_PORT, 3000, 1, 65535);
  const envPort = parseIntEnv(process.env.API_PORT, defaultAppPort, 1, 65535);
  return envPort === controlPlanePort ? defaultAppPort : envPort;
}

function resolveApiHost(): string {
  const cliHost = readArgValue("--host");
  if (cliHost && cliHost.trim()) return cliHost.trim();
  return (process.env.API_HOST || "0.0.0.0").trim() || "0.0.0.0";
}

export function getSettings(): AppSettings {
  const projectRoot = process.cwd();
  const apiKey = (process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY || "").trim();
  const workspaceRaw = (process.env.WORKSPACE_ROOT || "./.audits").trim() || "./.audits";
  const workspaceRoot = path.resolve(projectRoot, workspaceRaw);

  const rawReasoning = (process.env.REASONING_MODEL || "gemini-4-hydrogen").trim();
  const reasoningModel =
    !rawReasoning || rawReasoning === "gemini-3.8-flash" ? "gemini-4-hydrogen" : rawReasoning;

  const allowLocalSandboxFallback = parseBoolEnv(process.env.ALLOW_LOCAL_SANDBOX_FALLBACK, true);
  const sandboxMode = parseSandboxMode(process.env.SANDBOX_MODE, allowLocalSandboxFallback);

  return {
    apiKey: apiKey === "your-google-api-key-here" ? "" : apiKey,
    scoutModel:
      (process.env.SCOUT_MODEL || "gemini-3.5-flash-lite").trim() || "gemini-3.5-flash-lite",
    reasoningModel,
    sandboxMode,
    e2bApiKey: (process.env.E2B_API_KEY || "").trim(),
    e2bTemplate: (process.env.E2B_TEMPLATE || "base").trim() || "base",
    e2bTimeoutSeconds: parseIntEnv(process.env.E2B_SANDBOX_TIMEOUT_SECONDS, 300, 30, 3600),
    maxRetries: parseIntEnv(process.env.MAX_RETRIES, 3, 1, 10),
    maxFileWindowLines: parseIntEnv(process.env.MAX_FILE_WINDOW_LINES, 150, 20, 500),
    maxAuditFiles: parseIntEnv(process.env.MAX_AUDIT_FILES, 5, 1, 25),
    maxHotspotsPerAudit: parseIntEnv(process.env.MAX_HOTSPOTS_PER_AUDIT, 5, 1, 25),
    maxSessionTokens: parseIntEnv(process.env.MAX_SESSION_TOKENS, 300_000, 1, 5_000_000),
    maxConcurrentAudits: parseIntEnv(process.env.MAX_CONCURRENT_AUDITS, 1, 1, 5),
    flakinessRepeatCount: parseIntEnv(process.env.FLAKINESS_REPEAT_COUNT, 5, 2, 20),
    sandboxTimeoutSeconds: parseIntEnv(process.env.SANDBOX_TIMEOUT_SECONDS, 45, 5, 300),
    sandboxBootstrapTimeoutSeconds: parseIntEnv(
      process.env.SANDBOX_BOOTSTRAP_TIMEOUT_SECONDS,
      180,
      30,
      600
    ),
    allowLocalSandboxFallback,
    workspaceRoot,
    projectRoot,
    apiHost: resolveApiHost(),
    apiPort: resolveApiPort(),
  };
}

export function getSandboxReadiness(cfg: AppSettings): SandboxReadiness {
  const e2bConfigured = Boolean(cfg.e2bApiKey && cfg.e2bApiKey !== "your-e2b-api-key-here");
  if (cfg.sandboxMode === "e2b") {
    if (!e2bConfigured) {
      return {
        ready: false,
        mode: "unavailable",
        reason: "SANDBOX_MODE=e2b is selected, but E2B_API_KEY is not configured.",
        e2bConfigured: false,
        dockerAvailable: false,
        localFallbackEnabled: cfg.allowLocalSandboxFallback,
      };
    }
    return {
      ready: true,
      mode: "e2b",
      reason: "E2B cloud sandbox backend ready (companion services unsupported in E2B mode).",
      e2bConfigured: true,
      dockerAvailable: false,
      localFallbackEnabled: cfg.allowLocalSandboxFallback,
    };
  }

  if (cfg.sandboxMode === "local" && cfg.allowLocalSandboxFallback) {
    return {
      ready: true,
      mode: "local_fallback",
      reason: "Isolated temporary-directory sandbox ready.",
      e2bConfigured,
      dockerAvailable: false,
      localFallbackEnabled: true,
    };
  }

  if (cfg.allowLocalSandboxFallback) {
    return {
      ready: true,
      mode: "local_fallback",
      reason: "Docker daemon is unavailable; using isolated temporary-directory fallback.",
      e2bConfigured,
      dockerAvailable: false,
      localFallbackEnabled: true,
    };
  }

  return {
    ready: false,
    mode: "unavailable",
    reason:
      "Docker daemon is unavailable and local fallback is disabled. Set SANDBOX_MODE=e2b with E2B_API_KEY or ALLOW_LOCAL_SANDBOX_FALLBACK=true.",
    e2bConfigured,
    dockerAvailable: false,
    localFallbackEnabled: false,
  };
}

export function ensureWorkspaceRoot(settings: AppSettings): string {
  fs.mkdirSync(settings.workspaceRoot, { recursive: true });
  return settings.workspaceRoot;
}
