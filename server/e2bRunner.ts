import fs from "node:fs";
import path from "node:path";
import { CommandExitError, Sandbox } from "e2b";
import type { AppSettings } from "./config.ts";
import { sanitizeSandboxEnv, type SandboxCommandResult } from "./verifier.ts";

export class E2BSandboxConfigurationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "E2BSandboxConfigurationError";
  }
}

export class E2BSandboxTransportError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "E2BSandboxTransportError";
  }
}

const CREDENTIAL_FILENAMES = new Set([
  ".git-credentials",
  ".netrc",
  ".npmrc",
  ".pypirc",
  "id_rsa",
  "id_ed25519",
  "id_ecdsa",
]);

const SKIP_DIRS = new Set([
  ".venv",
  "venv",
  "node_modules",
  "__pycache__",
  ".pytest_cache",
  ".audits",
]);

const KNOWN_SERVICE_RE =
  /\b(postgres(?:ql)?|redis|mysql|mariadb|mongo(?:db)?|rabbitmq|memcached|elasticsearch|opensearch|minio|kafka)\b/i;

export function redactSecret(text: string, secret: string): string {
  if (!secret || !text) return text;
  return text.split(secret).join("[REDACTED_E2B_KEY]");
}

/**
 * Inspect Compose files and GitHub Actions workflows for companion service containers
 * (`services:` blocks). E2B mode runs single-VM sandboxes and cannot orchestrate
 * multi-container companion services.
 */
export function detectCompanionServices(repoPath: string): string[] {
  const detected = new Set<string>();
  const root = path.resolve(repoPath);

  const composeCandidates = [
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
  ];
  for (const name of composeCandidates) {
    const p = path.join(root, name);
    if (!fs.existsSync(p) || !fs.statSync(p).isFile()) continue;
    const text = fs.readFileSync(p, "utf-8");
    const lines = text.split(/\r?\n/);
    let inServices = false;
    for (const line of lines) {
      if (/^services:\s*(?:#.*)?$/.test(line)) {
        inServices = true;
        continue;
      }
      if (inServices && /^\S/.test(line) && !line.trim().startsWith("#")) {
        inServices = false;
      }
      if (inServices) {
        const svcMatch = /^\s{2}([A-Za-z0-9_.-]+):\s*(?:#.*)?$/.exec(line);
        if (svcMatch) {
          const svc = svcMatch[1];
          if (KNOWN_SERVICE_RE.test(svc) || svc !== "app" && svc !== "web" && svc !== "api") {
            detected.add(`${svc} (${name})`);
          }
        }
        const imgMatch = /^\s*image:\s*([^\s#]+)/.exec(line);
        if (imgMatch && KNOWN_SERVICE_RE.test(imgMatch[1])) {
          detected.add(`${imgMatch[1]} (${name})`);
        }
      }
    }
  }

  const wfDir = path.join(root, ".github", "workflows");
  if (fs.existsSync(wfDir) && fs.statSync(wfDir).isDirectory()) {
    for (const entry of fs.readdirSync(wfDir)) {
      if (!entry.endsWith(".yml") && !entry.endsWith(".yaml")) continue;
      const wfPath = path.join(wfDir, entry);
      if (!fs.statSync(wfPath).isFile()) continue;
      const lines = fs.readFileSync(wfPath, "utf-8").split(/\r?\n/);
      let servicesIndent = -1;
      for (const line of lines) {
        const sHead = /^(\s*)services:\s*(?:#.*)?$/.exec(line);
        if (sHead) {
          servicesIndent = sHead[1].length;
          continue;
        }
        if (servicesIndent >= 0) {
          const trimmed = line.trim();
          if (!trimmed || trimmed.startsWith("#")) continue;
          const indent = /^(\s*)/.exec(line)?.[1].length ?? 0;
          if (indent <= servicesIndent) {
            servicesIndent = -1;
            continue;
          }
          const svcMatch = new RegExp(`^\\s{${servicesIndent + 2}}([A-Za-z0-9_.-]+):`).exec(line);
          if (svcMatch) {
            detected.add(`${svcMatch[1]} (.github/workflows/${entry})`);
          }
        }
      }
    }
  }

  return [...detected];
}

export function collectE2BUploadFiles(
  repoPath: string
): Array<{ path: string; data: Uint8Array }> {
  const root = path.resolve(repoPath);
  const files: Array<{ path: string; data: Uint8Array }> = [];

  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const low = entry.name.toLowerCase();
      if (SKIP_DIRS.has(entry.name)) continue;
      if (low === ".env" || (low.startsWith(".env.") && low !== ".env.example")) continue;
      if (CREDENTIAL_FILENAMES.has(low) || low.endsWith(".pem") || low.endsWith(".key")) {
        continue;
      }

      const full = path.join(dir, entry.name);
      const rel = path.relative(root, full).replace(/\\/g, "/");
      if (rel === ".git/config" || rel.startsWith(".git/logs")) continue;

      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        const stat = fs.statSync(full);
        if (stat.size > 5 * 1024 * 1024) continue;
        files.push({
          path: `/home/user/workspace/${rel}`,
          data: new Uint8Array(fs.readFileSync(full)),
        });
      }
    }
  };
  walk(root);
  return files;
}

export class E2BSandboxRunner {
  settings: AppSettings;

  constructor(settings: AppSettings) {
    this.settings = settings;
  }

  assertSupportedRepository(repoPath: string): void {
    if (!this.settings.e2bApiKey || this.settings.e2bApiKey === "your-e2b-api-key-here") {
      throw new E2BSandboxConfigurationError(
        "E2B_API_KEY is not configured. Set E2B_API_KEY before running E2B sandboxes."
      );
    }
    const services = detectCompanionServices(repoPath);
    if (services.length > 0) {
      throw new E2BSandboxConfigurationError(
        `E2B sandbox mode does not support repositories requiring companion services (${services.join(
          ", "
        )}). Switch SANDBOX_MODE=docker on a Docker-enabled host to run multi-service audits.`
      );
    }
  }

  async createIsolatedSandbox(opts: {
    repoPath: string;
    ecosystem: "python" | "node" | "mixed";
  }): Promise<Sandbox> {
    this.assertSupportedRepository(opts.repoPath);
    const apiKey = this.settings.e2bApiKey;
    const timeoutMs = this.settings.e2bTimeoutSeconds * 1000;

    let sandbox: Sandbox;
    try {
      sandbox = await Sandbox.create(this.settings.e2bTemplate, {
        apiKey,
        timeoutMs,
        allowInternetAccess: true,
      });
    } catch (err) {
      const msg = redactSecret(err instanceof Error ? err.message : String(err), apiKey);
      throw new E2BSandboxTransportError(`Failed to provision E2B sandbox: ${msg}`);
    }

    try {
      const entries = collectE2BUploadFiles(opts.repoPath);
      const chunkSize = 50;
      for (let i = 0; i < entries.length; i += chunkSize) {
        await sandbox.files.write(entries.slice(i, i + chunkSize));
      }

      const bootstrapEnvs = sanitizeSandboxEnv({ PYTHONPATH: "/home/user/workspace" });
      if (opts.ecosystem !== "node" && fs.existsSync(path.join(opts.repoPath, "requirements.txt"))) {
        await this.execCommand(
          sandbox,
          "python3 -m pip install --quiet -r requirements.txt",
          bootstrapEnvs,
          this.settings.sandboxBootstrapTimeoutSeconds * 1000
        ).catch(() => undefined);
      } else if (opts.ecosystem === "node" && fs.existsSync(path.join(opts.repoPath, "package.json"))) {
        await this.execCommand(
          sandbox,
          "npm install --no-audit --no-fund",
          bootstrapEnvs,
          this.settings.sandboxBootstrapTimeoutSeconds * 1000
        ).catch(() => undefined);
      }

      // Disable internet egress before running untrusted target tests
      await sandbox.updateNetwork({ allowInternetAccess: false });
      return sandbox;
    } catch (err) {
      await sandbox.kill().catch(() => undefined);
      const msg = redactSecret(err instanceof Error ? err.message : String(err), apiKey);
      throw new E2BSandboxTransportError(`E2B sandbox bootstrap failed: ${msg}`);
    }
  }

  async execCommand(
    sandbox: Sandbox,
    command: string,
    extraEnv?: Record<string, string>,
    timeoutMs?: number
  ): Promise<SandboxCommandResult> {
    const start = Date.now();
    const envs = sanitizeSandboxEnv({
      PYTHONPATH: "/home/user/workspace",
      ...(extraEnv ?? {}),
    });
    delete envs.E2B_API_KEY;

    try {
      const res = await sandbox.commands.run(command, {
        cwd: "/home/user/workspace",
        envs,
        timeoutMs: timeoutMs ?? this.settings.sandboxTimeoutSeconds * 1000,
      });
      return {
        exitCode: res.exitCode ?? 0,
        stdout: res.stdout ?? "",
        stderr: res.stderr ?? "",
        durationSeconds: Math.round(((Date.now() - start) / 1000) * 1000) / 1000,
      };
    } catch (err) {
      if (err instanceof CommandExitError) {
        return {
          exitCode: err.exitCode ?? 1,
          stdout: err.stdout ?? "",
          stderr: err.stderr ?? "",
          durationSeconds: Math.round(((Date.now() - start) / 1000) * 1000) / 1000,
        };
      }
      const msg = redactSecret(
        err instanceof Error ? err.message : String(err),
        this.settings.e2bApiKey
      );
      throw new E2BSandboxTransportError(`E2B command execution failed: ${msg}`);
    }
  }
}
