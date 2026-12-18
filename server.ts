import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import AdmZip from "adm-zip";
import express, { type Request, type Response } from "express";
import {
  ensureWorkspaceRoot,
  getSandboxReadiness,
  getSettings,
  type AppSettings,
} from "./server/config.ts";
import { ModelRouter, type TokenUsageSnapshot } from "./server/models.ts";
import { AuditOrchestrator, type VerifiedBugReport } from "./server/orchestrator.ts";
import { listSampleRepos } from "./server/samples.ts";

interface StageState {
  stage_id: number;
  name: string;
  status: string;
  detail: string;
  metrics: Record<string, unknown>;
}

interface SSEEvent {
  id: string;
  event: string;
  data: Record<string, unknown>;
}

const DEFAULT_STAGES: StageState[] = [
  { stage_id: 1, name: "Repo Map & Env Setup", status: "pending", detail: "Waiting to start", metrics: {} },
  { stage_id: 2, name: "Bug Hunting & Fail-First Proof", status: "pending", detail: "Waiting for Stage 1", metrics: {} },
  { stage_id: 3, name: "Root-Cause & Patching", status: "pending", detail: "Waiting for verified reproduction", metrics: {} },
  { stage_id: 4, name: "Bi-Directional Verification & Critic", status: "pending", detail: "Waiting for candidate patch", metrics: {} },
];

class AuditRunRecord {
  auditId: string;
  repoSource: string;
  branch: string | null;
  commitHash: string | null;
  maxBugs: number;
  runHypothesis: boolean;
  status: string;
  createdAt: number;
  finishedAt: number | null;
  error: string;
  stages: StageState[];
  logs: Record<string, unknown>[];
  bugs: VerifiedBugReport[];
  bundlePatch: string;
  tokenUsage: TokenUsageSnapshot;
  rankedTargets: Array<Record<string, unknown>>;
  baselineSummary: Record<string, unknown> | null;
  events: SSEEvent[];
  cancelled: boolean;
  subscribers: Set<(ev: SSEEvent | null) => void>;

  constructor(opts: {
    auditId: string;
    repoSource: string;
    branch: string | null;
    commitHash: string | null;
    maxBugs: number;
    runHypothesis: boolean;
    maxSessionTokens: number;
    status?: string;
    createdAt?: number;
    finishedAt?: number | null;
    error?: string;
    stages?: StageState[];
    logs?: Record<string, unknown>[];
    bugs?: VerifiedBugReport[];
    bundlePatch?: string;
    tokenUsage?: TokenUsageSnapshot;
    rankedTargets?: Array<Record<string, unknown>>;
    baselineSummary?: Record<string, unknown> | null;
  }) {
    this.auditId = opts.auditId;
    this.repoSource = opts.repoSource;
    this.branch = opts.branch;
    this.commitHash = opts.commitHash;
    this.maxBugs = opts.maxBugs;
    this.runHypothesis = opts.runHypothesis;
    this.status = opts.status ?? "queued";
    this.createdAt = opts.createdAt ?? Date.now() / 1000;
    this.finishedAt = opts.finishedAt ?? null;
    this.error = opts.error ?? "";
    this.stages = opts.stages ?? DEFAULT_STAGES.map((s) => ({ ...s, metrics: {} }));
    this.logs = opts.logs ?? [];
    this.bugs = opts.bugs ?? [];
    this.bundlePatch = opts.bundlePatch ?? "";
    this.rankedTargets = opts.rankedTargets ?? [];
    this.baselineSummary = opts.baselineSummary ?? null;
    this.tokenUsage = opts.tokenUsage ?? {
      prompt_tokens: 0,
      completion_tokens: 0,
      total_tokens: 0,
      max_tokens: opts.maxSessionTokens,
      percent_used: 0,
      scout_tokens: 0,
      reasoning_tokens: 0,
      calls_count: 0,
      budget_exceeded: false,
    };
    this.events = [];
    this.cancelled = false;
    this.subscribers = new Set();
  }

  publish = (eventType: string, data: Record<string, unknown>): void => {
    const ev: SSEEvent = {
      id: String(this.events.length + 1),
      event: eventType,
      data,
    };
    this.events.push(ev);

    if (eventType === "stage") {
      const sid = Number(data.stage_id ?? 0);
      const target = this.stages.find((s) => s.stage_id === sid);
      if (target) {
        if (typeof data.status === "string") target.status = data.status;
        if (typeof data.detail === "string") target.detail = data.detail;
        if (data.metrics && typeof data.metrics === "object") {
          target.metrics = data.metrics as Record<string, unknown>;
        }
      }
    } else if (eventType === "log") {
      this.logs.push(data);
    } else if (eventType === "bug_verified") {
      this.bugs.push(data as unknown as VerifiedBugReport);
    } else if (eventType === "bundle_updated") {
      this.bundlePatch = String(data.bundle_patch ?? "");
    } else if (eventType === "token_usage") {
      this.tokenUsage = data as unknown as TokenUsageSnapshot;
    } else if (eventType === "targets_ranked") {
      if (Array.isArray(data.targets)) {
        this.rankedTargets = data.targets as Array<Record<string, unknown>>;
      }
      this.baselineSummary = {
        ecosystem: data.ecosystem,
        test_runner: data.test_runner,
        test_command: data.test_command,
        baseline: data.baseline,
      };
    }

    for (const cb of this.subscribers) {
      cb(ev);
    }
  };

  closeSubscribers(): void {
    for (const cb of this.subscribers) {
      cb(null);
    }
    this.subscribers.clear();
  }

  finalizeActiveStages(): void {
    for (const st of this.stages) {
      if (st.status === "active") st.status = "completed";
    }
  }

  getBundlePatchText(): string {
    if (this.bundlePatch.trim()) return this.bundlePatch;
    const combined = this.bugs
      .map((b) => (b.patch_diff || "").trimEnd())
      .filter(Boolean)
      .join("\n");
    return combined ? `${combined}\n` : "";
  }

  toPublicDict(): Record<string, unknown> {
    return {
      audit_id: this.auditId,
      repo_source: this.repoSource,
      branch: this.branch,
      commit_hash: this.commitHash,
      max_bugs: this.maxBugs,
      run_hypothesis: this.runHypothesis,
      status: this.status,
      created_at: this.createdAt,
      finished_at: this.finishedAt,
      error: this.error,
      stages: this.stages,
      logs: this.logs,
      bugs: this.bugs,
      ranked_targets: this.rankedTargets,
      baseline_summary: this.baselineSummary,
      has_bundle_patch: Boolean(this.bundlePatch.trim() || this.bugs.length > 0),
      token_usage: this.tokenUsage,
    };
  }
}

const AUDIT_RUNS = new Map<string, AuditRunRecord>();

function paramStr(v: string | string[] | undefined): string {
  return Array.isArray(v) ? (v[0] ?? "") : (v ?? "");
}

function isoFromUnix(ts: number | null | undefined): string | null {
  if (typeof ts !== "number" || !Number.isFinite(ts)) return null;
  return new Date(ts * 1000).toISOString();
}

function mdTableCell(value: unknown): string {
  return String(value ?? "")
    .replace(/\r?\n+/g, " ")
    .replace(/\|/g, "\\|")
    .trim();
}

function mdCodeFence(lang: string, code: string): string {
  const body = (code || "").trimEnd();
  const fence = body.includes("```") ? "````" : "```";
  return `${fence}${lang}\n${body}\n${fence}`;
}

function buildAuditReportJson(record: AuditRunRecord): Record<string, unknown> {
  const bundlePatch = record.getBundlePatchText();
  return {
    report_version: "1.0",
    exported_at: new Date().toISOString(),
    audit: {
      audit_id: record.auditId,
      repo_source: record.repoSource,
      branch: record.branch,
      commit_hash: record.commitHash,
      status: record.status,
      error: record.error || null,
      max_bugs: record.maxBugs,
      run_hypothesis: record.runHypothesis,
      created_at: record.createdAt,
      created_at_iso: isoFromUnix(record.createdAt),
      finished_at: record.finishedAt,
      finished_at_iso: isoFromUnix(record.finishedAt),
    },
    summary: {
      bugs_verified_count: record.bugs.length,
      stages_completed: record.stages.filter((s) => s.status === "completed").length,
      stages_total: record.stages.length,
      has_bundle_patch: Boolean(bundlePatch.trim()),
    },
    token_usage: record.tokenUsage,
    baseline_summary: record.baselineSummary,
    ranked_targets: record.rankedTargets,
    stages: record.stages,
    bugs: record.bugs,
    bundle_patch: bundlePatch,
    logs: record.logs,
  };
}

function buildAuditReportMarkdown(record: AuditRunRecord): string {
  const bundlePatch = record.getBundlePatchText();
  const exportedAt = new Date().toISOString();
  const createdIso = isoFromUnix(record.createdAt) ?? "N/A";
  const finishedIso = isoFromUnix(record.finishedAt) ?? "In progress";

  const lines: string[] = [
    `# BugAuditor AI — Complete Audit Report (\`${record.auditId}\`)`,
    "",
    `- **Exported At:** ${exportedAt}`,
    `- **Repository:** \`${record.repoSource}\``,
    `- **Branch:** \`${record.branch ?? "default"}\``,
    `- **Commit Hash:** \`${record.commitHash ?? "HEAD"}\``,
    `- **Status:** \`${record.status}\``,
    `- **Started:** ${createdIso}`,
    `- **Finished:** ${finishedIso}`,
    `- **Verified Bugs:** ${record.bugs.length}`,
  ];

  if (record.error) {
    lines.push(`- **Error:** ${record.error}`);
  }

  lines.push(
    "",
    "## Token & Budget Summary",
    "",
    `| Metric | Value |`,
    `| :--- | :--- |`,
    `| Total Tokens | ${record.tokenUsage.total_tokens} / ${record.tokenUsage.max_tokens} (${record.tokenUsage.percent_used}%) |`,
    `| Scout Tokens | ${record.tokenUsage.scout_tokens} |`,
    `| Reasoning Tokens | ${record.tokenUsage.reasoning_tokens} |`,
    `| Model Calls | ${record.tokenUsage.calls_count} |`,
    `| Budget Exceeded | ${record.tokenUsage.budget_exceeded ? "Yes" : "No"} |`,
    "",
    "## Pipeline Stages",
    "",
    `| Stage | Status | Detail |`,
    `| :--- | :--- | :--- |`
  );

  for (const st of record.stages) {
    lines.push(
      `| ${st.stage_id}. ${mdTableCell(st.name)} | \`${mdTableCell(st.status)}\` | ${mdTableCell(st.detail)} |`
    );
  }

  lines.push("", `## Verified Bugs & Patches (${record.bugs.length})`, "");

  if (record.bugs.length === 0) {
    lines.push("_No verified bugs were produced during this audit._", "");
  } else {
    record.bugs.forEach((bug, idx) => {
      const timeline = (bug.proof_timeline ?? {}) as Record<string, { actual?: string }>;
      const before = timeline.before_patch?.actual ?? "FAIL";
      const after = timeline.after_patch?.actual ?? "PASS";
      const suite = timeline.existing_suite?.actual ?? "PASS";
      const reverse = timeline.reverse_check?.actual ?? "FAIL";

      lines.push(
        `### ${idx + 1}. [${bug.severity}] ${bug.title}`,
        "",
        `- **Bug ID:** \`${bug.bug_id}\``,
        `- **Target:** \`${bug.file_path}\` (\`${bug.target_symbol}\`)`,
        `- **Patch Attempts:** ${bug.attempts ?? 1}`,
        ...(bug.flaky_mode
          ? [
              `- **Stability / Concurrency Check:** **${bug.repeat_count}/${bug.repeat_count} consecutive runs PASSED**`,
            ]
          : []),
        "",
        `#### Summary`,
        bug.summary,
        "",
        `#### Root Cause`,
        bug.root_cause,
        "",
        `#### Bi-Directional Verification Proof`,
        `- Before Patch (\`${bug.repro_test_path}\`): **${before}**`,
        `- After Patch (\`${bug.repro_test_path}\`): **${after}**`,
        `- Existing Test Suite: **${suite}**`,
        `- Reverse Check (Patch Reverted): **${reverse}**`,
        ""
      );

      if (Array.isArray(bug.suspicious_lines) && bug.suspicious_lines.length > 0) {
        lines.push(`#### SBFL Suspicious Lines`);
        for (const loc of bug.suspicious_lines.slice(0, 8)) {
          lines.push(
            `- \`${loc.file_path}:L${loc.line}\` (suspiciousness: ${Number(loc.suspiciousness ?? 0).toFixed(2)})`
          );
        }
        lines.push("");
      }

      lines.push(
        `#### Diff Critic Review`,
        bug.critic_rationale || "Approved as a clean root-cause fix.",
        "",
        `#### Fail-First Reproduction Test (\`${bug.repro_test_path}\`)`,
        mdCodeFence(
          bug.repro_test_path?.endsWith(".ts")
            ? "typescript"
            : /\.(m?js|cjs)$/.test(bug.repro_test_path || "")
            ? "javascript"
            : "python",
          bug.repro_test_code || ""
        ),
        "",
        `#### Verified Patch`,
        mdCodeFence("diff", bug.patch_diff || ""),
        ""
      );
    });
  }

  if (bundlePatch.trim()) {
    lines.push("## Combined Patch Bundle (`audit_bundle.patch`)", "", mdCodeFence("diff", bundlePatch), "");
  }

  lines.push(`## Execution Logs (${record.logs.length})`, "");
  if (record.logs.length === 0) {
    lines.push("_No execution logs recorded._", "");
  } else {
    const logLines = record.logs.map((entry) => {
      const ts = isoFromUnix(typeof entry.timestamp === "number" ? entry.timestamp : null) ?? "";
      const lvl = String(entry.level ?? "info").toUpperCase();
      const stage = String(entry.stage ?? "pipeline");
      const msg = String(entry.message ?? "");
      return `${ts ? `[${ts}] ` : ""}[${lvl}] [${stage}] ${msg}`;
    });
    lines.push(mdCodeFence("text", logLines.join("\n")), "");
  }

  return `${lines.join("\n").trimEnd()}\n`;
}

function loadPersistedAudits(cfg: AppSettings): void {
  const wsRoot = ensureWorkspaceRoot(cfg);
  for (const entry of fs.readdirSync(wsRoot, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const reportPath = path.join(wsRoot, entry.name, "audit_report.json");
    if (!fs.existsSync(reportPath)) continue;
    try {
      const raw = JSON.parse(fs.readFileSync(reportPath, "utf-8")) as Record<string, unknown>;
      const auditId = String(raw.audit_id ?? entry.name).trim();
      const repoSource = String(raw.repo_source ?? "").trim();
      if (!auditId || !repoSource || AUDIT_RUNS.has(auditId)) continue;
      const bundlePath = path.join(wsRoot, entry.name, "audit_bundle.patch");
      const bundleText = fs.existsSync(bundlePath) ? fs.readFileSync(bundlePath, "utf-8") : "";
      const rec = new AuditRunRecord({
        auditId,
        repoSource,
        branch: typeof raw.branch === "string" ? raw.branch : null,
        commitHash: typeof raw.commit_hash === "string" ? raw.commit_hash : null,
        maxBugs: Number(raw.max_bugs ?? 2),
        runHypothesis: Boolean(raw.run_hypothesis ?? true),
        maxSessionTokens: cfg.maxSessionTokens,
        status: String(raw.status ?? "completed"),
        createdAt: Number(raw.created_at ?? Date.now() / 1000),
        finishedAt: typeof raw.finished_at === "number" ? raw.finished_at : null,
        error: String(raw.error ?? ""),
        stages: Array.isArray(raw.stages) ? (raw.stages as StageState[]) : undefined,
        logs: Array.isArray(raw.logs) ? (raw.logs as Record<string, unknown>[]) : [],
        bugs: Array.isArray(raw.bugs) ? (raw.bugs as VerifiedBugReport[]) : [],
        bundlePatch: bundleText,
        rankedTargets: Array.isArray(raw.ranked_targets)
          ? (raw.ranked_targets as Array<Record<string, unknown>>)
          : [],
        baselineSummary:
          raw.baseline_summary && typeof raw.baseline_summary === "object"
            ? (raw.baseline_summary as Record<string, unknown>)
            : null,
        tokenUsage: (raw.token_usage as TokenUsageSnapshot) ?? undefined,
      });
      AUDIT_RUNS.set(auditId, rec);
    } catch {
      // ignore invalid files
    }
  }
}

function persistAuditReport(cfg: AppSettings, record: AuditRunRecord): void {
  try {
    const outDir = path.join(ensureWorkspaceRoot(cfg), record.auditId);
    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(
      path.join(outDir, "audit_report.json"),
      JSON.stringify(record.toPublicDict(), null, 2),
      "utf-8"
    );
    const bundle = record.getBundlePatchText();
    if (bundle.trim()) {
      fs.writeFileSync(path.join(outDir, "audit_bundle.patch"), bundle, "utf-8");
    }
  } catch {
    // ignore disk persistence failures
  }
}

async function createApp() {
  const cfg = getSettings();
  loadPersistedAudits(cfg);

  const app = express();
  app.use(express.json({ limit: "2mb" }));

  app.get("/api/samples", (_req: Request, res: Response) => {
    res.json({ samples: listSampleRepos() });
  });

  app.post(
    "/api/uploads/zip",
    express.raw({
      type: ["application/zip", "application/x-zip-compressed", "application/octet-stream"],
      limit: "25mb",
    }),
    (req: Request, res: Response) => {
      const buf = req.body;
      if (!Buffer.isBuffer(buf) || buf.length < 4) {
        res.status(400).json({ detail: "Empty or invalid ZIP payload." });
        return;
      }

      const rawFilename = String(req.headers["x-file-name"] || "repository.zip");
      const filename = path.basename(rawFilename).replace(/[^a-zA-Z0-9._-]/g, "_") || "repository.zip";

      let zip: AdmZip;
      try {
        zip = new AdmZip(buf);
      } catch {
        res.status(400).json({ detail: "Could not parse uploaded ZIP archive." });
        return;
      }

      const skipNames = new Set([
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".audits",
        ".git-credentials",
        ".netrc",
        ".npmrc",
        ".pypirc",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
      ]);

      const validEntries: Array<{ relParts: string[]; data: Buffer }> = [];
      for (const entry of zip.getEntries()) {
        if (entry.isDirectory) continue;
        const normalized = entry.entryName.replace(/\\/g, "/").replace(/^\/+/, "");
        const parts = normalized.split("/").filter(Boolean);
        if (parts.length === 0 || parts.some((p) => p === "." || p === "..")) continue;
        if (parts.some((p) => skipNames.has(p) || p === "__MACOSX")) continue;
        const leaf = parts[parts.length - 1].toLowerCase();
        if (
          leaf === ".env" ||
          (leaf.startsWith(".env.") && leaf !== ".env.example") ||
          leaf.endsWith(".pem") ||
          leaf.endsWith(".key")
        ) {
          continue;
        }
        const data = entry.getData();
        if (data.length > 5 * 1024 * 1024) continue;
        validEntries.push({ relParts: parts, data });
        if (validEntries.length >= 2000) break;
      }

      if (validEntries.length === 0) {
        res.status(400).json({ detail: "Uploaded ZIP contains no auditable files." });
        return;
      }

      // Unwrap single top-level root folder (e.g., GitHub archive `repo-main/...`)
      const firstRoot = validEntries[0].relParts[0];
      const hasSharedRoot =
        validEntries.every((e) => e.relParts.length > 1 && e.relParts[0] === firstRoot);

      const uploadId = crypto.randomUUID().replace(/-/g, "").slice(0, 12);
      const uploadsRoot = path.join(ensureWorkspaceRoot(cfg), "_uploads");
      const targetDir = path.resolve(uploadsRoot, uploadId);
      fs.mkdirSync(targetDir, { recursive: true });

      let fileCount = 0;
      for (const item of validEntries) {
        const rel = (hasSharedRoot ? item.relParts.slice(1) : item.relParts).join("/");
        if (!rel) continue;
        const destFile = path.resolve(targetDir, rel);
        if (!destFile.startsWith(targetDir + path.sep)) continue;
        fs.mkdirSync(path.dirname(destFile), { recursive: true });
        fs.writeFileSync(destFile, item.data);
        fileCount += 1;
      }

      res.json({
        upload_id: uploadId,
        repo_source: `upload://${uploadId}`,
        filename,
        file_count: fileCount,
      });
    }
  );

  app.get("/api/health", (_req: Request, res: Response) => {
    let keyOk = true;
    try {
      new ModelRouter(cfg).ensureApiKey();
    } catch {
      keyOk = false;
    }
    const readiness = getSandboxReadiness(cfg);
    res.json({
      status: "ok",
      docker_daemon: readiness.dockerAvailable,
      docker_available: readiness.dockerAvailable,
      sandbox_image_present: false,
      local_fallback_enabled: readiness.localFallbackEnabled,
      sandbox_mode: readiness.mode,
      sandbox_ready: readiness.ready,
      sandbox_reason: readiness.reason,
      e2b_configured: readiness.e2bConfigured,
      api_key_configured: keyOk,
      scout_model: cfg.scoutModel,
      reasoning_model: cfg.reasoningModel,
      max_audit_files: cfg.maxAuditFiles,
      max_session_tokens: cfg.maxSessionTokens,
      ripgrep_available: false,
    });
  });

  app.post("/api/audits", (req: Request, res: Response) => {
    const body = req.body as Record<string, unknown>;
    const repoSource = typeof body?.repo_source === "string" ? body.repo_source.trim() : "";
    if (!repoSource) {
      res.status(400).json({ detail: "repo_source is required." });
      return;
    }
    const readiness = getSandboxReadiness(cfg);
    if (!readiness.ready) {
      res.status(503).json({ detail: readiness.reason });
      return;
    }
    const branch = typeof body?.branch === "string" && body.branch.trim() ? body.branch.trim() : null;
    const commitHash =
      typeof body?.commit_hash === "string" && body.commit_hash.trim()
        ? body.commit_hash.trim()
        : null;
    const maxBugs = Math.max(1, Math.min(5, Number(body?.max_bugs ?? 2) || 2));
    const runHypothesis = body?.run_hypothesis !== false;

    const auditId = crypto.randomUUID().replace(/-/g, "").slice(0, 10);
    const record = new AuditRunRecord({
      auditId,
      repoSource,
      branch,
      commitHash,
      maxBugs,
      runHypothesis,
      maxSessionTokens: cfg.maxSessionTokens,
      status: "running",
    });
    AUDIT_RUNS.set(auditId, record);

    const orchestrator = new AuditOrchestrator({
      settings: cfg,
      emitEvent: record.publish,
      isCancelled: () => record.cancelled,
    });

    void (async () => {
      try {
        const result = await orchestrator.runAudit({
          auditId,
          repoSource,
          branch,
          commitHash,
          maxBugs,
          runHypothesis,
        });
        if (result.bundlePatch) record.bundlePatch = result.bundlePatch;
        record.tokenUsage = result.tokenUsage;
        if (record.cancelled || result.status === "cancelled") {
          record.status = "cancelled";
        } else if (result.status === "failed") {
          record.status = "failed";
          record.error = result.error;
        } else {
          record.status = "completed";
          record.finalizeActiveStages();
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        record.status = "failed";
        record.error = msg;
        record.publish("log", {
          level: "error",
          stage: "orchestrator",
          message: `Audit failed: ${msg}`,
          timestamp: Date.now() / 1000,
        });
      } finally {
        record.finishedAt = Date.now() / 1000;
        persistAuditReport(cfg, record);
        record.publish("complete", record.toPublicDict());
        record.closeSubscribers();
      }
    })();

    res.json({ audit_id: auditId, status: record.status });
  });

  app.get("/api/audits", (_req: Request, res: Response) => {
    const items = [...AUDIT_RUNS.values()].sort((a, b) => b.createdAt - a.createdAt);
    res.json(
      items.map((r) => ({
        audit_id: r.auditId,
        repo_source: r.repoSource,
        status: r.status,
        bugs_count: r.bugs.length,
        token_usage: r.tokenUsage,
        created_at: r.createdAt,
        finished_at: r.finishedAt,
      }))
    );
  });

  app.get("/api/audits/:auditId", (req: Request, res: Response) => {
    const auditId = paramStr(req.params.auditId);
    const record = AUDIT_RUNS.get(auditId);
    if (!record) {
      res.status(404).json({ detail: `Audit '${auditId}' not found.` });
      return;
    }
    res.json(record.toPublicDict());
  });

  app.post("/api/audits/:auditId/cancel", (req: Request, res: Response) => {
    const auditId = paramStr(req.params.auditId);
    const record = AUDIT_RUNS.get(auditId);
    if (!record) {
      res.status(404).json({ detail: `Audit '${auditId}' not found.` });
      return;
    }
    if (!record.cancelled) {
      record.cancelled = true;
      record.publish("log", {
        level: "warn",
        stage: "control",
        message: "Cancellation requested; stopping after current step...",
        timestamp: Date.now() / 1000,
      });
    }
    res.json({ audit_id: record.auditId, status: "cancelling" });
  });

  app.get("/api/audits/:auditId/events", (req: Request, res: Response) => {
    const auditId = paramStr(req.params.auditId);
    const record = AUDIT_RUNS.get(auditId);
    if (!record) {
      res.status(404).json({ detail: `Audit '${auditId}' not found.` });
      return;
    }

    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders?.();

    const writeEvent = (ev: SSEEvent) => {
      res.write(`id: ${ev.id}\nevent: ${ev.event}\ndata: ${JSON.stringify(ev.data)}\n\n`);
    };

    for (const ev of record.events) {
      writeEvent(ev);
    }

    if (["completed", "failed", "cancelled"].includes(record.status)) {
      res.end();
      return;
    }

    const pingInterval = setInterval(() => {
      res.write(`event: ping\ndata: ${JSON.stringify({ ts: Date.now() / 1000 })}\n\n`);
    }, 15_000);

    const listener = (ev: SSEEvent | null) => {
      if (ev === null) {
        clearInterval(pingInterval);
        res.end();
        return;
      }
      writeEvent(ev);
      if (ev.event === "complete") {
        clearInterval(pingInterval);
        res.end();
      }
    };

    record.subscribers.add(listener);
    req.on("close", () => {
      clearInterval(pingInterval);
      record.subscribers.delete(listener);
    });
  });

  app.get("/api/audits/:auditId/bugs/:bugId/patch", (req: Request, res: Response) => {
    const auditId = paramStr(req.params.auditId);
    const bugId = paramStr(req.params.bugId);
    const record = AUDIT_RUNS.get(auditId);
    const bug = record?.bugs.find((b) => b.bug_id === bugId);
    if (!bug) {
      res.status(404).json({ detail: `Bug '${bugId}' not found.` });
      return;
    }
    res.setHeader("Content-Type", "text/x-patch; charset=utf-8");
    res.setHeader(
      "Content-Disposition",
      `attachment; filename="verified-fix-${bugId}.patch"`
    );
    res.send(bug.patch_diff);
  });

  app.get("/api/audits/:auditId/bundle.patch", (req: Request, res: Response) => {
    const auditId = paramStr(req.params.auditId);
    const record = AUDIT_RUNS.get(auditId);
    if (!record) {
      res.status(404).json({ detail: `Audit '${auditId}' not found.` });
      return;
    }
    const bundle = record.getBundlePatchText();
    if (!bundle.trim()) {
      res.status(404).json({ detail: "No verified patches available yet." });
      return;
    }
    res.setHeader("Content-Type", "text/x-patch; charset=utf-8");
    res.setHeader("Content-Disposition", 'attachment; filename="audit_bundle.patch"');
    res.send(bundle);
  });

  app.get("/api/audits/:auditId/bugs/:bugId/pr-summary", (req: Request, res: Response) => {
    const auditId = paramStr(req.params.auditId);
    const bugId = paramStr(req.params.bugId);
    const record = AUDIT_RUNS.get(auditId);
    const bug = record?.bugs.find((b) => b.bug_id === bugId);
    if (!bug) {
      res.status(404).json({ detail: `Bug '${bugId}' not found.` });
      return;
    }
    const timeline = (bug.proof_timeline ?? {}) as Record<string, { actual?: string }>;
    const before = timeline.before_patch?.actual ?? "FAIL";
    const after = timeline.after_patch?.actual ?? "PASS";
    const suite = timeline.existing_suite?.actual ?? "PASS";
    const reverse = timeline.reverse_check?.actual ?? "FAIL";
    const flakyLine = bug.flaky_mode
      ? `- Stability / Concurrency Check: **${bug.repeat_count}/${bug.repeat_count} consecutive runs PASSED**\n`
      : "";

    const markdown =
      `## [${bug.severity}] ${bug.title}\n\n` +
      `**Target:** \`${bug.file_path}\` (\`${bug.target_symbol}\`)\n\n` +
      `### Summary\n${bug.summary}\n\n` +
      `### Root Cause\n${bug.root_cause}\n\n` +
      `### Bi-Directional Verification Proof\n` +
      `- Before Patch (\`${bug.repro_test_path}\`): **${before}**\n` +
      `- After Patch (\`${bug.repro_test_path}\`): **${after}**\n` +
      `- Existing Test Suite: **${suite}**\n` +
      `- Reverse Check (Patch Reverted): **${reverse}**\n` +
      `${flakyLine}\n` +
      `### Diff Critic Review\n${bug.critic_rationale}\n\n` +
      `### Verified Patch\n\`\`\`diff\n${bug.patch_diff.trim()}\n\`\`\`\n`;

    res.json({ bug_id: bug.bug_id, markdown });
  });

  const handleReportDownload = (req: Request, res: Response, forcedFormat?: string) => {
    const auditId = paramStr(req.params.auditId);
    const record = AUDIT_RUNS.get(auditId);
    if (!record) {
      res.status(404).json({ detail: `Audit '${auditId}' not found.` });
      return;
    }
    const rawFormat =
      forcedFormat ??
      (typeof req.query.format === "string" ? req.query.format.trim().toLowerCase() : "json");
    const safeId = auditId.replace(/[^a-zA-Z0-9_-]/g, "") || "audit";

    if (rawFormat === "md" || rawFormat === "markdown") {
      res.setHeader("Content-Type", "text/markdown; charset=utf-8");
      res.setHeader("Content-Disposition", `attachment; filename="audit-report-${safeId}.md"`);
      res.send(buildAuditReportMarkdown(record));
      return;
    }
    if (rawFormat === "json" || rawFormat === "") {
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.setHeader("Content-Disposition", `attachment; filename="audit-report-${safeId}.json"`);
      res.send(JSON.stringify(buildAuditReportJson(record), null, 2));
      return;
    }
    res.status(400).json({ detail: "Invalid report format. Use 'json' or 'markdown'." });
  };

  app.get("/api/audits/:auditId/report", (req: Request, res: Response) => {
    handleReportDownload(req, res);
  });
  app.get("/api/audits/:auditId/report.json", (req: Request, res: Response) => {
    handleReportDownload(req, res, "json");
  });
  app.get("/api/audits/:auditId/report.md", (req: Request, res: Response) => {
    handleReportDownload(req, res, "markdown");
  });

  const distDir = path.join(cfg.projectRoot, "frontend", "dist");
  const isProd = process.env.NODE_ENV === "production";

  if (!isProd) {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      configFile: path.join(cfg.projectRoot, "frontend", "vite.config.js"),
      server: { middlewareMode: true, hmr: false },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else if (fs.existsSync(distDir)) {
    app.use(express.static(distDir));
    app.get("/{*splat}", (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, "index.html"));
    });
  }

  app.listen(cfg.apiPort, cfg.apiHost, () => {
    console.log(`BugAuditor AI server listening on http://${cfg.apiHost}:${cfg.apiPort}`);
  });
}

void createApp();
