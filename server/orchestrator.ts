import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import {
  analyzeGitHotspots,
  applyAndCommitVerifiedPatch,
  CodebaseIndex,
  getRecentDiffSummary,
  prepareTargetRepository,
  rankTargetFiles,
  readFileWindow,
  runStaticTriage,
  searchCode,
  type RankedTarget,
} from "./analysis.ts";
import { ensureWorkspaceRoot, getSandboxReadiness, type AppSettings } from "./config.ts";
import { E2BSandboxRunner } from "./e2bRunner.ts";
import {
  AUDITOR_SYSTEM_PROMPT,
  AuditCancelledError,
  BUG_HYPOTHESIS_SCHEMA,
  BudgetExceededError,
  CRITIC_REVIEW_SCHEMA,
  CRITIC_SYSTEM_PROMPT,
  ModelRouter,
  PATCH_CANDIDATE_SCHEMA,
  PATCH_SYSTEM_PROMPT,
  SCOUT_SCHEMA,
  SCOUT_SYSTEM_PROMPT,
  SessionTokenTracker,
  wrapUntrustedRepoData,
  type BugHypothesis,
  type CriticReview,
  type PatchCandidate,
  type ScoutTriagePlan,
  type TokenUsageSnapshot,
} from "./models.ts";
import {
  buildDiffFromEdits,
  checkPublicEntrypointGate,
  detectBaseline,
  isSuspectedConcurrencyBug,
  normalizeDiffHash,
  runBidirectionalVerification,
  runReproTest,
  type BaselineResult,
  type ExecutionTrace,
  type SuspiciousLocation,
  type VerificationResult,
} from "./verifier.ts";

export interface VerifiedBugReport {
  bug_id: string;
  title: string;
  summary: string;
  severity: string;
  file_path: string;
  target_symbol: string;
  root_cause: string;
  patch_diff: string;
  repro_test_path: string;
  repro_test_code: string;
  suspicious_lines: SuspiciousLocation[];
  proof_timeline: Record<string, unknown>;
  critic_rationale: string;
  attempts: number;
  flaky_mode: boolean;
  repeat_count: number;
}

export type EventEmitter = (eventType: string, data: Record<string, unknown>) => void;

export class AuditOrchestrator {
  settings: AppSettings;
  emitEvent: EventEmitter;
  isCancelled: () => boolean;
  router: ModelRouter;
  tokenTracker: SessionTokenTracker;

  constructor(opts: {
    settings: AppSettings;
    emitEvent: EventEmitter;
    isCancelled: () => boolean;
  }) {
    this.settings = opts.settings;
    this.emitEvent = opts.emitEvent;
    this.isCancelled = opts.isCancelled;
    this.router = new ModelRouter(opts.settings);
    this.tokenTracker = new SessionTokenTracker(opts.settings.maxSessionTokens);
  }

  private log(level: string, message: string, stage = ""): void {
    this.emitEvent("log", {
      level,
      stage,
      message,
      timestamp: Date.now() / 1000,
    });
  }

  private stage(
    stageId: number,
    name: string,
    status: "active" | "completed" | "failed",
    detail = "",
    metrics: Record<string, unknown> = {}
  ): void {
    this.emitEvent("stage", {
      stage_id: stageId,
      name,
      status,
      detail,
      metrics,
      timestamp: Date.now() / 1000,
    });
  }

  private emitTokenUsage = (snapshot?: TokenUsageSnapshot): void => {
    const snap = snapshot ?? this.tokenTracker.snapshot();
    this.emitEvent("token_usage", snap as unknown as Record<string, unknown>);
  };

  async runAudit(opts: {
    auditId: string;
    repoSource: string;
    branch?: string | null;
    commitHash?: string | null;
    maxBugs: number;
    runHypothesis: boolean;
  }): Promise<{
    status: "completed" | "failed" | "cancelled";
    error: string;
    bundlePatch: string;
    tokenUsage: TokenUsageSnapshot;
    verifiedBugs: VerifiedBugReport[];
  }> {
    this.router.ensureApiKey();
    this.tokenTracker = new SessionTokenTracker(this.settings.maxSessionTokens);
    this.emitTokenUsage();

    const wsRoot = ensureWorkspaceRoot(this.settings);
    const repoDir = path.join(wsRoot, opts.auditId, "repo");
    const verifiedBugs: VerifiedBugReport[] = [];
    let bundlePatch = "";

    // STAGE 1: MAP & BOOTSTRAP
    if (this.isCancelled()) {
      return {
        status: "cancelled",
        error: "Audit cancelled by user.",
        bundlePatch,
        tokenUsage: this.tokenTracker.snapshot(),
        verifiedBugs,
      };
    }

    const stage1Start = Date.now();
    this.stage(1, "Repo Map & Env Setup", "active", "Cloning repository and indexing symbols...");

    let repoPath = "";
    let baseSha = "";
    let index: CodebaseIndex;
    let baseline: BaselineResult;
    let ranked: RankedTarget[] = [];
    let recentGit = "";
    let repoMap = "";

    try {
      this.log("info", `Preparing target repository: ${opts.repoSource}`, "map");
      const prep = await prepareTargetRepository({
        repoSource: opts.repoSource,
        destination: repoDir,
        branch: opts.branch,
        commitHash: opts.commitHash,
        uploadsRoot: path.join(wsRoot, "_uploads"),
      });
      repoPath = prep.repoPath;
      baseSha = prep.headSha;
      this.log(
        "info",
        `Checked out ${prep.headSha} onto cumulative branch \`audit-verified-branch\`.`,
        "map"
      );

      index = new CodebaseIndex(repoPath);
      const indexStats = index.build();
      const [hotspots, gitDiff] = await Promise.all([
        analyzeGitHotspots(repoPath, 20),
        getRecentDiffSummary(repoPath, 5),
      ]);
      recentGit = gitDiff;
      const staticFindings = runStaticTriage(repoPath, index.indexedFiles);
      repoMap = index.getRepoMap(120);
      const fileBudget = Math.min(this.settings.maxAuditFiles, this.settings.maxHotspotsPerAudit);
      ranked = rankTargetFiles(index, hotspots, staticFindings, fileBudget);

      const mapElapsed = Math.round(((Date.now() - stage1Start) / 1000) * 100) / 100;
      this.log(
        "info",
        `[map] done in ${mapElapsed}s — ${indexStats.files_indexed} files, ${indexStats.symbols_indexed} symbols, ${staticFindings.length} static findings; ranked ${ranked.length} target(s).`,
        "map"
      );

      if (ranked.length === 0) {
        this.stage(1, "Repo Map & Env Setup", "failed", "No auditable source files found.");
        return {
          status: "completed",
          error: "No auditable source files ranked.",
          bundlePatch,
          tokenUsage: this.tokenTracker.snapshot(),
          verifiedBugs,
        };
      }

      const readiness = getSandboxReadiness(this.settings);
      if (!readiness.ready) {
        throw new Error(readiness.reason);
      }

      const e2bRunner =
        this.settings.sandboxMode === "e2b" ? new E2BSandboxRunner(this.settings) : undefined;

      if (e2bRunner) {
        e2bRunner.assertSupportedRepository(repoPath);
        this.log(
          "info",
          "[sandbox] Bootstrapping E2B cloud sandbox (internet egress disabled after setup)...",
          "bootstrap"
        );
        const sbx = await e2bRunner.createIsolatedSandbox({
          repoPath,
          ecosystem: index.ecosystem,
        });
        try {
          baseline = await detectBaseline(
            repoPath,
            index.ecosystem,
            this.settings.sandboxTimeoutSeconds,
            { runner: e2bRunner, sandbox: sbx }
          );
        } finally {
          await sbx.kill().catch(() => undefined);
        }
      } else {
        this.log(
          "info",
          "[sandbox] Running isolated local temp-dir verification environment.",
          "bootstrap"
        );
        baseline = await detectBaseline(
          repoPath,
          index.ecosystem,
          this.settings.sandboxTimeoutSeconds
        );
      }
      this.log(
        baseline.failed === 0 ? "success" : "warn",
        `[bootstrap] done (${baseline.ecosystem} · ${baseline.testRunner}): ${baseline.passed} passed, ${baseline.failed} failed, ${baseline.skipped} skipped.`,
        "bootstrap"
      );

      this.emitEvent("targets_ranked", {
        ecosystem: baseline.ecosystem,
        test_runner: baseline.testRunner,
        test_command: baseline.testCommand,
        baseline: {
          passed: baseline.passed,
          failed: baseline.failed,
          skipped: baseline.skipped,
          duration_seconds: baseline.durationSeconds,
        },
        targets: ranked.map((t) => ({
          file_path: t.file_path,
          score: t.score,
          reasons: t.reasons,
          findings_count: t.findings.length,
          public_symbols: t.public_symbols,
        })),
      });

      this.stage(1, "Repo Map & Env Setup", "completed", "AST map & sandbox baseline ready", {
        files_indexed: indexStats.files_indexed,
        symbols_indexed: indexStats.symbols_indexed,
        ranked_targets: ranked.length,
        test_runner: baseline.testRunner,
        baseline_passed: baseline.passed,
        baseline_failed: baseline.failed,
        ecosystem: baseline.ecosystem,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.log("error", `Stage 1 error: ${msg}`, "map");
      this.stage(1, "Repo Map & Env Setup", "failed", msg);
      return {
        status: "failed",
        error: msg,
        bundlePatch,
        tokenUsage: this.tokenTracker.snapshot(),
        verifiedBugs,
      };
    }

    // STAGES 2, 3, 4 LOOP
    const allPublicEps = index.getPublicEntrypoints(undefined, 80);
    const reproRel =
      baseline.ecosystem === "node"
        ? baseline.usesTypeScript && baseline.testRunner === "vitest"
          ? "test_audit_repro.test.ts"
          : "test_audit_repro.test.mjs"
        : "test_audit_repro.py";

    for (let tIdx = 0; tIdx < ranked.length; tIdx += 1) {
      if (this.isCancelled()) {
        return {
          status: "cancelled",
          error: "Audit cancelled by user.",
          bundlePatch,
          tokenUsage: this.tokenTracker.snapshot(),
          verifiedBugs,
        };
      }
      if (verifiedBugs.length >= opts.maxBugs) break;
      if (this.tokenTracker.isBudgetExceeded()) {
        this.log(
          "warn",
          `Global token budget (${this.settings.maxSessionTokens}) reached; stopping gracefully.`,
          "budget"
        );
        break;
      }

      const target = ranked[tIdx];
      this.stage(
        2,
        "Bug Hunting & Fail-First Proof",
        "active",
        `Auditing [${tIdx + 1}/${ranked.length}]: ${target.file_path}`,
        { target: target.file_path }
      );
      this.log(
        "info",
        `Auditing target [${tIdx + 1}/${ranked.length}]: ${target.file_path}`,
        "audit"
      );

      let hyp: BugHypothesis | null = null;
      let checkFlakiness = false;

      try {
        const candidate = await this.auditSingleTarget({
          target,
          repoPath,
          index,
          allPublicEps,
          repoMap,
          recentGit,
          runHypothesis: opts.runHypothesis,
          baseline,
          reproRel,
        });
        if (!candidate) continue;
        hyp = candidate.hypothesis;
        checkFlakiness = candidate.checkFlakiness;
      } catch (err) {
        if (err instanceof AuditCancelledError) {
          return {
            status: "cancelled",
            error: err.message,
            bundlePatch,
            tokenUsage: this.tokenTracker.snapshot(),
            verifiedBugs,
          };
        }
        if (err instanceof BudgetExceededError) {
          this.log("warn", err.message, "budget");
          break;
        }
        const msg = err instanceof Error ? err.message : String(err);
        this.log("error", `Audit error on ${target.file_path}: ${msg}`, "audit");
        this.stage(2, "Bug Hunting & Fail-First Proof", "failed", msg);
        return {
          status: "failed",
          error: msg,
          bundlePatch,
          tokenUsage: this.tokenTracker.snapshot(),
          verifiedBugs,
        };
      }

      this.stage(2, "Bug Hunting & Fail-First Proof", "completed", `Reproduced bug: ${hyp.title}`, {
        bug_title: hyp.title,
        severity: hyp.severity,
        flaky_mode: checkFlakiness,
      });

      // STAGE 3 & 4 RETRY LOOP
      let trace: ExecutionTrace | null = null;
      const triedHashes = new Set<string>();
      let rejectionFeedback = "";

      for (let retry = 0; retry < this.settings.maxRetries; retry += 1) {
        if (this.isCancelled()) {
          return {
            status: "cancelled",
            error: "Audit cancelled by user.",
            bundlePatch,
            tokenUsage: this.tokenTracker.snapshot(),
            verifiedBugs,
          };
        }
        if (this.tokenTracker.isBudgetExceeded()) {
          this.log("warn", "Global token budget reached before patch synthesis.", "budget");
          break;
        }

        this.stage(
          3,
          "Root-Cause & Patching",
          "active",
          `Tracing coverage & synthesizing patch (attempt ${retry + 1}/${this.settings.maxRetries})`,
          { attempt: retry + 1, max_retries: this.settings.maxRetries }
        );

        if (!trace) {
          const e2bRunner =
            this.settings.sandboxMode === "e2b" ? new E2BSandboxRunner(this.settings) : undefined;
          if (e2bRunner) {
            const sbx = await e2bRunner.createIsolatedSandbox({
              repoPath,
              ecosystem: baseline.ecosystem,
            });
            try {
              const traced = await runReproTest({
                repoPath,
                reproRelPath: reproRel,
                reproCode: hyp.repro_test_code,
                baseline,
                timeoutSeconds: this.settings.sandboxTimeoutSeconds,
                collectTrace: true,
                e2b: { runner: e2bRunner, sandbox: sbx },
              });
              trace = traced.trace ?? {
                suspiciousLocations: [],
                coverageSummary: "",
                tracebackExcerpt: `${traced.result.stderr}\n${traced.result.stdout}`.slice(-2500),
              };
              this.log(
                "info",
                `[trace] collected ${trace.suspiciousLocations.length} suspicious line(s).`,
                "trace"
              );
            } finally {
              await sbx.kill().catch(() => undefined);
            }
          } else {
            const probeDir = fs.mkdtempSync(path.join(os.tmpdir(), "audit_trace_"));
            try {
              fs.cpSync(repoPath, probeDir, { recursive: true });
              const traced = await runReproTest({
                repoPath: probeDir,
                reproRelPath: reproRel,
                reproCode: hyp.repro_test_code,
                baseline,
                timeoutSeconds: this.settings.sandboxTimeoutSeconds,
                collectTrace: true,
              });
              trace = traced.trace ?? {
                suspiciousLocations: [],
                coverageSummary: "",
                tracebackExcerpt: `${traced.result.stderr}\n${traced.result.stdout}`.slice(-2500),
              };
              this.log(
                "info",
                `[trace] collected ${trace.suspiciousLocations.length} suspicious line(s).`,
                "trace"
              );
            } finally {
              fs.rmSync(probeDir, { recursive: true, force: true });
            }
          }
        }

        const windowBlocks: string[] = [];
        const seenFiles = new Set<string>();
        for (const loc of trace.suspiciousLocations) {
          if (seenFiles.has(loc.file_path) || windowBlocks.length >= 4) continue;
          seenFiles.add(loc.file_path);
          try {
            const startL = Math.max(1, loc.line - 50);
            const win = readFileWindow(
              repoPath,
              loc.file_path,
              startL,
              startL + this.settings.maxFileWindowLines - 1,
              this.settings.maxFileWindowLines
            );
            windowBlocks.push(
              `### ${win.file_path} (L${win.start_line}-L${win.end_line})\n` +
                wrapUntrustedRepoData(`${win.file_path}:L${win.start_line}-L${win.end_line}`, win.content)
            );
          } catch {
            // ignore
          }
        }
        if (hyp.file_path && !seenFiles.has(hyp.file_path)) {
          try {
            const win = readFileWindow(
              repoPath,
              hyp.file_path,
              1,
              this.settings.maxFileWindowLines,
              this.settings.maxFileWindowLines
            );
            windowBlocks.push(
              `### ${win.file_path} (L${win.start_line}-L${win.end_line})\n` +
                wrapUntrustedRepoData(`${win.file_path}:L${win.start_line}-L${win.end_line}`, win.content)
            );
          } catch {
            // ignore
          }
        }

        const feedbackSection = rejectionFeedback
          ? `\nPREVIOUS ATTEMPT REJECTED:\n${wrapUntrustedRepoData("rejection_feedback", rejectionFeedback)}\nDo NOT repeat the same diff.\n`
          : "";

        const patchPrompt =
          `Bug Title: ${hyp.title}\nSummary: ${hyp.summary}\nTarget Symbol: ${hyp.target_symbol}\nHypothesis: ${hyp.root_cause_hypothesis}\n\n` +
          `Reproduction Test (${reproRel}):\n${wrapUntrustedRepoData("repro_test", hyp.repro_test_code)}\n\n` +
          `Suspicious Lines:\n${wrapUntrustedRepoData("sbfl_trace", trace.coverageSummary)}\n\n` +
          `Failing Traceback:\n${wrapUntrustedRepoData("traceback", trace.tracebackExcerpt)}\n\n` +
          `Source Windows:\n${windowBlocks.join("\n\n")}${feedbackSection}`;

        let candidateDiff = "";
        try {
          const patchCand = await this.router.invokeStructured<PatchCandidate>({
            role: "reasoning",
            schema: PATCH_CANDIDATE_SCHEMA,
            systemInstruction: PATCH_SYSTEM_PROMPT,
            prompt: patchPrompt,
            tokenTracker: this.tokenTracker,
            onTokenUpdate: this.emitTokenUsage,
            onRetry: (m) => this.log("warn", m, "retry"),
            isCancelled: this.isCancelled,
          });

          if (patchCand.edits?.length) {
            const built = await buildDiffFromEdits(repoPath, patchCand.edits);
            if (built.error) {
              this.log("warn", `Patch edit build error: ${built.error}`, "patch");
              rejectionFeedback = `Edit application error: ${built.error}`;
              continue;
            }
            candidateDiff = built.diff;
          } else if (patchCand.unified_diff?.trim()) {
            candidateDiff = `${patchCand.unified_diff.trim()}\n`;
          } else {
            rejectionFeedback = "Patch model produced neither edits nor unified_diff.";
            continue;
          }
        } catch (err) {
          if (err instanceof AuditCancelledError) {
            return {
              status: "cancelled",
              error: err.message,
              bundlePatch,
              tokenUsage: this.tokenTracker.snapshot(),
              verifiedBugs,
            };
          }
          if (err instanceof BudgetExceededError) {
            this.log("warn", err.message, "budget");
            break;
          }
          rejectionFeedback = err instanceof Error ? err.message : String(err);
          continue;
        }

        const diffHash = normalizeDiffHash(candidateDiff);
        if (triedHashes.has(diffHash)) {
          this.log("warn", "Diff-deduplication triggered: candidate diff already tried.", "patch");
          rejectionFeedback = "Duplicate diff detected. Synthesize a substantively different fix.";
          continue;
        }
        triedHashes.add(diffHash);
        this.stage(3, "Root-Cause & Patching", "completed", "Candidate patch synthesized");

        // STAGE 4: VERIFY & JUDGE
        this.stage(
          4,
          "Bi-Directional Verification & Critic",
          "active",
          "Running anti-cheat gate, bi-directional checks, and Diff Critic..."
        );
        this.log("info", "Running anti-cheat gate & bi-directional sandbox verification...", "verify");

        const e2bVerifyRunner =
          this.settings.sandboxMode === "e2b" ? new E2BSandboxRunner(this.settings) : undefined;
        const ver: VerificationResult = await runBidirectionalVerification({
          repoPath,
          reproRelPath: reproRel,
          reproCode: hyp.repro_test_code,
          candidateDiff,
          baseline,
          checkFlakiness,
          repeatCount: this.settings.flakinessRepeatCount,
          timeoutSeconds: this.settings.sandboxTimeoutSeconds,
          e2bRunner: e2bVerifyRunner,
        });

        if (!ver.verified) {
          this.log("warn", `[verify] rejected: ${ver.rejection_reason}`, "verify");
          rejectionFeedback = ver.rejection_reason;
          if (retry + 1 >= this.settings.maxRetries) {
            this.stage(4, "Bi-Directional Verification & Critic", "failed", ver.rejection_reason);
          }
          continue;
        }

        this.log(
          "success",
          "[verify] Bi-Directional Proof PASSED (Before: FAIL -> After: PASS -> Suite: PASS -> Reverse: FAIL).",
          "verify"
        );

        // Diff Critic Review
        this.log("info", "Submitting passing patch to Second-Model Diff Critic...", "critic");
        const criticPrompt =
          `Bug Title: ${hyp.title}\nRoot Cause Hypothesis: ${hyp.root_cause_hypothesis}\n\n` +
          `Execution Trace:\n${wrapUntrustedRepoData("sbfl_trace", trace.coverageSummary)}\n\n` +
          `Reproduction Test:\n${wrapUntrustedRepoData("repro_test", hyp.repro_test_code)}\n\n` +
          `Candidate Git Diff:\n${wrapUntrustedRepoData("candidate_diff", candidateDiff)}\n\n` +
          `Verify that this patch fixes the genuine root cause without symptom band-aids.`;

        let review: CriticReview;
        try {
          review = await this.router.invokeStructured<CriticReview>({
            role: "critic",
            schema: CRITIC_REVIEW_SCHEMA,
            systemInstruction: CRITIC_SYSTEM_PROMPT,
            prompt: criticPrompt,
            tokenTracker: this.tokenTracker,
            onTokenUpdate: this.emitTokenUsage,
            onRetry: (m) => this.log("warn", m, "retry"),
            isCancelled: this.isCancelled,
          });
        } catch (err) {
          if (err instanceof AuditCancelledError) {
            return {
              status: "cancelled",
              error: err.message,
              bundlePatch,
              tokenUsage: this.tokenTracker.snapshot(),
              verifiedBugs,
            };
          }
          if (err instanceof BudgetExceededError) {
            this.log("warn", err.message, "budget");
            break;
          }
          throw err;
        }

        if (!review.approved) {
          const reason = `Diff Critic rejected patch: ${review.rationale} | Required fixes: ${review.required_fixes}`;
          this.log("warn", `[critic] rejected: ${reason}`, "critic");
          rejectionFeedback = reason;
          if (retry + 1 >= this.settings.maxRetries) {
            this.stage(4, "Bi-Directional Verification & Critic", "failed", reason);
          }
          continue;
        }

        // Sequential cumulative commit
        try {
          bundlePatch = await applyAndCommitVerifiedPatch(
            repoPath,
            candidateDiff,
            `fix(audit): ${hyp.title.slice(0, 72)}`,
            baseSha
          );
          this.emitEvent("bundle_updated", { bundle_patch: bundlePatch });
          index.build();
          repoMap = index.getRepoMap(120);
          if (this.settings.sandboxMode === "e2b") {
            const refreshRunner = new E2BSandboxRunner(this.settings);
            const sbx = await refreshRunner.createIsolatedSandbox({
              repoPath,
              ecosystem: index.ecosystem,
            });
            try {
              baseline = await detectBaseline(
                repoPath,
                index.ecosystem,
                this.settings.sandboxTimeoutSeconds,
                { runner: refreshRunner, sandbox: sbx }
              );
            } finally {
              await sbx.kill().catch(() => undefined);
            }
          } else {
            baseline = await detectBaseline(
              repoPath,
              index.ecosystem,
              this.settings.sandboxTimeoutSeconds
            );
          }
        } catch (seqErr) {
          this.log(
            "warn",
            `Sequential branch commit notice: ${seqErr instanceof Error ? seqErr.message : String(seqErr)}`,
            "verify"
          );
        }

        const report: VerifiedBugReport = {
          bug_id: crypto.randomUUID().slice(0, 8),
          title: hyp.title,
          summary: hyp.summary,
          severity: review.severity || hyp.severity,
          file_path: hyp.file_path,
          target_symbol: hyp.target_symbol,
          root_cause: hyp.root_cause_hypothesis,
          patch_diff: candidateDiff,
          repro_test_path: reproRel,
          repro_test_code: hyp.repro_test_code,
          suspicious_lines: trace.suspiciousLocations.slice(0, 12),
          proof_timeline: {
            before_patch: ver.before_patch ?? null,
            after_patch: ver.after_patch ?? null,
            existing_suite: ver.existing_suite ?? null,
            reverse_check: ver.reverse_check ?? null,
            flaky_mode: ver.flaky_mode,
            repeat_count: ver.repeat_count,
          },
          critic_rationale: review.rationale,
          attempts: retry + 1,
          flaky_mode: ver.flaky_mode,
          repeat_count: ver.repeat_count,
        };

        verifiedBugs.push(report);
        this.emitEvent("bug_verified", report as unknown as Record<string, unknown>);
        this.log("success", `[critic] Verified Bug #${verifiedBugs.length}: ${report.title}`, "critic");
        this.stage(4, "Bi-Directional Verification & Critic", "completed", `Verified bug: ${report.title}`, {
          verified_count: verifiedBugs.length,
        });
        break;
      }
    }

    return {
      status: "completed",
      error: "",
      bundlePatch,
      tokenUsage: this.tokenTracker.snapshot(),
      verifiedBugs,
    };
  }

  private async auditSingleTarget(opts: {
    target: RankedTarget;
    repoPath: string;
    index: CodebaseIndex;
    allPublicEps: Array<{ name: string }>;
    repoMap: string;
    recentGit: string;
    runHypothesis: boolean;
    baseline: BaselineResult;
    reproRel: string;
  }): Promise<{ hypothesis: BugHypothesis; checkFlakiness: boolean } | null> {
    const t0 = Date.now();
    const fileSyms = opts.index.getFileSymbols(opts.target.file_path);
    const findingsTxt =
      opts.target.findings
        .slice(0, 15)
        .map((f) => `- [${f.tool}/${f.severity}] L${f.line} ${f.rule_id}: ${f.message}`)
        .join("\n") || "(None)";
    const symTxt =
      fileSyms
        .slice(0, 35)
        .map(
          (s) =>
            `- ${s.is_public ? "PUB" : "INT"} ${s.kind} ${s.qualified_name} (L${s.start_line}-L${s.end_line}): ${s.signature}`
        )
        .join("\n") || "(No symbols extracted)";

    const scoutPrompt =
      `Target File: ${opts.target.file_path}\n` +
      `Reasons Ranked: ${opts.target.reasons.join(", ")}\n\n` +
      `Static Findings:\n${wrapUntrustedRepoData("static_findings", findingsTxt)}\n\n` +
      `File Symbols:\n${wrapUntrustedRepoData("file_symbols", symTxt)}\n\n` +
      `Recent Repo Commits:\n${wrapUntrustedRepoData("git_log", opts.recentGit)}\n\n` +
      `Select up to 6 code windows (max ${this.settings.maxFileWindowLines} lines each) to inspect.`;

    const plan = await this.router.invokeStructured<ScoutTriagePlan>({
      role: "scout",
      schema: SCOUT_SCHEMA,
      systemInstruction: SCOUT_SYSTEM_PROMPT,
      prompt: scoutPrompt,
      tokenTracker: this.tokenTracker,
      onTokenUpdate: this.emitTokenUsage,
      onRetry: (m) => this.log("warn", m, "retry"),
      isCancelled: this.isCancelled,
    });

    if (opts.target.findings.length === 0 && !plan.worth_deep_audit) {
      const elapsed = Math.round(((Date.now() - t0) / 1000) * 100) / 100;
      this.log("info", `[audit] ${opts.target.file_path} skipped deep reasoning in ${elapsed}s`, "audit");
      return null;
    }

    const windows = plan.windows?.length
      ? plan.windows.slice(0, 6)
      : [
          {
            file_path: opts.target.file_path,
            start_line: 1,
            end_line: this.settings.maxFileWindowLines,
          },
        ];

    const windowSnippets: string[] = [];
    for (const win of windows) {
      try {
        const res = readFileWindow(
          opts.repoPath,
          win.file_path,
          win.start_line,
          win.end_line,
          this.settings.maxFileWindowLines
        );
        windowSnippets.push(
          `### ${res.file_path} (L${res.start_line}-L${res.end_line} of ${res.total_lines})\n` +
            wrapUntrustedRepoData(`${res.file_path}:L${res.start_line}-L${res.end_line}`, res.content)
        );
      } catch (err) {
        this.log("warn", `Skipped window ${win.file_path}: ${String(err)}`, "audit");
      }
    }

    const searchSnippets: string[] = [];
    for (const q of (plan.search_queries ?? []).slice(0, 3)) {
      const hits = searchCode(opts.repoPath, q, 12);
      if (hits.length) {
        searchSnippets.push(
          `Search \`${q}\`:\n` +
            wrapUntrustedRepoData(
              "search_hits",
              hits.map((h) => `  ${h.file_path}:${h.line}: ${h.text}`).join("\n")
            )
        );
      }
    }

    const publicEps = opts.index.getPublicEntrypoints([opts.target.file_path], 12);
    const semanticSpec = opts.index.getSemanticSpecContext(opts.target.file_path);

    const hypothesisNote = opts.runHypothesis
      ? "\nEdge-Case Fuzzing Enabled: test boundary, empty, extreme, negative, null/undefined, or property-style randomized inputs where relevant."
      : "";

    const auditorPrompt =
      `Target File: ${opts.target.file_path}\n` +
      `Ecosystem: ${opts.baseline.ecosystem}\n` +
      `Detected Test Runner: ${opts.baseline.testRunner} (command: ${opts.baseline.testCommand})\n` +
      `Scout Triage Notes: ${wrapUntrustedRepoData("scout_notes", plan.triage_notes)}\n\n` +
      `Public Entrypoints:\n${wrapUntrustedRepoData(
        "public_entrypoints",
        publicEps.map((ep) => `- ${ep.qualified_name} (${ep.signature})`).join("\n") || "(check repo map)"
      )}\n\n` +
      `Documented Intent & Semantic Specs:\n${wrapUntrustedRepoData("semantic_spec", semanticSpec)}\n\n` +
      `Repository Map Excerpt:\n${wrapUntrustedRepoData("repo_map", opts.repoMap.slice(0, 3000))}\n\n` +
      `Static Findings:\n${wrapUntrustedRepoData("static_findings", findingsTxt)}\n\n` +
      `Bounded Source Windows:\n${windowSnippets.join("\n\n")}\n\n` +
      (searchSnippets.length ? `Code Search Results:\n${searchSnippets.join("\n")}\n\n` : "") +
      `Identify ONE real bug and write \`${opts.reproRel}\` invoking a PUBLIC entrypoint.${hypothesisNote} ` +
      `If no genuine bug exists in these windows, set found_bug=false.`;

    const hyp = await this.router.invokeStructured<BugHypothesis>({
      role: "reasoning",
      schema: BUG_HYPOTHESIS_SCHEMA,
      systemInstruction: AUDITOR_SYSTEM_PROMPT,
      prompt: auditorPrompt,
      tokenTracker: this.tokenTracker,
      onTokenUpdate: this.emitTokenUsage,
      onRetry: (m) => this.log("warn", m, "retry"),
      isCancelled: this.isCancelled,
    });

    const elapsed = Math.round(((Date.now() - t0) / 1000) * 100) / 100;
    if (!hyp.found_bug) {
      this.log("info", `[audit] ${opts.target.file_path} done in ${elapsed}s (no bug found).`, "audit");
      return null;
    }

    const gate = checkPublicEntrypointGate(hyp.repro_test_code, hyp.target_symbol, opts.allPublicEps);
    if (!gate.ok) {
      this.log(
        "warn",
        `[audit] ${opts.target.file_path} — Public Entry-Point Gate rejected '${hyp.title}': ${gate.error}`,
        "audit"
      );
      return null;
    }

    let probeExit = 0;
    if (this.settings.sandboxMode === "e2b") {
      const e2bRunner = new E2BSandboxRunner(this.settings);
      const sbx = await e2bRunner.createIsolatedSandbox({
        repoPath: opts.repoPath,
        ecosystem: opts.baseline.ecosystem,
      });
      try {
        const probe = await runReproTest({
          repoPath: opts.repoPath,
          reproRelPath: opts.reproRel,
          reproCode: hyp.repro_test_code,
          baseline: opts.baseline,
          timeoutSeconds: this.settings.sandboxTimeoutSeconds,
          e2b: { runner: e2bRunner, sandbox: sbx },
        });
        probeExit = probe.result.exitCode;
      } finally {
        await sbx.kill().catch(() => undefined);
      }
    } else {
      const probeDir = fs.mkdtempSync(path.join(os.tmpdir(), "audit_probe_"));
      try {
        fs.cpSync(opts.repoPath, probeDir, { recursive: true });
        const probe = await runReproTest({
          repoPath: probeDir,
          reproRelPath: opts.reproRel,
          reproCode: hyp.repro_test_code,
          baseline: opts.baseline,
          timeoutSeconds: this.settings.sandboxTimeoutSeconds,
        });
        probeExit = probe.result.exitCode;
      } finally {
        fs.rmSync(probeDir, { recursive: true, force: true });
      }
    }

    if (probeExit !== 1) {
      this.log(
        "warn",
        `[audit] ${opts.target.file_path} — Fail-First Gate discarded '${hyp.title}' (exit=${probeExit}).`,
        "audit"
      );
      return null;
    }

    const checkFlakiness =
      Boolean(hyp.suspected_concurrency) ||
      isSuspectedConcurrencyBug(
        hyp.title,
        hyp.summary,
        hyp.root_cause_hypothesis,
        hyp.repro_test_code
      );

    this.log(
      "success",
      `[audit] ${opts.target.file_path} — Fail-First confirmed '${hyp.title}' (${hyp.severity}) via \`${hyp.target_symbol}\`!`,
      "audit"
    );

    return { hypothesis: hyp, checkFlakiness };
  }
}
