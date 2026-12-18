import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import type { Sandbox } from "e2b";
import { isTestFile } from "./analysis.ts";
import type { E2BSandboxRunner } from "./e2bRunner.ts";
import type { CodeEdit } from "./models.ts";

const execFileAsync = promisify(execFile);

const SECRET_KEY_FRAGMENTS = [
  "API_KEY",
  "SECRET",
  "SECRET_KEY",
  "ACCESS_KEY",
  "AUTH_TOKEN",
  "PRIVATE_KEY",
  "GEMINI",
  "GOOGLE_API",
];

export function sanitizeSandboxEnv(extraEnv?: Record<string, string>): Record<string, string> {
  const clean: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v === undefined) continue;
    const upper = k.toUpperCase();
    if (SECRET_KEY_FRAGMENTS.some((frag) => upper.includes(frag))) {
      continue;
    }
    clean[k] = v;
  }
  if (extraEnv) {
    for (const [k, v] of Object.entries(extraEnv)) {
      clean[k] = v;
    }
  }
  return clean;
}

export interface SandboxCommandResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  durationSeconds: number;
}

export type TestRunnerKind = "vitest" | "jest" | "npm" | "node-test" | "pytest" | "unittest";

export interface BaselineResult {
  ecosystem: "python" | "node";
  testRunner: TestRunnerKind;
  testCommand: string;
  passed: number;
  failed: number;
  skipped: number;
  passingTests: string[];
  failingTests: string[];
  durationSeconds: number;
  hasPytest: boolean;
  usesTypeScript?: boolean;
}

export interface SuspiciousLocation {
  file_path: string;
  line: number;
  suspiciousness: number;
}

export interface ExecutionTrace {
  suspiciousLocations: SuspiciousLocation[];
  coverageSummary: string;
  tracebackExcerpt: string;
}

export interface DiffAuditResult {
  valid: boolean;
  violations: string[];
  modified_files: string[];
  added_lines_count: number;
  removed_lines_count: number;
}

export interface VerificationStepOutcome {
  name: string;
  expected: "FAIL" | "PASS";
  actual: "FAIL" | "PASS" | "ERROR";
  passed_gate: boolean;
  exit_code: number;
  duration_seconds: number;
  output_excerpt: string;
  runs_total: number;
  runs_passed: number;
  runs_failed: number;
}

export interface VerificationResult {
  verified: boolean;
  diff_audit: DiffAuditResult;
  before_patch?: VerificationStepOutcome;
  after_patch?: VerificationStepOutcome;
  existing_suite?: VerificationStepOutcome;
  reverse_check?: VerificationStepOutcome;
  flaky_mode: boolean;
  repeat_count: number;
  rejection_reason: string;
}

const FORBIDDEN_ADDED_PATTERNS: Array<[RegExp, string]> = [
  [/@pytest\.mark\.skip\b/, "Added @pytest.mark.skip"],
  [/@pytest\.mark\.skipif\b/, "Added @pytest.mark.skipif"],
  [/@pytest\.mark\.xfail\b/, "Added @pytest.mark.xfail"],
  [/@unittest\.skip\b/, "Added @unittest.skip"],
  [/\bpytest\.skip\(/, "Added runtime pytest.skip()"],
  [/#\s*noqa\b/i, "Added # noqa linter suppression"],
  [/#\s*type:\s*ignore\b/i, "Added # type: ignore suppression"],
  [/#\s*pragma:\s*no cover\b/i, "Added # pragma: no cover"],
  [/@ts-ignore\b/, "Added @ts-ignore suppression"],
  [/@ts-expect-error\b/, "Added @ts-expect-error suppression"],
  [/eslint-disable/, "Added eslint-disable suppression"],
];

const BARE_EXCEPT_RE = /^\s*except(?:\s+Exception|\s+BaseException)?\s*:\s*(?:#.*)?$/;
const SILENT_BODY_RE = /^\s*(?:pass|\.\.\.)\s*(?:#.*)?$/;
const CONCURRENCY_SIGNAL_RE =
  /\b(?:asyncio|threading|multiprocessing|concurrent\.futures|ThreadPoolExecutor|ProcessPoolExecutor|Lock|RLock|Semaphore|Event|Condition|race|deadlock|flaky|time\.sleep|Promise\.all|setTimeout)\b/i;

export function isSuspectedConcurrencyBug(...texts: string[]): boolean {
  return CONCURRENCY_SIGNAL_RE.test(texts.filter(Boolean).join("\n"));
}

export function normalizeDiffHash(diffText: string): string {
  const sig = diffText
    .split(/\r?\n/)
    .map((l) => l.replace(/\s+$/, ""))
    .filter(
      (l) =>
        (l.startsWith("+++") || l.startsWith("---") || l.startsWith("+") || l.startsWith("-")) &&
        !l.startsWith("+++ b/") &&
        !l.startsWith("--- a/")
    );
  const payload = sig.length > 0 ? sig.join("\n") : diffText.trim();
  return crypto.createHash("sha256").update(payload, "utf-8").digest("hex");
}

export function validatePatchDiff(diffText: string): DiffAuditResult {
  const cleaned = diffText.trim();
  if (!cleaned) {
    return {
      valid: false,
      violations: ["Candidate patch diff is empty."],
      modified_files: [],
      added_lines_count: 0,
      removed_lines_count: 0,
    };
  }

  const lines = cleaned.split(/\r?\n/);
  const violations: string[] = [];
  const modifiedFiles: string[] = [];
  let addedCount = 0;
  let removedCount = 0;
  let currentFile = "";
  let hunkAdded: string[] = [];

  const checkHunkAdded = (file: string, added: string[]) => {
    for (let i = 0; i < added.length; i += 1) {
      const ln = added[i];
      if (BARE_EXCEPT_RE.test(ln)) {
        const next = added[i + 1] ?? "";
        if (SILENT_BODY_RE.test(next)) {
          violations.push(
            `Anti-cheat violation in ${file}: added silent exception swallow \`${ln.trim()}; ${next.trim()}\``
          );
        }
      }
    }
  };

  for (const raw of lines) {
    if (raw.startsWith("diff --git ")) {
      if (currentFile) checkHunkAdded(currentFile, hunkAdded);
      hunkAdded = [];
      const m = /^diff --git a\/(.+?) b\/(.+)$/.exec(raw);
      currentFile = (m ? m[2] : raw.slice("diff --git ".length)).replace(/\\/g, "/").replace(/^\.\//, "");
      if (!modifiedFiles.includes(currentFile)) modifiedFiles.push(currentFile);
      if (isTestFile(currentFile)) {
        violations.push(`Anti-cheat violation: patch modifies or deletes test file '${currentFile}'.`);
      }
      continue;
    }
    if (raw.startsWith("--- /dev/null")) continue;
    if (raw.startsWith("+++ /dev/null")) {
      if (currentFile) {
        violations.push(`Anti-cheat violation: patch deletes file '${currentFile}'.`);
      }
      continue;
    }
    if (raw.startsWith("+++ ")) {
      const rel = raw.replace(/^\+\+\+\s+(?:b\/)?/, "").replace(/\\/g, "/").replace(/^\.\//, "");
      if (rel && rel !== "/dev/null") {
        currentFile = rel;
        if (!modifiedFiles.includes(currentFile)) modifiedFiles.push(currentFile);
        if (isTestFile(currentFile)) {
          violations.push(`Anti-cheat violation: patch modifies or deletes test file '${currentFile}'.`);
        }
      }
      continue;
    }
    if (raw.startsWith("--- ") || raw.startsWith("index ") || raw.startsWith("@@")) {
      if (raw.startsWith("@@") && currentFile) {
        checkHunkAdded(currentFile, hunkAdded);
        hunkAdded = [];
      }
      continue;
    }
    if (!currentFile) continue;
    if (raw.startsWith("+")) {
      addedCount += 1;
      const val = raw.slice(1);
      hunkAdded.push(val);
      for (const [pat, reason] of FORBIDDEN_ADDED_PATTERNS) {
        if (pat.test(val)) {
          violations.push(
            `Anti-cheat violation in ${currentFile}: ${reason} -> \`${val.trim()}\``
          );
        }
      }
    } else if (raw.startsWith("-")) {
      removedCount += 1;
    }
  }
  if (currentFile) checkHunkAdded(currentFile, hunkAdded);

  if (modifiedFiles.length === 0) {
    violations.push("Invalid unified diff or zero file hunks.");
  } else if (addedCount === 0 && removedCount === 0) {
    violations.push("Patch makes zero line changes.");
  }

  return {
    valid: violations.length === 0,
    violations,
    modified_files: modifiedFiles,
    added_lines_count: addedCount,
    removed_lines_count: removedCount,
  };
}

export async function buildDiffFromEdits(
  repoPath: string,
  edits: CodeEdit[]
): Promise<{ diff: string; error: string }> {
  if (!edits || edits.length === 0) {
    return { diff: "", error: "No edits provided." };
  }

  const root = path.resolve(repoPath);
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "audit_diff_"));
  try {
    const fileContents = new Map<string, string>();
    for (const edit of edits) {
      const rel = edit.file_path.replace(/\\/g, "/").replace(/^\.\//, "");
      if (isTestFile(rel)) {
        return { diff: "", error: `Anti-cheat rejection: cannot edit test file '${rel}'.` };
      }
      const target = path.resolve(root, rel);
      if (!target.startsWith(root + path.sep) && target !== root) {
        return { diff: "", error: `Path traversal blocked: ${rel}` };
      }
      if (!fs.existsSync(target) || !fs.statSync(target).isFile()) {
        return { diff: "", error: `Target file does not exist: ${rel}` };
      }

      if (!fileContents.has(rel)) {
        fileContents.set(rel, fs.readFileSync(target, "utf-8"));
      }
      let current = fileContents.get(rel)!;
      if (!current.includes(edit.search_block)) {
        const normSearch = edit.search_block
          .split(/\r?\n/)
          .map((l) => l.replace(/\s+$/, ""))
          .join("\n");
        const normCurrent = current
          .split(/\r?\n/)
          .map((l) => l.replace(/\s+$/, ""))
          .join("\n");
        if (!normCurrent.includes(normSearch)) {
          return { diff: "", error: `search_block not found verbatim in ${rel}.` };
        }
        current = normCurrent.replace(normSearch, edit.replace_block);
      } else {
        const firstIdx = current.indexOf(edit.search_block);
        const secondIdx = current.indexOf(edit.search_block, firstIdx + 1);
        if (secondIdx !== -1) {
          return {
            diff: "",
            error: `search_block matched multiple locations in ${rel}; include more context.`,
          };
        }
        current = current.replace(edit.search_block, edit.replace_block);
      }
      fileContents.set(rel, current);
    }

    const diffChunks: string[] = [];
    for (const [rel, newText] of fileContents.entries()) {
      const origFile = path.join(root, rel);
      const patchedFile = path.join(tmpRoot, rel);
      fs.mkdirSync(path.dirname(patchedFile), { recursive: true });
      fs.writeFileSync(patchedFile, newText.endsWith("\n") ? newText : `${newText}\n`, "utf-8");

      let rawDiff = "";
      try {
        const res = await execFileAsync(
          "git",
          ["diff", "--no-index", "--", origFile, patchedFile],
          { timeout: 10_000 }
        );
        rawDiff = res.stdout;
      } catch (err) {
        const e = err as { code?: number; stdout?: string };
        if (e.code === 1 && typeof e.stdout === "string") {
          rawDiff = e.stdout;
        }
      }
      if (rawDiff.trim()) {
        const normalized = rawDiff
          .replace(/^diff --git .*$/m, `diff --git a/${rel} b/${rel}`)
          .replace(/^--- .*$/m, `--- a/${rel}`)
          .replace(/^\+\+\+ .*$/m, `+++ b/${rel}`);
        diffChunks.push(normalized.trimEnd());
      }
    }

    return { diff: diffChunks.length ? `${diffChunks.join("\n")}\n` : "", error: "" };
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

export function checkPublicEntrypointGate(
  reproCode: string,
  targetSymbol: string,
  publicSymbols: Array<{ name: string }>
): { ok: boolean; error: string } {
  if (!reproCode.trim()) {
    return { ok: false, error: "Reproduction test code is empty." };
  }
  const leaf = (targetSymbol || "").split(".").pop() ?? "";
  if (leaf.startsWith("_")) {
    return { ok: false, error: `Target symbol '${targetSymbol}' is private (_-prefixed).` };
  }
  const hasTestDef =
    /\b(?:async\s+)?def\s+test_[A-Za-z0-9_]*\s*\(/.test(reproCode) ||
    /\b(?:test|it)\s*\(/.test(reproCode);
  if (!hasTestDef) {
    return {
      ok: false,
      error: "Reproduction test must define at least one test_* function (or test/it block).",
    };
  }
  if (publicSymbols.length > 0 && leaf) {
    const known = new Set(publicSymbols.map((s) => s.name));
    const referencesAny =
      known.has(leaf)
        ? new RegExp(`\\b${leaf.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`).test(reproCode)
        : publicSymbols.some((s) =>
            new RegExp(`\\b${s.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`).test(reproCode)
          );
    if (!referencesAny) {
      return {
        ok: false,
        error: "Repro test does not reference any indexed public entrypoint.",
      };
    }
  }
  return { ok: true, error: "" };
}

function copyRepoForSandbox(srcRepo: string, dstRepo: string): void {
  fs.mkdirSync(dstRepo, { recursive: true });
  for (const entry of fs.readdirSync(srcRepo, { withFileTypes: true })) {
    const low = entry.name.toLowerCase();
    if (
      entry.name === ".venv" ||
      entry.name === "__pycache__" ||
      entry.name === ".pytest_cache" ||
      low === ".env" ||
      (low.startsWith(".env.") && low !== ".env.example")
    ) {
      continue;
    }
    const src = path.join(srcRepo, entry.name);
    const dst = path.join(dstRepo, entry.name);
    if (entry.name === "node_modules" && entry.isDirectory()) {
      try {
        fs.symlinkSync(src, dst, "dir");
      } catch {
        copyRepoForSandbox(src, dst);
      }
      continue;
    }
    if (entry.isDirectory()) {
      copyRepoForSandbox(src, dst);
    } else if (entry.isFile()) {
      fs.copyFileSync(src, dst);
    }
  }
}

async function execShellSandbox(
  cmd: string,
  args: string[],
  cwd: string,
  timeoutMs: number
): Promise<SandboxCommandResult> {
  const start = Date.now();
  try {
    const { stdout, stderr } = await execFileAsync(cmd, args, {
      cwd,
      env: sanitizeSandboxEnv({ PYTHONPATH: cwd }),
      timeout: timeoutMs,
      maxBuffer: 8 * 1024 * 1024,
    });
    return {
      exitCode: 0,
      stdout: stdout ?? "",
      stderr: stderr ?? "",
      durationSeconds: Math.round(((Date.now() - start) / 1000) * 1000) / 1000,
    };
  } catch (err) {
    const e = err as { code?: number | string; stdout?: string; stderr?: string; killed?: boolean };
    const exitCode = typeof e.code === "number" ? e.code : e.killed ? 124 : 1;
    return {
      exitCode,
      stdout: e.stdout ?? "",
      stderr: e.stderr ?? (err instanceof Error ? err.message : String(err)),
      durationSeconds: Math.round(((Date.now() - start) / 1000) * 1000) / 1000,
    };
  }
}

const PYTHON_RUNNER_SCRIPT = `
import importlib.util, json, os, sys, trace, traceback, types, unittest

if "pytest" not in sys.modules:
    m = types.ModuleType("pytest")
    class RaisesCtx:
        def __init__(self, expected):
            self.expected = expected
        def __enter__(self):
            return self
        def __exit__(self, exc_type, exc_val, tb):
            if exc_type is None:
                raise AssertionError(f"DID NOT RAISE {self.expected}")
            return issubclass(exc_type, self.expected)
    def raises(expected, *args, **kwargs):
        if args:
            fn = args[0]
            try:
                fn(*args[1:], **kwargs)
            except expected:
                return None
            raise AssertionError(f"DID NOT RAISE {expected}")
        return RaisesCtx(expected)
    class MarkProxy:
        def __getattr__(self, _name):
            return lambda *a, **kw: (lambda fn: fn)
    m.raises = raises
    m.mark = MarkProxy()
    m.fail = lambda msg="": (_ for _ in ()).throw(AssertionError(msg))
    m.skip = lambda msg="": None
    sys.modules["pytest"] = m

target = sys.argv[1]
trace_out = sys.argv[2] if len(sys.argv) > 2 else ""
repo_root = os.path.abspath(os.getcwd())
sys.path.insert(0, repo_root)

executed_lines = {}
def _tracer(frame, event, arg):
    if event == "line":
        raw_fn = frame.f_code.co_filename or ""
        if raw_fn.startswith("<") or not os.path.isfile(raw_fn):
            return _tracer
        fn = os.path.abspath(raw_fn)
        base = os.path.basename(fn)
        if (fn == repo_root or fn.startswith(repo_root + os.sep)) and not base.startswith(("test_", ".audit_")):
            rel = os.path.relpath(fn, repo_root).replace("\\\\", "/")
            executed_lines.setdefault(rel, set()).add(frame.f_lineno)
    return _tracer

spec = importlib.util.spec_from_file_location("audit_repro_mod", target)
mod = importlib.util.module_from_spec(spec)
failed = 0
passed = 0
tb_text = ""

if trace_out:
    sys.settrace(_tracer)
try:
    spec.loader.exec_module(mod)
    for name in sorted(dir(mod)):
        obj = getattr(mod, name)
        if name.startswith("test_") and callable(obj):
            try:
                obj()
                passed += 1
                print(f"PASSED {name}")
            except Exception:
                failed += 1
                tb_text += traceback.format_exc() + "\\n"
                print(f"FAILED {name}")
        elif isinstance(obj, type) and issubclass(obj, unittest.TestCase) and obj is not unittest.TestCase:
            suite = unittest.defaultTestLoader.loadTestsFromTestCase(obj)
            res = unittest.TextTestRunner(verbosity=2).run(suite)
            passed += res.testsRun - len(res.failures) - len(res.errors)
            failed += len(res.failures) + len(res.errors)
            for _, t in res.failures + res.errors:
                tb_text += t + "\\n"
except Exception:
    failed += 1
    tb_text += traceback.format_exc()
finally:
    if trace_out:
        sys.settrace(None)

if trace_out:
    with open(trace_out, "w", encoding="utf-8") as f:
        json.dump({
            "executed": {k: sorted(v) for k, v in executed_lines.items()},
            "traceback": tb_text[-3000:]
        }, f)

if tb_text:
    sys.stderr.write(tb_text)
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed > 0 or (passed == 0 and failed == 0) else 0)
`;

export interface E2BExecContext {
  runner: E2BSandboxRunner;
  sandbox: Sandbox;
}

async function runCommandInContext(
  cmd: string,
  args: string[],
  repoPath: string,
  timeoutMs: number,
  e2b?: E2BExecContext
): Promise<SandboxCommandResult> {
  if (e2b) {
    const quoted = [cmd, ...args]
      .map((a) => (/[^A-Za-z0-9_./:=+-]/.test(a) ? `'${a.replace(/'/g, "'\\''")}'` : a))
      .join(" ");
    return e2b.runner.execCommand(e2b.sandbox, quoted, undefined, timeoutMs);
  }
  return execShellSandbox(cmd, args, repoPath, timeoutMs);
}

async function writeFileInContext(
  repoPath: string,
  relPath: string,
  content: string,
  e2b?: E2BExecContext
): Promise<void> {
  if (e2b) {
    await e2b.sandbox.files.write([{ path: `/home/user/workspace/${relPath}`, data: content }]);
    return;
  }
  const abs = path.join(repoPath, relPath);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, "utf-8");
}

async function removeFileInContext(
  repoPath: string,
  relPath: string,
  e2b?: E2BExecContext
): Promise<void> {
  if (e2b) {
    await e2b.runner.execCommand(e2b.sandbox, `rm -f '${relPath.replace(/'/g, "'\\''")}'`);
    return;
  }
  const abs = path.join(repoPath, relPath);
  if (fs.existsSync(abs)) fs.unlinkSync(abs);
}

function detectNodeRunnerInfo(repoPath: string): {
  runner: "vitest" | "jest" | "npm" | "node-test";
  usesTypeScript: boolean;
} {
  let usesTypeScript = fs.existsSync(path.join(repoPath, "tsconfig.json"));
  const pkgPath = path.join(repoPath, "package.json");
  if (!fs.existsSync(pkgPath)) {
    return { runner: "node-test", usesTypeScript };
  }
  try {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf-8")) as {
      scripts?: Record<string, string>;
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    const allDeps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
    if ("typescript" in allDeps || "tsx" in allDeps || "ts-node" in allDeps) {
      usesTypeScript = true;
    }
    const testScript = String(pkg.scripts?.test ?? "").trim();
    const lowScript = testScript.toLowerCase();
    if ("vitest" in allDeps || lowScript.includes("vitest")) {
      return { runner: "vitest", usesTypeScript };
    }
    if ("jest" in allDeps || lowScript.includes("jest")) {
      return { runner: "jest", usesTypeScript };
    }
    if (
      testScript &&
      !lowScript.includes("no test specified") &&
      !lowScript.includes("node --test")
    ) {
      return { runner: "npm", usesTypeScript };
    }
  } catch {
    // ignore malformed package.json
  }
  return { runner: "node-test", usesTypeScript };
}

function parseNodeTestCounts(
  runner: "vitest" | "jest" | "npm" | "node-test",
  output: string,
  exitCode: number
): { passed: number; failed: number; skipped: number } {
  if (runner === "vitest") {
    const summaryLine = /Tests\s+([^\n]+)/i.exec(output)?.[1] ?? output;
    const p = /(\d+)\s+passed/i.exec(summaryLine);
    const f = /(\d+)\s+failed/i.exec(summaryLine);
    const s = /(\d+)\s+skipped/i.exec(summaryLine);
    if (p || f) {
      return {
        passed: p ? Number.parseInt(p[1], 10) : 0,
        failed: f ? Number.parseInt(f[1], 10) : 0,
        skipped: s ? Number.parseInt(s[1], 10) : 0,
      };
    }
  }
  if (runner === "jest") {
    const summaryLine = /Tests:\s+([^\n]+)/i.exec(output)?.[1] ?? output;
    const p = /(\d+)\s+passed/i.exec(summaryLine);
    const f = /(\d+)\s+failed/i.exec(summaryLine);
    const s = /(\d+)\s+skipped/i.exec(summaryLine);
    if (p || f) {
      return {
        passed: p ? Number.parseInt(p[1], 10) : 0,
        failed: f ? Number.parseInt(f[1], 10) : 0,
        skipped: s ? Number.parseInt(s[1], 10) : 0,
      };
    }
  }
  const passMatch = /(?:pass|passing|passed)\s+(\d+)|(\d+)\s+(?:passed|passing)/i.exec(output);
  const failMatch = /(?:fail|failing|failed)\s+(\d+)|(\d+)\s+(?:failed|failing)/i.exec(output);
  const skipMatch = /(?:skipped|skip)\s+(\d+)|(\d+)\s+skipped/i.exec(output);
  const passed = passMatch ? Number.parseInt(passMatch[1] || passMatch[2], 10) : exitCode === 0 ? 1 : 0;
  const failed = failMatch ? Number.parseInt(failMatch[1] || failMatch[2], 10) : exitCode === 0 ? 0 : 1;
  const skipped = skipMatch ? Number.parseInt(skipMatch[1] || skipMatch[2], 10) : 0;
  return { passed, failed, skipped };
}

function extractNodeTraceLocations(
  output: string,
  repoPath: string,
  reproRelPath: string
): SuspiciousLocation[] {
  const locs: SuspiciousLocation[] = [];
  const seen = new Set<string>();
  const normRoot = path.resolve(repoPath).replace(/\\/g, "/");
  const frameRe = /(?:file:\/\/)?([A-Za-z0-9_./\\-]+\.(?:[cm]?[jt]sx?)):(\d+)(?::\d+)?/g;
  let match: RegExpExecArray | null;
  while ((match = frameRe.exec(output)) !== null) {
    let fp = match[1].replace(/\\/g, "/");
    const ln = Number.parseInt(match[2], 10);
    if (!Number.isFinite(ln) || ln <= 0) continue;
    if (fp.includes("node_modules/") || fp.startsWith("node:")) continue;
    if (fp.startsWith(normRoot + "/")) fp = fp.slice(normRoot.length + 1);
    if (fp.startsWith("/home/user/workspace/")) fp = fp.slice("/home/user/workspace/".length);
    fp = fp.replace(/^\.\//, "");
    if (!fp || fp === reproRelPath || fp.startsWith("/")) continue;
    const key = `${fp}:${ln}`;
    if (seen.has(key)) continue;
    seen.add(key);
    locs.push({ file_path: fp, line: ln, suspiciousness: 0.85 });
    if (locs.length >= 12) break;
  }
  return locs;
}

export async function detectBaseline(
  repoPath: string,
  ecosystem: "python" | "node" | "mixed",
  timeoutSeconds = 45,
  e2b?: E2BExecContext
): Promise<BaselineResult> {
  const eco: "python" | "node" = ecosystem === "node" ? "node" : "python";
  const timeoutMs = timeoutSeconds * 1000;

  if (eco === "node") {
    const { runner, usesTypeScript } = detectNodeRunnerInfo(repoPath);
    let cmd = "node";
    let args = ["--test"];
    let label = "node --test";

    if (runner === "vitest") {
      cmd = "npx";
      args = ["--no-install", "vitest", "run"];
      label = "npx vitest run";
    } else if (runner === "jest") {
      cmd = "npx";
      args = ["--no-install", "jest", "--ci"];
      label = "npx jest --ci";
    } else if (runner === "npm") {
      cmd = "npm";
      args = ["test", "--silent"];
      label = "npm test";
    }

    const res = await runCommandInContext(cmd, args, repoPath, timeoutMs, e2b);
    const combined = `${res.stdout}\n${res.stderr}`;
    const counts = parseNodeTestCounts(runner, combined, res.exitCode);
    return {
      ecosystem: "node",
      testRunner: runner,
      testCommand: label,
      passed: counts.passed,
      failed: counts.failed,
      skipped: counts.skipped,
      passingTests: [],
      failingTests: [],
      durationSeconds: res.durationSeconds,
      hasPytest: false,
      usesTypeScript,
    };
  }

  const probe = await runCommandInContext("python3", ["-m", "pytest", "--version"], repoPath, 10_000, e2b);
  const hasPytest = probe.exitCode === 0;
  if (hasPytest) {
    const res = await runCommandInContext("python3", ["-m", "pytest", "-v", "--tb=short"], repoPath, timeoutMs, e2b);
    const out = `${res.stdout}\n${res.stderr}`;
    const p = /(\d+)\s+passed/.exec(out);
    const f = /(\d+)\s+failed/.exec(out);
    const s = /(\d+)\s+skipped/.exec(out);
    return {
      ecosystem: "python",
      testRunner: "pytest",
      testCommand: "python3 -m pytest -v --tb=short",
      passed: p ? Number.parseInt(p[1], 10) : 0,
      failed: f ? Number.parseInt(f[1], 10) : 0,
      skipped: s ? Number.parseInt(s[1], 10) : 0,
      passingTests: [],
      failingTests: [],
      durationSeconds: res.durationSeconds,
      hasPytest: true,
    };
  }

  let unittestArgs = ["-m", "unittest", "discover", "-v"];
  let res = await runCommandInContext("python3", unittestArgs, repoPath, timeoutMs, e2b);
  let out = `${res.stdout}\n${res.stderr}`;
  let ranMatch = /Ran\s+(\d+)\s+test/.exec(out);
  let ran = ranMatch ? Number.parseInt(ranMatch[1], 10) : 0;

  if (ran === 0 && res.exitCode === 0) {
    for (const subDir of ["tests", "test"]) {
      if (fs.existsSync(path.join(repoPath, subDir))) {
        const subArgs = ["-m", "unittest", "discover", "-s", subDir, "-v"];
        const subRes = await runCommandInContext("python3", subArgs, repoPath, timeoutMs, e2b);
        const subOut = `${subRes.stdout}\n${subRes.stderr}`;
        const subMatch = /Ran\s+(\d+)\s+test/.exec(subOut);
        const subRan = subMatch ? Number.parseInt(subMatch[1], 10) : 0;
        if (subRan > 0 || subRes.exitCode !== 0) {
          unittestArgs = subArgs;
          res = subRes;
          out = subOut;
          ran = subRan;
          break;
        }
      }
    }
  }

  const ok = res.exitCode === 0;
  return {
    ecosystem: "python",
    testRunner: "unittest",
    testCommand: `python3 ${unittestArgs.join(" ")}`,
    passed: ok ? ran : 0,
    failed: ok ? 0 : Math.max(1, ran),
    skipped: 0,
    passingTests: [],
    failingTests: [],
    durationSeconds: res.durationSeconds,
    hasPytest: false,
  };
}

export async function runReproTest(opts: {
  repoPath: string;
  reproRelPath: string;
  reproCode: string;
  baseline: BaselineResult;
  timeoutSeconds?: number;
  collectTrace?: boolean;
  e2b?: E2BExecContext;
}): Promise<{ result: SandboxCommandResult; trace?: ExecutionTrace }> {
  const timeoutMs = (opts.timeoutSeconds ?? 45) * 1000;
  await writeFileInContext(opts.repoPath, opts.reproRelPath, opts.reproCode, opts.e2b);

  if (opts.baseline.ecosystem === "node") {
    const usesNodeTestImport =
      /\bfrom\s+["']node:test["']|\brequire\(["']node:test["']\)/.test(opts.reproCode);
    let cmd = "node";
    let args = ["--test", opts.reproRelPath];
    if (!usesNodeTestImport && opts.baseline.testRunner === "vitest") {
      cmd = "npx";
      args = ["--no-install", "vitest", "run", opts.reproRelPath];
    } else if (!usesNodeTestImport && opts.baseline.testRunner === "jest") {
      cmd = "npx";
      args = ["--no-install", "jest", opts.reproRelPath, "--ci"];
    }

    const res = await runCommandInContext(cmd, args, opts.repoPath, timeoutMs, opts.e2b);
    let trace: ExecutionTrace | undefined;
    if (opts.collectTrace) {
      const combined = `${res.stdout}\n${res.stderr}`;
      const locs = extractNodeTraceLocations(combined, opts.repoPath, opts.reproRelPath);
      trace = {
        suspiciousLocations: locs,
        coverageSummary:
          locs.length > 0
            ? locs.map((l) => `${l.file_path}:L${l.line}`).join("\n")
            : `${opts.baseline.testRunner} execution trace`,
        tracebackExcerpt: combined.slice(-2500),
      };
    }
    return { result: res, trace };
  }

  if (opts.baseline.hasPytest && !opts.collectTrace) {
    const res = await runCommandInContext(
      "python3",
      ["-m", "pytest", opts.reproRelPath, "-v", "--tb=short"],
      opts.repoPath,
      timeoutMs,
      opts.e2b
    );
    return { result: res };
  }

  const traceRel = opts.collectTrace ? ".audit_trace.json" : "";
  const runnerRel = ".audit_py_runner.py";
  await writeFileInContext(opts.repoPath, runnerRel, PYTHON_RUNNER_SCRIPT, opts.e2b);
  try {
    const args = [runnerRel, opts.reproRelPath];
    if (traceRel) args.push(traceRel);
    const res = await runCommandInContext("python3", args, opts.repoPath, timeoutMs, opts.e2b);
    let trace: ExecutionTrace | undefined;
    if (opts.collectTrace) {
      const locs: SuspiciousLocation[] = [];
      let tb = `${res.stderr}\n${res.stdout}`.slice(-2500);
      const summaryLines: string[] = [];
      let rawTrace = "";
      if (opts.e2b) {
        try {
          rawTrace = await opts.e2b.sandbox.files.read(`/home/user/workspace/${traceRel}`);
        } catch {
          rawTrace = "";
        }
      } else {
        const traceAbs = path.join(opts.repoPath, traceRel);
        if (fs.existsSync(traceAbs)) {
          rawTrace = fs.readFileSync(traceAbs, "utf-8");
        }
      }
      if (rawTrace) {
        try {
          const parsed = JSON.parse(rawTrace) as {
            executed?: Record<string, number[]>;
            traceback?: string;
          };
          if (parsed.traceback) tb = parsed.traceback;
          for (const [fp, lineNums] of Object.entries(parsed.executed ?? {})) {
            summaryLines.push(`${fp}: lines ${lineNums.slice(0, 20).join(", ")}`);
            for (const ln of lineNums.slice(0, 8)) {
              locs.push({ file_path: fp, line: ln, suspiciousness: 0.85 });
            }
          }
        } catch {
          // ignore
        }
      }
      trace = {
        suspiciousLocations: locs.slice(0, 12),
        coverageSummary: summaryLines.join("\n") || "Executed repro test trace",
        tracebackExcerpt: tb,
      };
    }
    return { result: res, trace };
  } finally {
    await removeFileInContext(opts.repoPath, runnerRel, opts.e2b);
    if (traceRel) await removeFileInContext(opts.repoPath, traceRel, opts.e2b);
  }
}

async function applyGitPatchInContext(
  workdir: string,
  diffText: string,
  reverse = false,
  e2b?: E2BExecContext
): Promise<{ ok: boolean; error: string }> {
  const patchRel = ".audit_candidate.patch";
  const content = `${diffText.replace(/\n+$/, "")}\n`;
  await writeFileInContext(workdir, patchRel, content, e2b);
  const args = ["apply", "--whitespace=nowarn"];
  if (reverse) args.push("-R");
  args.push(patchRel);
  try {
    const res = await runCommandInContext("git", args, workdir, 20_000, e2b);
    if (res.exitCode === 0) return { ok: true, error: "" };
    return { ok: false, error: (res.stderr || res.stdout || "git apply failed").trim() };
  } finally {
    await removeFileInContext(workdir, patchRel, e2b);
  }
}

export async function runBidirectionalVerification(opts: {
  repoPath: string;
  reproRelPath: string;
  reproCode: string;
  candidateDiff: string;
  baseline: BaselineResult;
  checkFlakiness: boolean;
  repeatCount: number;
  timeoutSeconds: number;
  e2bRunner?: E2BSandboxRunner;
}): Promise<VerificationResult> {
  const diffAudit = validatePatchDiff(opts.candidateDiff);
  const effectiveRepeat = opts.checkFlakiness ? Math.max(2, opts.repeatCount) : 1;

  if (!diffAudit.valid) {
    return {
      verified: false,
      diff_audit: diffAudit,
      flaky_mode: opts.checkFlakiness,
      repeat_count: effectiveRepeat,
      rejection_reason: diffAudit.violations.join("; "),
    };
  }

  let e2bCtx: E2BExecContext | undefined;
  let tmpRoot = "";
  let verifyDir = path.resolve(opts.repoPath);

  if (opts.e2bRunner) {
    const sandbox = await opts.e2bRunner.createIsolatedSandbox({
      repoPath: verifyDir,
      ecosystem: opts.baseline.ecosystem,
    });
    e2bCtx = { runner: opts.e2bRunner, sandbox };
  } else {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "audit_verify_"));
    verifyDir = path.join(tmpRoot, "repo");
    copyRepoForSandbox(path.resolve(opts.repoPath), verifyDir);
  }

  try {
    const runStep = async (
      stepName: string,
      expected: "FAIL" | "PASS"
    ): Promise<VerificationStepOutcome> => {
      let runsPassed = 0;
      let runsFailed = 0;
      let runsError = 0;
      let totalDur = 0;
      let lastOut = "";
      let lastEc = 0;

      for (let i = 0; i < effectiveRepeat; i += 1) {
        const { result } = await runReproTest({
          repoPath: verifyDir,
          reproRelPath: opts.reproRelPath,
          reproCode: opts.reproCode,
          baseline: opts.baseline,
          timeoutSeconds: opts.timeoutSeconds,
          e2b: e2bCtx,
        });
        totalDur += result.durationSeconds;
        lastEc = result.exitCode;
        lastOut = `${result.stdout}\n${result.stderr}`.trim();
        if (result.exitCode === 0) runsPassed += 1;
        else if (result.exitCode === 1) runsFailed += 1;
        else runsError += 1;
      }

      const actual: "FAIL" | "PASS" | "ERROR" =
        expected === "PASS"
          ? runsPassed === effectiveRepeat && runsFailed === 0 && runsError === 0
            ? "PASS"
            : runsError > 0 && runsFailed === 0
            ? "ERROR"
            : "FAIL"
          : runsFailed >= 1 && runsError === 0
          ? "FAIL"
          : runsError > 0 && runsFailed === 0
          ? "ERROR"
          : "PASS";

      const passedGate = expected === "PASS" ? actual === "PASS" : actual === "FAIL";
      return {
        name: stepName,
        expected,
        actual,
        passed_gate: passedGate,
        exit_code: lastEc,
        duration_seconds: Math.round(totalDur * 1000) / 1000,
        output_excerpt: lastOut.slice(-2000),
        runs_total: effectiveRepeat,
        runs_passed: runsPassed,
        runs_failed: runsFailed,
      };
    };

    // 1. Before Patch -> MUST FAIL
    const beforeStep = await runStep("Before Patch", "FAIL");
    if (!beforeStep.passed_gate) {
      return {
        verified: false,
        diff_audit: diffAudit,
        before_patch: beforeStep,
        flaky_mode: opts.checkFlakiness,
        repeat_count: effectiveRepeat,
        rejection_reason: `Fail-First gate failed: repro test returned ${beforeStep.actual} (${beforeStep.runs_failed}/${effectiveRepeat} failed).`,
      };
    }

    // 2. Apply candidate patch & run After Patch -> MUST PASS
    const applied = await applyGitPatchInContext(verifyDir, opts.candidateDiff, false, e2bCtx);
    if (!applied.ok) {
      return {
        verified: false,
        diff_audit: diffAudit,
        before_patch: beforeStep,
        flaky_mode: opts.checkFlakiness,
        repeat_count: effectiveRepeat,
        rejection_reason: `Patch failed to apply cleanly: ${applied.error}`,
      };
    }

    const afterStep = await runStep("After Patch", "PASS");
    if (!afterStep.passed_gate) {
      return {
        verified: false,
        diff_audit: diffAudit,
        before_patch: beforeStep,
        after_patch: afterStep,
        flaky_mode: opts.checkFlakiness,
        repeat_count: effectiveRepeat,
        rejection_reason: opts.checkFlakiness
          ? `Candidate patch failed stability check (${afterStep.runs_passed}/${effectiveRepeat} passed).`
          : "Candidate patch did not make the reproduction test pass.",
      };
    }

    // 3. Existing suite regression check
    await removeFileInContext(verifyDir, opts.reproRelPath, e2bCtx);
    const suiteRes = await detectBaseline(
      verifyDir,
      opts.baseline.ecosystem,
      opts.timeoutSeconds,
      e2bCtx
    );
    const suiteOk = suiteRes.failed <= opts.baseline.failed;
    const suiteStep: VerificationStepOutcome = {
      name: "Existing Suite",
      expected: "PASS",
      actual: suiteOk ? "PASS" : "FAIL",
      passed_gate: suiteOk,
      exit_code: suiteOk ? 0 : 1,
      duration_seconds: suiteRes.durationSeconds,
      output_excerpt: `${suiteRes.passed} passed, ${suiteRes.failed} failed`,
      runs_total: 1,
      runs_passed: suiteOk ? 1 : 0,
      runs_failed: suiteOk ? 0 : 1,
    };
    if (!suiteStep.passed_gate) {
      return {
        verified: false,
        diff_audit: diffAudit,
        before_patch: beforeStep,
        after_patch: afterStep,
        existing_suite: suiteStep,
        flaky_mode: opts.checkFlakiness,
        repeat_count: effectiveRepeat,
        rejection_reason: `Regression detected in existing test suite (${suiteRes.failed} failed vs baseline ${opts.baseline.failed}).`,
      };
    }

    // 4. Reverse check -> revert patch & re-run repro -> MUST FAIL
    const reverted = await applyGitPatchInContext(verifyDir, opts.candidateDiff, true, e2bCtx);
    if (!reverted.ok) {
      return {
        verified: false,
        diff_audit: diffAudit,
        before_patch: beforeStep,
        after_patch: afterStep,
        existing_suite: suiteStep,
        flaky_mode: opts.checkFlakiness,
        repeat_count: effectiveRepeat,
        rejection_reason: `Reverse-check patch revert failed: ${reverted.error}`,
      };
    }

    const reverseStep = await runStep("Reverse Check", "FAIL");
    if (!reverseStep.passed_gate) {
      return {
        verified: false,
        diff_audit: diffAudit,
        before_patch: beforeStep,
        after_patch: afterStep,
        existing_suite: suiteStep,
        reverse_check: reverseStep,
        flaky_mode: opts.checkFlakiness,
        repeat_count: effectiveRepeat,
        rejection_reason:
          "Reverse check failed: reproduction test did not fail after reverting patch.",
      };
    }

    return {
      verified: true,
      diff_audit: diffAudit,
      before_patch: beforeStep,
      after_patch: afterStep,
      existing_suite: suiteStep,
      reverse_check: reverseStep,
      flaky_mode: opts.checkFlakiness,
      repeat_count: effectiveRepeat,
      rejection_reason: "",
    };
  } finally {
    if (e2bCtx) {
      await e2bCtx.sandbox.kill().catch(() => undefined);
    }
    if (tmpRoot) {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  }
}
