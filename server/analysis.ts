import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { promisify } from "node:util";
import { materializeSampleRepo } from "./samples.ts";

const execFileAsync = promisify(execFile);

export const IGNORED_DIRS = new Set([
  ".git",
  ".venv",
  "venv",
  "node_modules",
  "__pycache__",
  ".pytest_cache",
  ".mypy_cache",
  ".ruff_cache",
  ".audits",
  "dist",
  "build",
  ".next",
]);

const SOURCE_EXTENSIONS = new Set([".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"]);

export interface SymbolEntry {
  name: string;
  qualified_name: string;
  kind: "function" | "class" | "method";
  file_path: string;
  start_line: number;
  end_line: number;
  signature: string;
  docstring: string;
  is_public: boolean;
}

export interface StaticFinding {
  tool: string;
  rule_id: string;
  severity: string;
  file_path: string;
  line: number;
  message: string;
}

export interface FileHotspot {
  file_path: string;
  commit_count: number;
  insertions: number;
  deletions: number;
  total_churn: number;
  last_commit_sha: string;
  last_commit_message: string;
  recent_authors: string[];
  churn_score: number;
}

export interface RankedTarget {
  file_path: string;
  score: number;
  reasons: string[];
  findings: StaticFinding[];
  hotspot: FileHotspot | null;
  public_symbols: string[];
}

export interface FileWindowResult {
  file_path: string;
  start_line: number;
  end_line: number;
  total_lines: number;
  content: string;
}

export interface SearchHit {
  file_path: string;
  line: number;
  text: string;
}

export function isTestFile(relPath: string): boolean {
  const norm = relPath.replace(/\\/g, "/").replace(/^\.\//, "");
  const parts = norm.split("/");
  const base = parts[parts.length - 1] ?? "";
  if (parts.some((p) => p === "tests" || p === "test" || p === "__tests__")) {
    return true;
  }
  if (base.startsWith("test_") || base.endsWith("_test.py") || base === "conftest.py") {
    return true;
  }
  if (/\.(test|spec)\.(js|jsx|ts|tsx|mjs|cjs)$/i.test(base)) {
    return true;
  }
  return false;
}

async function runGit(args: string[], cwd: string, timeoutMs = 45_000): Promise<string> {
  const { stdout } = await execFileAsync("git", args, {
    cwd,
    timeout: timeoutMs,
    maxBuffer: 10 * 1024 * 1024,
  });
  return stdout.trim();
}

function copyDirFiltered(srcDir: string, dstDir: string): void {
  fs.mkdirSync(dstDir, { recursive: true });
  const entries = fs.readdirSync(srcDir, { withFileTypes: true });
  for (const entry of entries) {
    const low = entry.name.toLowerCase();
    if (
      entry.name === ".venv" ||
      entry.name === "venv" ||
      entry.name === "node_modules" ||
      entry.name === "__pycache__" ||
      entry.name === ".audits"
    ) {
      continue;
    }
    if (low === ".env" || (low.startsWith(".env.") && low !== ".env.example")) {
      continue;
    }
    const srcPath = path.join(srcDir, entry.name);
    const dstPath = path.join(dstDir, entry.name);
    if (entry.isDirectory()) {
      copyDirFiltered(srcPath, dstPath);
    } else if (entry.isFile()) {
      fs.copyFileSync(srcPath, dstPath);
    }
  }
}

function stripEnvFiles(rootDir: string): void {
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name !== ".git") walk(full);
      } else if (entry.isFile()) {
        const low = entry.name.toLowerCase();
        if (low === ".env" || (low.startsWith(".env.") && low !== ".env.example")) {
          try {
            fs.unlinkSync(full);
          } catch {
            // ignore
          }
        }
      }
    }
  };
  walk(rootDir);
}

export async function prepareTargetRepository(opts: {
  repoSource: string;
  destination: string;
  branch?: string | null;
  commitHash?: string | null;
  uploadsRoot?: string;
}): Promise<{ repoPath: string; headSha: string; branch: string; source: string }> {
  const dest = path.resolve(opts.destination);
  if (fs.existsSync(dest)) {
    fs.rmSync(dest, { recursive: true, force: true });
  }
  fs.mkdirSync(path.dirname(dest), { recursive: true });

  const trimmedSource = opts.repoSource.trim();
  const isSample = trimmedSource.startsWith("sample://");
  const isUpload = trimmedSource.startsWith("upload://");
  const isLocal =
    !isSample && !isUpload && fs.existsSync(trimmedSource) && fs.statSync(trimmedSource).isDirectory();

  const initLocalGitSnapshot = async () => {
    if (!fs.existsSync(path.join(dest, ".git"))) {
      await runGit(["init"], dest);
      await runGit(["config", "user.name", "Bug Auditor Agent"], dest);
      await runGit(["config", "user.email", "auditor@local.sandbox"], dest);
      await runGit(["add", "-A"], dest);
      try {
        await runGit(["commit", "-m", "Initial snapshot for autonomous audit"], dest);
      } catch {
        // Empty repo
      }
    }
  };

  if (isSample) {
    const sampleId = trimmedSource.slice("sample://".length).trim();
    if (!materializeSampleRepo(sampleId, dest)) {
      throw new Error(`Unknown sample repository '${sampleId}'.`);
    }
    await initLocalGitSnapshot();
  } else if (isUpload) {
    const uploadId = trimmedSource.slice("upload://".length).trim();
    if (!/^[a-zA-Z0-9_-]{4,64}$/.test(uploadId) || !opts.uploadsRoot) {
      throw new Error(`Invalid uploaded repository reference '${trimmedSource}'.`);
    }
    const uploadDir = path.resolve(opts.uploadsRoot, uploadId);
    if (!uploadDir.startsWith(path.resolve(opts.uploadsRoot) + path.sep) || !fs.existsSync(uploadDir)) {
      throw new Error(`Uploaded archive '${uploadId}' was not found or expired.`);
    }
    copyDirFiltered(uploadDir, dest);
    await initLocalGitSnapshot();
  } else if (isLocal) {
    copyDirFiltered(path.resolve(trimmedSource), dest);
    await initLocalGitSnapshot();
  } else {
    const cloneArgs = ["clone", "--depth", "50"];
    if (opts.branch) {
      cloneArgs.push("--branch", opts.branch);
    }
    cloneArgs.push(trimmedSource, dest);
    await execFileAsync("git", cloneArgs, {
      timeout: 60_000,
      maxBuffer: 10 * 1024 * 1024,
    });
    stripEnvFiles(dest);
  }

  if (opts.branch && !opts.commitHash) {
    try {
      await runGit(["checkout", opts.branch], dest);
    } catch {
      // ignore if already checked out
    }
  }

  if (opts.commitHash) {
    await runGit(["checkout", opts.commitHash], dest);
    await runGit(["checkout", "-B", "audit-baseline", opts.commitHash], dest);
    try {
      const refs = (await runGit(["for-each-ref", "--format=%(refname)"], dest)).split(/\r?\n/);
      for (const ref of refs) {
        const r = ref.trim();
        if (r && r !== "refs/heads/audit-baseline") {
          await runGit(["update-ref", "-d", r], dest).catch(() => undefined);
        }
      }
      await runGit(["remote", "remove", "origin"], dest).catch(() => undefined);
    } catch {
      // ignore
    }
  }

  await runGit(["config", "user.name", "Bug Auditor Agent"], dest);
  await runGit(["config", "user.email", "auditor@local.sandbox"], dest);
  await runGit(["checkout", "-B", "audit-verified-branch"], dest);

  let headSha = "uncommitted";
  let activeBranch = "audit-verified-branch";
  try {
    headSha = (await runGit(["rev-parse", "--short=12", "HEAD"], dest)) || "uncommitted";
    activeBranch = (await runGit(["rev-parse", "--abbrev-ref", "HEAD"], dest)) || activeBranch;
  } catch {
    // ignore
  }

  return {
    repoPath: dest,
    headSha,
    branch: activeBranch,
    source: trimmedSource,
  };
}

export async function applyAndCommitVerifiedPatch(
  repoPath: string,
  diffText: string,
  commitMessage: string,
  baseSha: string
): Promise<string> {
  const patchFile = path.join(repoPath, ".audit_verified_step.patch");
  fs.writeFileSync(patchFile, `${diffText.replace(/\n+$/, "")}\n`, "utf-8");
  try {
    await runGit(["apply", "--whitespace=nowarn", path.basename(patchFile)], repoPath, 20_000);
  } finally {
    if (fs.existsSync(patchFile)) {
      fs.unlinkSync(patchFile);
    }
  }
  await runGit(["add", "-A"], repoPath);
  const status = await runGit(["status", "--porcelain"], repoPath);
  if (status.trim()) {
    await runGit(["commit", "-m", commitMessage.slice(0, 72)], repoPath);
  }
  return runGit(["diff", baseSha, "HEAD"], repoPath);
}

export async function analyzeGitHotspots(
  repoPath: string,
  commitLimit = 20
): Promise<Map<string, FileHotspot>> {
  const aggregates = new Map<string, FileHotspot>();
  let raw = "";
  try {
    raw = await runGit(
      ["log", `-n`, String(commitLimit), "--numstat", "--format=__COMMIT__%h|%an|%s"],
      repoPath
    );
  } catch {
    return aggregates;
  }
  if (!raw) return aggregates;

  let sha = "";
  let author = "unknown";
  let msg = "";

  for (const line of raw.split(/\r?\n/)) {
    if (line.startsWith("__COMMIT__")) {
      const rest = line.slice("__COMMIT__".length);
      const [h, a, ...m] = rest.split("|");
      sha = h || "";
      author = a || "unknown";
      msg = m.join("|").slice(0, 120);
      continue;
    }
    const match = /^(\d+|-)\t(\d+|-)\t(.+)$/.exec(line);
    if (!match) continue;
    const ins = match[1] === "-" ? 0 : Number.parseInt(match[1], 10) || 0;
    const dels = match[2] === "-" ? 0 : Number.parseInt(match[2], 10) || 0;
    const rel = match[3].replace(/\\/g, "/");
    if (rel.split("/").some((p) => IGNORED_DIRS.has(p)) || isTestFile(rel)) {
      continue;
    }
    let item = aggregates.get(rel);
    if (!item) {
      item = {
        file_path: rel,
        commit_count: 0,
        insertions: 0,
        deletions: 0,
        total_churn: 0,
        last_commit_sha: sha,
        last_commit_message: msg,
        recent_authors: [],
        churn_score: 0,
      };
      aggregates.set(rel, item);
    }
    item.commit_count += 1;
    item.insertions += ins;
    item.deletions += dels;
    item.total_churn += ins + dels;
    if (!item.recent_authors.includes(author)) {
      item.recent_authors.push(author);
    }
  }

  let maxCommits = 1;
  let maxChurn = 1;
  for (const h of aggregates.values()) {
    if (h.commit_count > maxCommits) maxCommits = h.commit_count;
    if (h.total_churn > maxChurn) maxChurn = h.total_churn;
  }
  for (const h of aggregates.values()) {
    const freqNorm = h.commit_count / maxCommits;
    const churnNorm = h.total_churn / maxChurn;
    h.churn_score = Math.round((0.6 * freqNorm + 0.4 * churnNorm) * 10000) / 10000;
  }
  return aggregates;
}

export async function getRecentDiffSummary(repoPath: string, commitCount = 5): Promise<string> {
  try {
    const out = await runGit(
      ["log", `-n`, String(commitCount), "--oneline", "--stat"],
      repoPath
    );
    return out.slice(0, 2000) || "(No commits found)";
  } catch {
    return "(No git history available)";
  }
}

export class CodebaseIndex {
  repoPath: string;
  indexedFiles: string[] = [];
  symbolsByFile = new Map<string, SymbolEntry[]>();
  allSymbols: SymbolEntry[] = [];
  ecosystem: "python" | "node" | "mixed" = "python";

  constructor(repoPath: string) {
    this.repoPath = path.resolve(repoPath);
  }

  build(): { files_indexed: number; symbols_indexed: number; ecosystem: string } {
    this.indexedFiles = [];
    this.symbolsByFile.clear();
    this.allSymbols = [];

    let pyCount = 0;
    let jsCount = 0;

    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(full);
        } else if (entry.isFile()) {
          if (entry.name.endsWith(".d.ts")) continue;
          const ext = path.extname(entry.name).toLowerCase();
          if (!SOURCE_EXTENSIONS.has(ext)) continue;
          const rel = path.relative(this.repoPath, full).replace(/\\/g, "/");
          this.indexedFiles.push(rel);
          if (ext === ".py") pyCount += 1;
          else jsCount += 1;
          const syms = this.extractSymbols(rel, full, ext);
          this.symbolsByFile.set(rel, syms);
          this.allSymbols.push(...syms);
        }
      }
    };
    walk(this.repoPath);

    if (jsCount > pyCount) this.ecosystem = "node";
    else if (pyCount > 0 && jsCount > 0) this.ecosystem = "mixed";
    else this.ecosystem = "python";

    return {
      files_indexed: this.indexedFiles.length,
      symbols_indexed: this.allSymbols.length,
      ecosystem: this.ecosystem,
    };
  }

  private extractSymbols(relPath: string, fullPath: string, ext: string): SymbolEntry[] {
    let text = "";
    try {
      text = fs.readFileSync(fullPath, "utf-8");
    } catch {
      return [];
    }
    const lines = text.split(/\r?\n/);
    const syms: SymbolEntry[] = [];

    if (ext === ".py") {
      let currentClass: string | null = null;
      let classIndent = 0;
      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i];
        const classMatch = /^(\s*)class\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(line);
        if (classMatch) {
          classIndent = classMatch[1].length;
          currentClass = classMatch[2];
          syms.push({
            name: currentClass,
            qualified_name: currentClass,
            kind: "class",
            file_path: relPath,
            start_line: i + 1,
            end_line: Math.min(lines.length, i + 40),
            signature: line.trim(),
            docstring: this.readPythonDocstring(lines, i + 1),
            is_public: !currentClass.startsWith("_"),
          });
          continue;
        }
        const fnMatch = /^(\s*)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)/.exec(
          line
        );
        if (fnMatch) {
          const indent = fnMatch[1].length;
          const name = fnMatch[2];
          if (currentClass && indent <= classIndent) {
            currentClass = null;
          }
          const isMethod = Boolean(currentClass && indent > classIndent);
          const qName = isMethod ? `${currentClass}.${name}` : name;
          syms.push({
            name,
            qualified_name: qName,
            kind: isMethod ? "method" : "function",
            file_path: relPath,
            start_line: i + 1,
            end_line: Math.min(lines.length, i + 30),
            signature: line.trim(),
            docstring: this.readPythonDocstring(lines, i + 1),
            is_public: !name.startsWith("_"),
          });
        }
      }
    } else {
      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i];
        const exportFn = /^(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)/.exec(
          line
        );
        if (exportFn) {
          const name = exportFn[1];
          syms.push({
            name,
            qualified_name: name,
            kind: "function",
            file_path: relPath,
            start_line: i + 1,
            end_line: Math.min(lines.length, i + 30),
            signature: line.trim(),
            docstring: this.readJsDoc(lines, i),
            is_public: !name.startsWith("_"),
          });
          continue;
        }
        const classMatch = /^(?:export\s+(?:default\s+)?)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)/.exec(
          line
        );
        if (classMatch) {
          const name = classMatch[1];
          syms.push({
            name,
            qualified_name: name,
            kind: "class",
            file_path: relPath,
            start_line: i + 1,
            end_line: Math.min(lines.length, i + 50),
            signature: line.trim(),
            docstring: this.readJsDoc(lines, i),
            is_public: !name.startsWith("_"),
          });
          continue;
        }
        const arrowExport = /^export\s+(?:const|let)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?(?:<[^>]+>\s*)?\(/.exec(
          line
        );
        if (arrowExport) {
          const name = arrowExport[1];
          syms.push({
            name,
            qualified_name: name,
            kind: "function",
            file_path: relPath,
            start_line: i + 1,
            end_line: Math.min(lines.length, i + 30),
            signature: line.trim(),
            docstring: this.readJsDoc(lines, i),
            is_public: !name.startsWith("_"),
          });
        }
      }
    }

    return syms;
  }

  private readPythonDocstring(lines: string[], startIdx: number): string {
    for (let i = startIdx; i < Math.min(lines.length, startIdx + 3); i += 1) {
      const t = lines[i].trim();
      if (t.startsWith('"""') || t.startsWith("'''")) {
        const chunk = lines.slice(i, Math.min(lines.length, i + 6)).join("\n");
        return chunk.slice(0, 350);
      }
    }
    return "";
  }

  private readJsDoc(lines: string[], fnLineIdx: number): string {
    if (fnLineIdx <= 0) return "";
    const prev = lines.slice(Math.max(0, fnLineIdx - 6), fnLineIdx).join("\n");
    const m = /\/\*\*[\s\S]*?\*\//.exec(prev);
    return m ? m[0].slice(0, 350) : "";
  }

  getFileSymbols(relPath: string): SymbolEntry[] {
    return this.symbolsByFile.get(relPath) ?? [];
  }

  getPublicEntrypoints(fileFilter?: string[], limit = 80): SymbolEntry[] {
    const allowed = fileFilter ? new Set(fileFilter) : null;
    return this.allSymbols
      .filter((s) => s.is_public && !isTestFile(s.file_path) && (!allowed || allowed.has(s.file_path)))
      .slice(0, limit);
  }

  getRepoMap(maxSymbols = 120): string {
    const grouped = new Map<string, SymbolEntry[]>();
    for (const sym of this.allSymbols) {
      if (isTestFile(sym.file_path)) continue;
      const list = grouped.get(sym.file_path) ?? [];
      list.push(sym);
      grouped.set(sym.file_path, list);
    }
    const out: string[] = [];
    let count = 0;
    for (const [fp, syms] of grouped.entries()) {
      out.push(`File: ${fp}`);
      for (const s of syms) {
        if (count >= maxSymbols) break;
        out.push(`  - [${s.is_public ? "PUB" : "INT"}] ${s.kind} ${s.qualified_name} (L${s.start_line})`);
        count += 1;
      }
      if (count >= maxSymbols) break;
    }
    return out.join("\n") || "(Empty repository map)";
  }

  getSemanticSpecContext(filePath: string): string {
    const syms = this.getFileSymbols(filePath);
    const docs = syms
      .filter((s) => s.docstring)
      .map((s) => `${s.qualified_name}:\n${s.docstring}`);
    const readmePath = path.join(this.repoPath, "README.md");
    let readmeSnippet = "";
    if (fs.existsSync(readmePath)) {
      try {
        readmeSnippet = fs.readFileSync(readmePath, "utf-8").slice(0, 1200);
      } catch {
        // ignore
      }
    }
    return [...docs.slice(0, 6), readmeSnippet ? `README:\n${readmeSnippet}` : ""]
      .filter(Boolean)
      .join("\n\n") || "(No docstrings or README specs extracted)";
  }
}

const STATIC_RULES: Array<{
  ruleId: string;
  severity: string;
  regex: RegExp;
  message: string;
}> = [
  {
    ruleId: "BLE001",
    severity: "HIGH",
    regex: /^\s*except(?:\s+Exception)?\s*:/,
    message: "Broad exception catch may swallow real failures silently",
  },
  {
    ruleId: "S307",
    severity: "HIGH",
    regex: /\b(?:eval|exec)\s*\(/,
    message: "Dynamic code execution call detected",
  },
  {
    ruleId: "B006",
    severity: "MEDIUM",
    regex: /def\s+\w+\([^)]*=\s*(?:\[\]|\{\})/,
    message: "Mutable default argument in function definition",
  },
  {
    ruleId: "SQL-INTERP",
    severity: "HIGH",
    regex: /(?:SELECT|INSERT|UPDATE|DELETE)\b.*(?:\$\{|\{.*\}|%s)/i,
    message: "Possible string-interpolated SQL query",
  },
  {
    ruleId: "ASYNC-RACE",
    severity: "MEDIUM",
    regex: /\b(?:threading\.Lock|asyncio\.create_task|setTimeout|Promise\.all)\b/,
    message: "Concurrency/async coordination path",
  },
  {
    ruleId: "DIV-BOUNDARY",
    severity: "MEDIUM",
    regex: /\/\s*[A-Za-z_][A-Za-z0-9_]*\b/,
    message: "Potential unguarded division or ratio calculation",
  },
];

export function runStaticTriage(repoPath: string, indexedFiles: string[]): StaticFinding[] {
  const findings: StaticFinding[] = [];
  for (const rel of indexedFiles) {
    if (isTestFile(rel)) continue;
    const full = path.join(repoPath, rel);
    let content = "";
    try {
      content = fs.readFileSync(full, "utf-8");
    } catch {
      continue;
    }
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const ln = lines[i];
      for (const rule of STATIC_RULES) {
        if (rule.regex.test(ln)) {
          findings.push({
            tool: "static-scan",
            rule_id: rule.ruleId,
            severity: rule.severity,
            file_path: rel,
            line: i + 1,
            message: rule.message,
          });
          break;
        }
      }
      if (findings.length >= 120) return findings;
    }
  }
  return findings;
}

const SEVERITY_WEIGHTS: Record<string, number> = {
  ERROR: 3,
  HIGH: 3,
  WARNING: 1.5,
  MEDIUM: 1.5,
  INFO: 0.6,
  LOW: 0.6,
};

export function rankTargetFiles(
  index: CodebaseIndex,
  hotspots: Map<string, FileHotspot>,
  staticFindings: StaticFinding[],
  limit = 5
): RankedTarget[] {
  const findingsByFile = new Map<string, StaticFinding[]>();
  for (const f of staticFindings) {
    const arr = findingsByFile.get(f.file_path) ?? [];
    arr.push(f);
    findingsByFile.set(f.file_path, arr);
  }

  const ranked: RankedTarget[] = [];
  for (const relPath of [...index.indexedFiles].sort()) {
    if (isTestFile(relPath)) continue;
    if (
      (relPath.endsWith("__init__.py") ||
        relPath.endsWith("setup.py") ||
        relPath.endsWith("conftest.py")) &&
      !findingsByFile.has(relPath) &&
      !hotspots.has(relPath)
    ) {
      continue;
    }

    const symbols = index.getFileSymbols(relPath);
    const pubSyms = symbols.filter((s) => s.is_public).map((s) => s.qualified_name);
    const fileFindings = findingsByFile.get(relPath) ?? [];
    const hotspot = hotspots.get(relPath) ?? null;

    let score = 0;
    const reasons: string[] = [];

    if (fileFindings.length > 0) {
      const fScore = fileFindings
        .slice(0, 10)
        .reduce((acc, f) => acc + (SEVERITY_WEIGHTS[f.severity.toUpperCase()] ?? 1), 0);
      score += fScore;
      reasons.push(`${fileFindings.length} static finding(s)`);
    }
    if (hotspot) {
      score += hotspot.churn_score * 4;
      reasons.push(`${hotspot.commit_count} recent commit(s), ${hotspot.total_churn} lines churned`);
    }
    if (pubSyms.length > 0) {
      score += Math.min(pubSyms.length, 5) * 0.45;
      reasons.push(`${pubSyms.length} public symbol(s)`);
    } else if (fileFindings.length === 0 && !hotspot) {
      continue;
    }
    if (score === 0 && symbols.length > 0) {
      score = 0.25;
      reasons.push(`${symbols.length} symbol(s)`);
    }

    ranked.push({
      file_path: relPath,
      score: Math.round(score * 1000) / 1000,
      reasons,
      findings: fileFindings,
      hotspot,
      public_symbols: pubSyms.slice(0, 12),
    });
  }

  ranked.sort((a, b) => b.score - a.score);
  return ranked.slice(0, limit);
}

export function readFileWindow(
  repoPath: string,
  relPath: string,
  startLine: number,
  endLine: number,
  maxLines = 150
): FileWindowResult {
  const root = path.resolve(repoPath);
  const cleanRel = relPath.replace(/\\/g, "/").replace(/^\.\//, "");
  const target = path.resolve(root, cleanRel);
  if (!target.startsWith(root + path.sep) && target !== root) {
    throw new Error(`Path traversal blocked: ${relPath}`);
  }
  if (!fs.existsSync(target) || !fs.statSync(target).isFile()) {
    throw new Error(`File does not exist: ${relPath}`);
  }
  const lines = fs.readFileSync(target, "utf-8").split(/\r?\n/);
  const totalLines = lines.length;
  const start = Math.max(1, Math.min(totalLines || 1, Math.floor(startLine)));
  const cappedEnd = Math.min(
    totalLines,
    Math.max(start, Math.min(Math.floor(endLine), start + maxLines - 1))
  );
  const numbered = lines
    .slice(start - 1, cappedEnd)
    .map((ln, idx) => `${start + idx}: ${ln}`)
    .join("\n");

  return {
    file_path: cleanRel,
    start_line: start,
    end_line: cappedEnd,
    total_lines: totalLines,
    content: numbered,
  };
}

export function searchCode(repoPath: string, query: string, maxResults = 12): SearchHit[] {
  const hits: SearchHit[] = [];
  if (!query.trim()) return hits;
  let rx: RegExp;
  try {
    rx = new RegExp(query, "i");
  } catch {
    rx = new RegExp(query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i");
  }

  const walk = (dir: string) => {
    if (hits.length >= maxResults) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile() && SOURCE_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) {
        const rel = path.relative(repoPath, full).replace(/\\/g, "/");
        try {
          const lines = fs.readFileSync(full, "utf-8").split(/\r?\n/);
          for (let i = 0; i < lines.length; i += 1) {
            if (rx.test(lines[i])) {
              hits.push({ file_path: rel, line: i + 1, text: lines[i].trim().slice(0, 180) });
              if (hits.length >= maxResults) return;
            }
          }
        } catch {
          // ignore
        }
      }
    }
  };
  walk(repoPath);
  return hits;
}
