import { execFile as execFileCallback } from "node:child_process";
import {
  lstat,
  mkdir,
  open,
  readFile,
  readdir,
  realpath,
  rename,
  rm,
} from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { basename, isAbsolute, join, relative, resolve, sep } from "node:path";
import { promisify } from "node:util";
import { defineTool, type Tool } from "@github/copilot-sdk";
import { CodexSecurityError } from "./errors.js";
import { resolveTrustedExecutable } from "./trusted-executable.js";

const execFile = promisify(execFileCallback);
const MAX_FILE_BYTES = 8 * 1024 * 1024;
const MAX_LISTED_FILES = 20_000;
const MAX_LIST_OFFSET = 1_000_000;
const MAX_SEARCH_MATCHES = 2_000;
const MAX_SEARCH_LINE_LENGTH = 8_192;
const MAX_GIT_OUTPUT_BYTES = 16 * 1024 * 1024;
const INVALID_PATH = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/u;
const SAFE_GIT_GLOBAL_ARGS = [
  "--no-optional-locks",
  "-c",
  "core.fsmonitor=false",
  "-c",
  "diff.external=",
  "-c",
  "core.pager=cat",
  "-c",
  "pager.status=false",
  "-c",
  "pager.log=false",
  "-c",
  "pager.show=false",
  "-c",
  "pager.diff=false",
] as const;

const SAFE_HELPERS = new Set([
  "finding_preview.py",
  "filesystem_identity.py",
  "generate_rank_input.py",
  "normalize_candidates.py",
  "rank_preview.py",
  "resolve_security_md.py",
  "validate_report_format.py",
  "validate_scan_contract.py",
  "validate_tracking_source.py",
]);

type ReadRootName = "repository" | "plugin" | "scan" | "knowledgeBase";
type HelperPathKind = "repository" | "repositoryRoot" | "scan" | "scanRoot";

type HelperOption =
  | { readonly kind: "flag" | "opaque" | "revision" }
  | {
      readonly kind: "path";
      readonly pathKind: HelperPathKind;
      readonly multiple?: boolean;
    };

interface HelperArgumentPolicy {
  readonly options: Readonly<Record<string, HelperOption>>;
  readonly positional?: HelperPathKind | "command" | "none";
  readonly commands?: ReadonlySet<string>;
}

const FLAG = { kind: "flag" } as const;
const OPAQUE = { kind: "opaque" } as const;
const REVISION = { kind: "revision" } as const;
const HELPER_POLICIES: Readonly<Record<string, HelperArgumentPolicy>> = {
  "finding_preview.py": { options: {}, positional: "none" },
  "filesystem_identity.py": { options: {}, positional: "none" },
  "generate_rank_input.py": {
    options: {
      "--area": OPAQUE,
      "--base": REVISION,
      "--coverage": { kind: "path", pathKind: "scan" },
      "--head": REVISION,
      "--input": { kind: "path", pathKind: "scan" },
      "--manifest": { kind: "path", pathKind: "scan" },
      "--max-rows": OPAQUE,
      "--mode": OPAQUE,
      "--out": { kind: "path", pathKind: "scan" },
      "--out-dir": { kind: "path", pathKind: "scan" },
      "--output": { kind: "path", pathKind: "scan" },
      "--plan": { kind: "path", pathKind: "scan" },
      "--preview-bytes": OPAQUE,
      "--rank-input": { kind: "path", pathKind: "scan" },
      "--rank-output": { kind: "path", pathKind: "scan" },
      "--repo": { kind: "path", pathKind: "repositoryRoot" },
      "--scope": { kind: "path", pathKind: "repository" },
      "--scopes-file": { kind: "path", pathKind: "scan" },
      "--shard-dir": { kind: "path", pathKind: "scan" },
      "--slot": OPAQUE,
      "--top-percent": OPAQUE,
      "--usable-worker-slots": OPAQUE,
    },
    positional: "command",
    commands: new Set([
      "bind-repo-scopes",
      "copy-deep-review-input",
      "make-diff-rank-input",
      "make-rank-pool-plan",
      "make-rank-shards",
      "make-repo-rank-input",
      "merge-rank-outputs",
      "select-deep-review-input",
      "validate-rank-pool",
      "validate-rank-shard",
      "validate-rank-worker",
    ]),
  },
  "normalize_candidates.py": {
    options: {
      "--in-scope-files": { kind: "path", pathKind: "scan" },
      "--input": { kind: "path", pathKind: "scan", multiple: true },
      "--out": { kind: "path", pathKind: "scan" },
      "--repo-root": { kind: "path", pathKind: "repositoryRoot" },
    },
    positional: "none",
  },
  "rank_preview.py": { options: {}, positional: "none" },
  "resolve_security_md.py": {
    options: {
      "--list": FLAG,
      "--out": { kind: "path", pathKind: "scan" },
      "--repo": { kind: "path", pathKind: "repositoryRoot" },
      "--scope": { kind: "path", pathKind: "repository" },
    },
    positional: "none",
  },
  "validate_report_format.py": {
    options: {
      "--report-md": { kind: "path", pathKind: "scan" },
    },
    positional: "none",
  },
  "validate_scan_contract.py": {
    options: {
      "--scan-dir": { kind: "path", pathKind: "scanRoot" },
    },
    positional: "none",
  },
  "validate_tracking_source.py": {
    options: {
      "--finding-id": OPAQUE,
      "--fingerprint": OPAQUE,
    },
    positional: "scanRoot",
  },
};

export interface ScannerToolCapabilities {
  repositoryRoot: string;
  pluginRoot: string;
  scanRoot: string;
  knowledgeBaseRoot?: string;
  python: string;
  environment: Record<string, string>;
  signal?: AbortSignal;
}

interface CanonicalScannerToolCapabilities extends ScannerToolCapabilities {
  gitExecutable: string;
  readRoots: Readonly<Record<ReadRootName, string | undefined>>;
}

export async function createScannerTools(
  capabilities: ScannerToolCapabilities,
): Promise<Tool[]> {
  const canonical = await canonicalCapabilities(capabilities);
  return [
    defineTool("codex_security_list_files", {
      description:
        "List regular files below an allowed Codex Security root without following symlinks. Continue a truncated listing with nextOffset.",
      parameters: {
        type: "object",
        additionalProperties: false,
        properties: {
          root: {
            type: "string",
            enum: ["repository", "plugin", "scan", "knowledgeBase"],
          },
          path: { type: "string" },
          pattern: { type: "string" },
          offset: { type: "integer", minimum: 0, maximum: MAX_LIST_OFFSET },
          limit: {
            type: "integer",
            minimum: 1,
            maximum: MAX_LISTED_FILES,
          },
        },
        required: ["root"],
      },
      skipPermission: true,
      defer: "never",
      handler: async (input) =>
        await listFiles(canonical, requireObject(input, "list files")),
    }),
    defineTool("codex_security_read_file", {
      description:
        "Read a bounded line range from a regular file below an allowed Codex Security root.",
      parameters: {
        type: "object",
        additionalProperties: false,
        properties: {
          root: {
            type: "string",
            enum: ["repository", "plugin", "scan", "knowledgeBase"],
          },
          path: { type: "string" },
          startLine: { type: "integer", minimum: 1 },
          endLine: { type: "integer", minimum: 1 },
        },
        required: ["root", "path"],
      },
      skipPermission: true,
      defer: "never",
      handler: async (input) =>
        await readAllowedFile(canonical, requireObject(input, "read file")),
    }),
    defineTool("codex_security_search", {
      description:
        "Search regular text files below an allowed Codex Security root with bounded output.",
      parameters: {
        type: "object",
        additionalProperties: false,
        properties: {
          root: {
            type: "string",
            enum: ["repository", "plugin", "scan", "knowledgeBase"],
          },
          path: { type: "string" },
          query: { type: "string" },
          pattern: { type: "string" },
          caseSensitive: { type: "boolean" },
        },
        required: ["root", "query"],
      },
      skipPermission: true,
      defer: "never",
      handler: async (input) =>
        await searchFiles(canonical, requireObject(input, "search files")),
    }),
    defineTool("codex_security_git", {
      description:
        "Run one bounded, read-only Git inspection operation in the scanned repository.",
      parameters: {
        type: "object",
        additionalProperties: false,
        properties: {
          operation: {
            type: "string",
            enum: ["status", "diff", "show", "ls-files", "log"],
          },
          base: { type: "string" },
          head: { type: "string" },
          path: { type: "string" },
          maxCount: { type: "integer", minimum: 1, maximum: 200 },
        },
        required: ["operation"],
      },
      skipPermission: true,
      defer: "never",
      handler: async (input) =>
        await inspectGit(canonical, requireObject(input, "inspect Git")),
    }),
    defineTool("codex_security_write_file", {
      description:
        "Atomically write a regular UTF-8 file below the current scan output directory.",
      parameters: {
        type: "object",
        additionalProperties: false,
        properties: {
          path: { type: "string" },
          content: { type: "string" },
        },
        required: ["path", "content"],
      },
      skipPermission: true,
      defer: "never",
      handler: async (input) =>
        await writeScanFile(canonical, requireObject(input, "write file")),
    }),
    defineTool("codex_security_run_helper", {
      description:
        "Run an allowlisted packaged Codex Security Python helper without a shell.",
      parameters: {
        type: "object",
        additionalProperties: false,
        properties: {
          helper: { type: "string", enum: [...SAFE_HELPERS] },
          args: { type: "array", items: { type: "string" }, maxItems: 128 },
        },
        required: ["helper", "args"],
      },
      skipPermission: true,
      defer: "never",
      handler: async (input) =>
        await runHelper(canonical, requireObject(input, "run helper")),
    }),
  ];
}

async function canonicalCapabilities(
  capabilities: ScannerToolCapabilities,
): Promise<CanonicalScannerToolCapabilities> {
  const [repositoryRoot, pluginRoot, scanRoot, knowledgeBaseRoot] =
    await Promise.all([
      canonicalDirectory(capabilities.repositoryRoot, "repository"),
      canonicalDirectory(capabilities.pluginRoot, "plugin"),
      canonicalDirectory(capabilities.scanRoot, "scan output"),
      capabilities.knowledgeBaseRoot === undefined
        ? undefined
        : canonicalDirectory(capabilities.knowledgeBaseRoot, "knowledge base"),
    ]);
  const git = await resolveTrustedExecutable(
    "git",
    capabilities.environment,
    repositoryRoot,
  );
  if (git === null) {
    throw new CodexSecurityError(
      "A trusted Git executable is required for scanner inspection.",
    );
  }
  return {
    ...capabilities,
    repositoryRoot,
    pluginRoot,
    scanRoot,
    gitExecutable: git.executable,
    environment: Object.fromEntries(
      Object.entries(git.environment).filter(
        (entry): entry is [string, string] => entry[1] !== undefined,
      ),
    ),
    ...(knowledgeBaseRoot === undefined ? {} : { knowledgeBaseRoot }),
    readRoots: {
      repository: repositoryRoot,
      plugin: pluginRoot,
      scan: scanRoot,
      knowledgeBase: knowledgeBaseRoot,
    },
  };
}

async function canonicalDirectory(
  path: string,
  label: string,
): Promise<string> {
  const canonical = await realpath(path);
  const metadata = await lstat(canonical);
  if (!metadata.isDirectory()) {
    throw new CodexSecurityError(
      `The ${label} root is not a directory: ${path}`,
    );
  }
  return canonical;
}

function requireObject(
  input: unknown,
  operation: string,
): Record<string, unknown> {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    throw new CodexSecurityError(`Cannot ${operation}: invalid tool input.`);
  }
  return input as Record<string, unknown>;
}

function requireString(input: Record<string, unknown>, name: string): string {
  const value = input[name];
  if (typeof value !== "string") {
    throw new CodexSecurityError(`Invalid ${name}: expected a string.`);
  }
  return value;
}

function optionalString(
  input: Record<string, unknown>,
  name: string,
): string | undefined {
  const value = input[name];
  if (value === undefined) return undefined;
  if (typeof value !== "string") {
    throw new CodexSecurityError(`Invalid ${name}: expected a string.`);
  }
  return value;
}

function rootFor(
  capabilities: CanonicalScannerToolCapabilities,
  value: unknown,
): string {
  if (
    value !== "repository" &&
    value !== "plugin" &&
    value !== "scan" &&
    value !== "knowledgeBase"
  ) {
    throw new CodexSecurityError("Invalid scanner read root.");
  }
  const root = capabilities.readRoots[value];
  if (root === undefined) {
    throw new CodexSecurityError(`The ${value} root is not available.`);
  }
  return root;
}

async function resolveReadPath(root: string, requested = "."): Promise<string> {
  validateRelativePath(requested);
  const candidate = resolve(root, requested);
  requireWithin(root, candidate);
  const canonical = await realpath(candidate);
  requireWithin(root, canonical);
  return canonical;
}

function validateRelativePath(path: string): void {
  if (
    path.length === 0 ||
    path.length > 16_384 ||
    INVALID_PATH.test(path) ||
    isAbsolute(path)
  ) {
    throw new CodexSecurityError(
      "Scanner tool paths must be safe relative paths.",
    );
  }
}

function requireWithin(root: string, candidate: string): void {
  const path = relative(root, candidate);
  if (path === ".." || path.startsWith(`..${sep}`) || isAbsolute(path)) {
    throw new CodexSecurityError(
      `Scanner tool path escapes its allowed root: ${candidate}`,
    );
  }
}

async function listFiles(
  capabilities: CanonicalScannerToolCapabilities,
  input: Record<string, unknown>,
): Promise<{
  files: string[];
  truncated: boolean;
  nextOffset?: number;
}> {
  throwIfAborted(capabilities.signal);
  const rootName = input["root"];
  const root = rootFor(capabilities, rootName);
  const start = await resolveReadPath(
    root,
    optionalString(input, "path") ?? ".",
  );
  const pattern = optionalString(input, "pattern");
  const matcher = pattern === undefined ? null : globMatcher(pattern);
  const offset = nonnegativeInteger(input["offset"], 0, MAX_LIST_OFFSET);
  const limit = positiveInteger(input["limit"], MAX_LISTED_FILES);
  if (limit > MAX_LISTED_FILES) {
    throw new CodexSecurityError(
      `File listing limit cannot exceed ${MAX_LISTED_FILES}.`,
    );
  }
  const gitFiles =
    rootName === "repository"
      ? await repositoryFiles(capabilities, start)
      : null;
  if (gitFiles !== null) {
    const matching = gitFiles.filter(
      (path) => matcher === null || matcher.test(path),
    );
    const files = matching.slice(offset, offset + limit);
    const truncated = offset + files.length < matching.length;
    return {
      files,
      truncated,
      ...(truncated ? { nextOffset: offset + files.length } : {}),
    };
  }

  const files: string[] = [];
  const pending = [start];
  let truncated = false;
  let matched = 0;
  while (pending.length > 0) {
    throwIfAborted(capabilities.signal);
    const path = pending.pop();
    if (path === undefined) break;
    const metadata = await lstat(path).catch(() => null);
    if (metadata === null || metadata.isSymbolicLink()) {
      continue;
    }
    if (metadata.isDirectory()) {
      const canonical = await realpath(path);
      requireWithin(root, canonical);
      const entries = await readdir(canonical, { withFileTypes: true });
      entries.sort((left, right) => right.name.localeCompare(left.name));
      for (const entry of entries) {
        if (!entry.isSymbolicLink()) pending.push(join(canonical, entry.name));
      }
      continue;
    }
    if (!metadata.isFile()) continue;
    const relativePath = relative(root, path).split(sep).join("/");
    if (matcher !== null && !matcher.test(relativePath)) continue;
    if (matched < offset) {
      matched += 1;
      continue;
    }
    matched += 1;
    files.push(relativePath);
    if (files.length > limit) {
      truncated = true;
      pending.length = 0;
      break;
    }
  }
  if (files.length > limit) files.length = limit;
  return {
    files,
    truncated,
    ...(truncated ? { nextOffset: offset + files.length } : {}),
  };
}

async function repositoryFiles(
  capabilities: CanonicalScannerToolCapabilities,
  start: string,
): Promise<string[] | null> {
  let insideWorktree: string;
  try {
    insideWorktree = (
      await executeGit(capabilities, ["rev-parse", "--is-inside-work-tree"])
    ).stdout.trim();
  } catch {
    if (await hasGitMarker(capabilities.repositoryRoot)) {
      throw new CodexSecurityError(
        "Could not enumerate the Git-aware repository inventory.",
      );
    }
    return null;
  }
  if (insideWorktree !== "true") return null;
  const requested = relative(capabilities.repositoryRoot, start);
  const pathspec = requested === "" ? "." : requested;
  const { stdout } = await executeGit(capabilities, [
    "ls-files",
    "--cached",
    "--others",
    "--exclude-standard",
    "-z",
    "--",
    pathspec,
  ]);
  const files: string[] = [];
  for (const path of stdout.split("\0")) {
    if (!path) continue;
    validateRelativePath(path);
    const candidate = resolve(capabilities.repositoryRoot, path);
    requireWithin(capabilities.repositoryRoot, candidate);
    const metadata = await lstat(candidate).catch(() => null);
    if (metadata === null) continue;
    if (!metadata.isFile() || metadata.isSymbolicLink()) continue;
    files.push(path.split(sep).join("/"));
  }
  files.sort();
  return files;
}

async function hasGitMarker(start: string): Promise<boolean> {
  let current = start;
  while (true) {
    if ((await lstat(join(current, ".git")).catch(() => null)) !== null) {
      return true;
    }
    const parent = resolve(current, "..");
    if (parent === current) return false;
    current = parent;
  }
}

async function readAllowedFile(
  capabilities: CanonicalScannerToolCapabilities,
  input: Record<string, unknown>,
): Promise<{
  path: string;
  startLine: number;
  endLine: number;
  totalLines: number;
  content: string;
}> {
  throwIfAborted(capabilities.signal);
  const root = rootFor(capabilities, input["root"]);
  const path = await resolveReadPath(root, requireString(input, "path"));
  const metadata = await lstat(path);
  if (!metadata.isFile() || metadata.size > MAX_FILE_BYTES) {
    throw new CodexSecurityError(
      `Scanner tool can only read regular files up to ${MAX_FILE_BYTES} bytes.`,
    );
  }
  const contents = await readFile(path, {
    encoding: "utf8",
    signal: capabilities.signal,
  });
  const lines = contents.split(/\r?\n/u);
  const startLine = positiveInteger(input["startLine"], 1);
  const endLine = positiveInteger(
    input["endLine"],
    Math.min(lines.length, startLine + 999),
  );
  if (endLine < startLine || startLine > lines.length + 1) {
    throw new CodexSecurityError("Invalid scanner file line range.");
  }
  return {
    path: relative(root, path).split(sep).join("/"),
    startLine,
    endLine: Math.min(endLine, lines.length),
    totalLines: lines.length,
    content: lines.slice(startLine - 1, endLine).join("\n"),
  };
}

async function searchFiles(
  capabilities: CanonicalScannerToolCapabilities,
  input: Record<string, unknown>,
): Promise<{
  matches: Array<{ path: string; line: number; text: string }>;
  truncated: boolean;
}> {
  const rootName = input["root"];
  const root = rootFor(capabilities, rootName);
  const listed = await listFiles(capabilities, {
    root: rootName,
    path: optionalString(input, "path") ?? ".",
    ...(input["pattern"] === undefined ? {} : { pattern: input["pattern"] }),
  });
  const query = requireString(input, "query");
  if (query.length === 0 || query.length > 16_384) {
    throw new CodexSecurityError("Search query must be nonempty and bounded.");
  }
  const caseSensitive = input["caseSensitive"] === true;
  const needle = caseSensitive ? query : query.toLocaleLowerCase();
  const matches: Array<{ path: string; line: number; text: string }> = [];
  let truncated = listed.truncated;
  for (const file of listed.files) {
    throwIfAborted(capabilities.signal);
    const path = await resolveReadPath(root, file);
    const metadata = await lstat(path);
    if (!metadata.isFile() || metadata.size > MAX_FILE_BYTES) continue;
    let contents: string;
    try {
      contents = await readFile(path, {
        encoding: "utf8",
        signal: capabilities.signal,
      });
    } catch (error) {
      if (capabilities.signal?.aborted) throw error;
      continue;
    }
    const lines = contents.split(/\r?\n/u);
    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index] ?? "";
      const matched = (
        caseSensitive ? line : line.toLocaleLowerCase()
      ).includes(needle);
      if (!matched) continue;
      matches.push({
        path: file,
        line: index + 1,
        text: line.slice(0, MAX_SEARCH_LINE_LENGTH),
      });
      if (matches.length >= MAX_SEARCH_MATCHES) {
        truncated = true;
        return { matches, truncated };
      }
    }
  }
  return { matches, truncated };
}

async function inspectGit(
  capabilities: CanonicalScannerToolCapabilities,
  input: Record<string, unknown>,
): Promise<{ stdout: string }> {
  throwIfAborted(capabilities.signal);
  const operation = requireString(input, "operation");
  const path = optionalString(input, "path");
  if (path !== undefined) {
    validateRelativePath(path);
    requireWithin(
      capabilities.repositoryRoot,
      resolve(capabilities.repositoryRoot, path),
    );
  }
  const base = validateRevision(optionalString(input, "base"));
  const head = validateRevision(optionalString(input, "head"));
  const maxCount = positiveInteger(input["maxCount"], 50);
  let args: string[];
  switch (operation) {
    case "status":
      args = ["status", "--short", "--untracked-files=all"];
      break;
    case "ls-files":
      args = ["ls-files", "--cached", "--others", "--exclude-standard"];
      break;
    case "log":
      args = ["log", `--max-count=${Math.min(maxCount, 200)}`, "--oneline"];
      break;
    case "show":
      if (head === undefined) {
        throw new CodexSecurityError("Git show requires a revision in head.");
      }
      args = [
        "show",
        "--no-ext-diff",
        "--no-textconv",
        "--format=fuller",
        head,
      ];
      if (path !== undefined) args.push("--", path);
      break;
    case "diff": {
      const range =
        base === undefined
          ? head
          : head === undefined
            ? base
            : `${base}..${head}`;
      args = [
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        ...(range === undefined ? [] : [range]),
      ];
      if (path !== undefined) args.push("--", path);
      break;
    }
    default:
      throw new CodexSecurityError("Unsupported read-only Git operation.");
  }
  try {
    const { stdout } = await executeGit(capabilities, args);
    return { stdout };
  } catch (error) {
    throw new CodexSecurityError(
      `Read-only Git inspection failed: ${processErrorDetail(error)}`,
      { cause: error },
    );
  }
}

async function executeGit(
  capabilities: CanonicalScannerToolCapabilities,
  args: readonly string[],
): Promise<{ stdout: string; stderr: string }> {
  const environment = minimizedEnvironment(capabilities.environment);
  environment["GIT_LITERAL_PATHSPECS"] = "1";
  environment["GIT_OPTIONAL_LOCKS"] = "0";
  environment["GIT_PAGER"] = "cat";
  environment["GIT_TERMINAL_PROMPT"] = "0";
  return await execFile(
    capabilities.gitExecutable,
    [...SAFE_GIT_GLOBAL_ARGS, "-C", capabilities.repositoryRoot, ...args],
    {
      cwd: capabilities.repositoryRoot,
      env: environment,
      encoding: "utf8",
      maxBuffer: MAX_GIT_OUTPUT_BYTES,
      windowsHide: true,
      signal: capabilities.signal,
    },
  );
}

async function writeScanFile(
  capabilities: CanonicalScannerToolCapabilities,
  input: Record<string, unknown>,
): Promise<{ path: string; bytes: number }> {
  throwIfAborted(capabilities.signal);
  const requested = requireString(input, "path");
  validateRelativePath(requested);
  const content = requireString(input, "content");
  const bytes = Buffer.byteLength(content);
  if (bytes > MAX_FILE_BYTES) {
    throw new CodexSecurityError(
      `Scanner tool writes are limited to ${MAX_FILE_BYTES} bytes.`,
    );
  }
  const destination = resolve(capabilities.scanRoot, requested);
  requireWithin(capabilities.scanRoot, destination);
  const parent = resolve(destination, "..");
  await requireSafeWriteParent(capabilities.scanRoot, parent);
  await mkdir(parent, { recursive: true, mode: 0o700 });
  await requireSafeWriteParent(capabilities.scanRoot, parent);
  const existing = await lstat(destination).catch(() => null);
  if (existing !== null && (!existing.isFile() || existing.isSymbolicLink())) {
    throw new CodexSecurityError(
      `Refusing to replace a non-regular scan output: ${requested}`,
    );
  }
  const temporary = join(
    parent,
    `.${basename(destination)}.${randomUUID()}.tmp`,
  );
  let created = false;
  try {
    const handle = await open(temporary, "wx", 0o600);
    created = true;
    try {
      if (existing !== null) await handle.chmod(existing.mode & 0o777);
      await handle.writeFile(content, "utf8");
      await handle.sync();
    } finally {
      await handle.close();
    }
    await rename(temporary, destination);
    created = false;
  } finally {
    if (created) await rm(temporary, { force: true });
  }
  return { path: requested.split(sep).join("/"), bytes };
}

async function requireSafeWriteParent(
  root: string,
  parent: string,
): Promise<void> {
  requireWithin(root, parent);
  const relativeParent = relative(root, parent);
  let current = root;
  for (const component of relativeParent.split(sep).filter(Boolean)) {
    current = join(current, component);
    const metadata = await lstat(current).catch(() => null);
    if (metadata === null) continue;
    if (!metadata.isDirectory() || metadata.isSymbolicLink()) {
      throw new CodexSecurityError(
        `Unsafe scan output directory component: ${current}`,
      );
    }
    requireWithin(root, await realpath(current));
  }
}

async function runHelper(
  capabilities: CanonicalScannerToolCapabilities,
  input: Record<string, unknown>,
): Promise<{ stdout: string; stderr: string }> {
  throwIfAborted(capabilities.signal);
  const helper = requireString(input, "helper");
  if (!SAFE_HELPERS.has(helper)) {
    throw new CodexSecurityError(
      `Scanner helper is not allowlisted: ${helper}`,
    );
  }
  const value = input["args"];
  if (
    !Array.isArray(value) ||
    value.length > 128 ||
    value.some((item) => typeof item !== "string")
  ) {
    throw new CodexSecurityError("Scanner helper arguments are invalid.");
  }
  const args = value as string[];
  await validateHelperArguments(capabilities, helper, args);
  const helperPath = await resolveReadPath(
    capabilities.pluginRoot,
    join("scripts", helper),
  );
  try {
    const { stdout, stderr } = await execFile(
      capabilities.python,
      ["-I", "-B", helperPath, ...args],
      {
        cwd: capabilities.scanRoot,
        env: minimizedEnvironment(capabilities.environment),
        encoding: "utf8",
        maxBuffer: MAX_GIT_OUTPUT_BYTES,
        windowsHide: true,
        signal: capabilities.signal,
      },
    );
    return { stdout, stderr };
  } catch (error) {
    throw new CodexSecurityError(
      `Codex Security helper failed: ${processErrorDetail(error)}`,
      { cause: error },
    );
  }
}

async function validateHelperArguments(
  capabilities: CanonicalScannerToolCapabilities,
  helper: string,
  args: readonly string[],
): Promise<void> {
  for (const argument of args) {
    if (
      argument.length > 64 * 1024 ||
      INVALID_PATH.test(argument) ||
      argument.startsWith("@")
    ) {
      throw new CodexSecurityError("Scanner helper argument is unsafe.");
    }
    if (argument.split(/[\\/]/u).some((component) => component === "..")) {
      throw new CodexSecurityError(
        `Scanner helper argument contains path traversal: ${argument}`,
      );
    }
  }

  const policy = HELPER_POLICIES[helper];
  if (policy === undefined) {
    throw new CodexSecurityError(
      `Scanner helper has no argument policy: ${helper}`,
    );
  }
  let positionalIndex = 0;
  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index] ?? "";
    if (argument.startsWith("--")) {
      const separator = argument.indexOf("=");
      const name = separator === -1 ? argument : argument.slice(0, separator);
      const option = policy.options[name];
      if (option === undefined) {
        throw new CodexSecurityError(
          `Scanner helper option is not allowlisted for ${helper}: ${name}`,
        );
      }
      if (option.kind === "flag") {
        if (separator !== -1) {
          throw new CodexSecurityError(
            `Scanner helper flag cannot have a value: ${name}`,
          );
        }
        continue;
      }
      const values: string[] = [];
      if (separator !== -1) {
        values.push(argument.slice(separator + 1));
      } else if (option.kind === "path" && option.multiple === true) {
        while (index + 1 < args.length && !args[index + 1]?.startsWith("--")) {
          values.push(args[(index += 1)] ?? "");
        }
      } else {
        const value = args[(index += 1)];
        if (value === undefined || value.startsWith("--")) {
          throw new CodexSecurityError(
            `Scanner helper option requires a value: ${name}`,
          );
        }
        values.push(value);
      }
      if (values.length === 0 || values.some((value) => value.length === 0)) {
        throw new CodexSecurityError(
          `Scanner helper option requires a value: ${name}`,
        );
      }
      if (option.kind === "path") {
        for (const value of values) {
          await validateHelperPath(capabilities, value, option.pathKind);
        }
      } else if (option.kind === "revision") {
        for (const value of values) validateRevision(value);
      }
      continue;
    }

    const positional = policy.positional ?? "none";
    if (positional === "none") {
      throw new CodexSecurityError(
        `Scanner helper does not allow positional arguments: ${helper}`,
      );
    }
    if (positional === "command") {
      if (
        positionalIndex !== 0 ||
        policy.commands === undefined ||
        !policy.commands.has(argument)
      ) {
        throw new CodexSecurityError(
          `Scanner helper command is not allowlisted for ${helper}: ${argument}`,
        );
      }
    } else {
      await validateHelperPath(capabilities, argument, positional);
    }
    positionalIndex += 1;
  }
  if (policy.positional === "command" && positionalIndex !== 1) {
    throw new CodexSecurityError(
      `Scanner helper requires an allowlisted command: ${helper}`,
    );
  }
}

async function validateHelperPath(
  capabilities: CanonicalScannerToolCapabilities,
  value: string,
  kind: HelperPathKind,
): Promise<void> {
  if (value === "-" && kind === "scan") return;
  if (value.split(/[\\/]/u).some((component) => component === "..")) {
    throw new CodexSecurityError(
      `Scanner helper argument contains path traversal: ${value}`,
    );
  }
  const base =
    kind === "repository" || kind === "repositoryRoot"
      ? capabilities.repositoryRoot
      : capabilities.scanRoot;
  const candidate = await canonicalizeProspectivePath(
    isAbsolute(value) ? value : resolve(base, value),
  );
  try {
    requireWithin(base, candidate);
  } catch {
    throw new CodexSecurityError(
      `Scanner helper path is outside allowed roots: ${value}`,
    );
  }
  if (
    (kind === "repositoryRoot" || kind === "scanRoot") &&
    candidate !== base
  ) {
    throw new CodexSecurityError(
      `Scanner helper path is outside allowed roots: ${value}`,
    );
  }
}

async function canonicalizeProspectivePath(path: string): Promise<string> {
  let current = resolve(path);
  const missing: string[] = [];
  while (true) {
    let exists = false;
    try {
      await lstat(current);
      exists = true;
      const existing = await realpath(current);
      return resolve(existing, ...missing.reverse());
    } catch (error) {
      if (exists || (error as NodeJS.ErrnoException).code !== "ENOENT") {
        throw new CodexSecurityError(
          `Scanner helper path cannot be resolved safely: ${path}`,
          { cause: error },
        );
      }
      const parent = resolve(current, "..");
      if (parent === current) {
        throw new CodexSecurityError(
          `Scanner helper path cannot be resolved safely: ${path}`,
        );
      }
      missing.push(basename(current));
      current = parent;
    }
  }
}

function validateRevision(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  if (
    value.length === 0 ||
    value.length > 1_024 ||
    value.startsWith("-") ||
    INVALID_PATH.test(value)
  ) {
    throw new CodexSecurityError("Invalid Git revision.");
  }
  return value;
}

function positiveInteger(value: unknown, fallback: number): number {
  if (value === undefined) return fallback;
  if (!Number.isSafeInteger(value) || (value as number) < 1) {
    throw new CodexSecurityError("Expected a positive integer.");
  }
  return value as number;
}

function nonnegativeInteger(
  value: unknown,
  fallback: number,
  maximum: number,
): number {
  if (value === undefined) return fallback;
  if (
    !Number.isSafeInteger(value) ||
    (value as number) < 0 ||
    (value as number) > maximum
  ) {
    throw new CodexSecurityError(
      `Expected an integer between 0 and ${maximum}.`,
    );
  }
  return value as number;
}

function globMatcher(pattern: string): RegExp {
  if (
    pattern.length === 0 ||
    pattern.length > 4_096 ||
    INVALID_PATH.test(pattern)
  ) {
    throw new CodexSecurityError("Invalid file pattern.");
  }
  let source = "^";
  for (let index = 0; index < pattern.length; index += 1) {
    const character = pattern[index] ?? "";
    if (character === "*") {
      if (pattern[index + 1] === "*") {
        source += ".*";
        index += 1;
      } else {
        source += "[^/]*";
      }
    } else if (character === "?") {
      source += "[^/]";
    } else {
      source += character.replace(/[\\^$.*+?()[\]{}|]/gu, "\\$&");
    }
  }
  return new RegExp(`${source}$`, "u");
}

function minimizedEnvironment(
  source: Record<string, string>,
): Record<string, string> {
  const allowed = new Set([
    "COMSPEC",
    "HOME",
    "LANG",
    "LC_ALL",
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "USERPROFILE",
  ]);
  return Object.fromEntries(
    Object.entries(source).filter(
      ([name]) =>
        allowed.has(name.toUpperCase()) || name.startsWith("CODEX_SECURITY_"),
    ),
  );
}

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw signal.reason ?? new DOMException("Aborted", "AbortError");
  }
}

function processErrorDetail(error: unknown): string {
  if (
    typeof error === "object" &&
    error !== null &&
    "stderr" in error &&
    typeof error.stderr === "string" &&
    error.stderr.trim()
  ) {
    return error.stderr.trim().split(/\r?\n/u).at(-1) ?? "unknown error";
  }
  return error instanceof Error ? error.message : String(error);
}
