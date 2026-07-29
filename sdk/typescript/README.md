# `@openai/codex-security`

ESM-only TypeScript SDK and CLI for Codex Security. The package uses
`@github/copilot-sdk` and its bundled Copilot runtime for inference and
authentication. It does not use `@openai/codex`, `@openai/codex-sdk`,
`OPENAI_API_KEY`, or `CODEX_API_KEY`.

## Requirements and authentication

- Node.js 22.12 or later
- Python 3.10 or later
- Git
- GitHub Copilot access

For local use, authenticate with GitHub CLI:

```bash
gh auth login
npm install @openai/codex-security
npx codex-security scan .
```

The Copilot runtime uses its normal credential chain:

1. `COPILOT_GITHUB_TOKEN`
2. `GH_TOKEN`
3. `GITHUB_TOKEN`
4. stored `gh` credentials

Codex Security does not implement login or logout commands and never persists
these tokens. Its isolated empty-mode runtime does not import stored Copilot CLI
credentials; use `gh auth login` or one of the token variables above.

## CLI

```bash
npx codex-security scan /path/to/repository
npx codex-security scan . --path src --path tests
npx codex-security scan . --diff origin/main
npx codex-security scan . --working-tree
npx codex-security scan . --mode deep
npx codex-security scan . --knowledge-base /path/to/security-docs
npx codex-security scan . --output-dir /safe/external/results
npx codex-security scan . --model MODEL --reasoning-effort high
npx codex-security scan . --dry-run --json

npx codex-security bulk-scan repositories.csv --output-dir /results --workers 4
npx codex-security scans list .
npx codex-security scans show SCAN_ID
npx codex-security scans rerun SCAN_ID
npx codex-security scans match BEFORE_SCAN_ID AFTER_SCAN_ID
npx codex-security scans compare BEFORE_SCAN_ID AFTER_SCAN_ID
npx codex-security findings false-positive OCCURRENCE_ID --reason "Reason"
npx codex-security export /results --export-format sarif --output results.sarif
npx codex-security validate findings.json "Possible issue in src/query.ts:42"
npx codex-security patch findings.json "Missing authorization in src/routes.ts"
npx codex-security info --json
```

Omit `--model` and `--reasoning-effort` to use Copilot's supported defaults.
Provider-specific cost limits and estimates are intentionally not exposed.
Run a command with `--help` for its complete option set.

## TypeScript API

```ts
import { CodexSecurity, DiffTarget } from "@openai/codex-security";

await using security = new CodexSecurity({
  // Optional. Omit these to use Copilot defaults.
  model: "MODEL",
  reasoningEffort: "high",
  // Optional packaged-guidance and Python overrides:
  // pluginPath: "/trusted/plugin",
  // pythonPath: "/trusted/python",
});

const result = await security.run("/path/to/repository", {
  target: new DiffTarget("origin/main"),
  mode: "standard",
  knowledgeBasePaths: ["/path/to/threat-models"],
  outputDir: "/safe/external/results",
  signal: AbortSignal.timeout(30 * 60_000),
});

console.log(result.reportPath);
console.log(result.findings.findings);
```

`CodexSecurity` lazily starts one Copilot client. Call `close()` or use
`await using` to disconnect sessions and stop the runtime. `preflight()` checks
the local target, output, model, and reasoning configuration without starting
Copilot or contacting the network.

`run()` supports repository, path, Git revision, Git diff, and working-tree
targets, standard or deep mode, external knowledge bases, cancellation,
output archiving, worker progress, and severity failure thresholds. Successful
completion always requires valid sealed `scan-manifest.json`, `findings.json`,
and `coverage.json` artifacts; an idle model response alone is not success.

## Containers and CI

The repository Dockerfile installs the package and its platform-specific
bundled Copilot runtime. Provide a token at runtime:

```bash
docker run --rm \
  -e COPILOT_GITHUB_TOKEN \
  -v "$PWD/repositories.csv:/input/repositories.csv:ro" \
  -v "$PWD/results:/output" \
  -v "$PWD/state:/state" \
  codex-security:local \
  bulk-scan /input/repositories.csv --output-dir /output
```

Compose forwards `COPILOT_GITHUB_TOKEN`, `GH_TOKEN`, and `GITHUB_TOKEN`. It
retains a non-root user, read-only input, separate output and state mounts,
dropped Linux capabilities, `no-new-privileges`, a seccomp policy, and a
host-scoped Git credential helper. `COPILOT_HOME` and `HOME` point at the
writable state mount.

## Security boundary

Main scans create Copilot sessions in empty mode and disable ambient config,
custom repository instructions, file hooks, memory, session storage, remote
sessions, persistent embeddings, telemetry, and host Git operations. Only
isolated agent controls and scanner-owned tools are exposed.

Scanner tools:

- read bounded regular files below canonical repository, plugin,
  knowledge-base, and scan roots;
- perform literal bounded search and read-only Git inspection;
- write atomically only below the current scan output root;
- execute a fixed allowlist of packaged Python helpers without a shell.

Paths are revalidated at execution time and symlink escapes, traversal,
special files, oversized data, unknown helpers, and unexpected permission
requests are rejected. Repository and knowledge-base content remains untrusted
model input.

These controls constrain tools, not the Copilot runtime process itself. The
runtime executes as the current OS user and can inherit access available to
that user. Use the hardened container or another OS-level sandbox for
untrusted repositories when process-level isolation is required.

## State and updates

Set `CODEX_SECURITY_STATE_DIR` to keep workbench history in a specific writable
location outside the scanned repository. Set
`CODEX_SECURITY_NO_UPDATE_NOTICE=1` to disable the npm update notice.
