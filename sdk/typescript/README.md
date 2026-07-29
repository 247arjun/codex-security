# `@openai/codex-security`

ESM-only TypeScript SDK and CLI for Codex Security. Model inference and
authentication are provided by the locally installed GitHub Copilot CLI over
its ACP stdio protocol.

## Install

The package requires Node.js 22+, Python 3.10+, and an authenticated `copilot`
executable on `PATH`.

```bash
copilot login
npm install @openai/codex-security
npx codex-security info --json
```

Codex Security does not read `OPENAI_API_KEY` or `CODEX_API_KEY`, copy
credentials, or expose login/logout commands. Use `copilot login` and
`copilot logout` directly.

## SDK

```ts
import { CodexSecurity } from "@openai/codex-security";

const security = new CodexSecurity({
  // Optional. Omit these to use Copilot's executable and model defaults.
  copilotPath: "/usr/local/bin/copilot",
  model: "gpt-5.6-terra",
  reasoningEffort: "high",
});

try {
  const result = await security.run("/path/to/repository", {
    outputDir: "/path/outside/repository/results",
    signal: AbortSignal.timeout(30 * 60_000),
  });
  console.log(result.reportPath);
  console.log(result.findings.findings.length);
  console.log(result.threadId); // ACP session ID
} finally {
  await security.close();
}
```

The SDK supports repository, path, committed-diff, and working-tree targets.
Use `security.preflight()` to validate local inputs without starting Copilot.
Canonical scan artifacts remain the source of truth; ACP session completion
does not bypass artifact or schema validation.

## CLI

```bash
npx codex-security scan /path/to/repository
npx codex-security scan /path/to/repository --model gpt-5.6-terra
npx codex-security scan /path/to/repository --path src --path tests
npx codex-security scan /path/to/repository --diff origin/main
npx codex-security scan /path/to/repository --output-dir /safe/results
npx codex-security scan /path/to/repository --dry-run
npx codex-security bulk-scan repositories.csv --output-dir /safe/scans
npx codex-security scans list /path/to/repository
npx codex-security validate findings.json
npx codex-security patch findings.json
```

`--auth`, `--codex`, and `--max-cost` are not supported. ACP exposes token
usage opportunistically but does not provide an enforceable OpenAI USD budget.
Use `copilot` configuration for account and model policy.

Scan history defaults to the Codex Security state directory. Override it with:

```bash
export CODEX_SECURITY_STATE_DIR=/path/outside/repository/codex-security-state
```

## Copilot execution boundary

Each operation starts a local `copilot --acp --stdio` process and a fresh ACP
session. The bundled plugin is loaded with `--plugin-dir`; the repository,
result directory, plugin, state directory, and optional knowledge base are
registered as session directories.

ACP permissions are fail-closed. Scan workflows permit only read, edit, delete,
move, search, execute, and think tool categories. Semantic finding comparison
denies every tool permission request and validates JSON output locally.
Copilot's permission model is not equivalent to the previous Codex filesystem
sandbox, so run scans only on repositories you trust Copilot CLI to access.

Container images are not supported by this local integration because Copilot
authentication and the CLI executable belong to the host environment.
