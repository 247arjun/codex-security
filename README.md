# Codex Security

`@openai/codex-security` is a CLI and TypeScript SDK for finding, validating,
and fixing security vulnerabilities in code. It runs inference through the
locally installed GitHub Copilot CLI; this package does not accept or manage
OpenAI API keys.

## Requirements

- Node.js 22 or later
- Python 3.10 or later
- A current `copilot` executable on `PATH`
- An authenticated Copilot CLI session

Install and authenticate
[GitHub Copilot CLI](https://docs.github.com/copilot/how-tos/copilot-cli/set-up-copilot-cli),
then install Codex Security:

```bash
copilot login
npm install @openai/codex-security
npx codex-security scan .
```

Copilot owns authentication, model access, and inference. `OPENAI_API_KEY` and
`CODEX_API_KEY` are not read by Codex Security.

## CLI usage

```bash
npx codex-security scan /path/to/repository
npx codex-security scan . --path src --path tests
npx codex-security scan . --diff origin/main
npx codex-security scan . --output-dir /safe/results
npx codex-security scan . --dry-run
npx codex-security bulk-scan repositories.csv --output-dir /safe/scans
npx codex-security scans list .
```

Run `npx codex-security <command> --help` for complete options. The
[package documentation](sdk/typescript/README.md) covers SDK usage, scan
targets, state, model configuration, ACP permissions, and the local-only
container limitation.

Scan history is stored in the Codex Security workbench state directory. Set
`CODEX_SECURITY_STATE_DIR` to a writable directory outside the repository when
needed.

## TypeScript SDK

```ts
import { CodexSecurity } from "@openai/codex-security";

const security = new CodexSecurity();
try {
  const result = await security.run(".");
  console.log(result.reportPath);
} finally {
  await security.close();
}
```

The SDK starts `copilot --acp --stdio`, loads the bundled security plugin
directly, and validates the canonical artifacts after Copilot finishes. Copilot
permissions are tool-oriented rather than a filesystem sandbox: scan sessions
allow the read, edit, search, and command tools needed by the workflow, while
finding-comparison sessions deny all tool permission requests.
