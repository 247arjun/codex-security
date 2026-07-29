# Codex Security

`@openai/codex-security` is a CLI and TypeScript SDK for finding, validating,
and fixing security vulnerabilities. Model inference and authentication are
provided by the official GitHub Copilot SDK and its bundled Copilot runtime;
OpenAI API keys are not used.

## Quick start

Requires Node.js 22.12 or later, Python 3.10 or later, Git, and a GitHub account
with Copilot access. Sign in with `gh`, then run:

```bash
gh auth login
npm install @openai/codex-security
npx codex-security scan .
```

The runtime also accepts `COPILOT_GITHUB_TOKEN`, `GH_TOKEN`, or `GITHUB_TOKEN`
for noninteractive use. Never bake a token into an image.

## CLI usage

```bash
npx codex-security scan /path/to/repository
npx codex-security scan . --path src --path tests
npx codex-security scan . --diff origin/main
npx codex-security scan . --working-tree
npx codex-security scan . --mode deep
npx codex-security scans list .
```

Run `npx codex-security <command> --help` for complete options. The
[package documentation](sdk/typescript/README.md) covers bulk scans, finding
management, exports, containers, CI, state, and the Copilot security boundary.

## TypeScript SDK

```ts
import { CodexSecurity } from "@openai/codex-security";

await using security = new CodexSecurity();
const result = await security.run(".");
console.log(result.reportPath);
```

The SDK starts its bundled Copilot runtime lazily. Scans run without ambient
Copilot configuration, repository instructions, memory, host Git operations,
or generic shell and filesystem tools. Scanner-owned tools constrain reads to
the repository and packaged guidance and writes to the scan output directory.
These application-level constraints are not an OS sandbox; use the hardened
container when the runtime itself must be isolated from the host.

Scan history is stored in the Codex Security workbench state directory. Set
`CODEX_SECURITY_STATE_DIR` to a writable directory outside the repository when
needed. See [`sdk/typescript/README.md`](sdk/typescript/README.md) for CLI,
container, configuration, and trust-boundary details.
