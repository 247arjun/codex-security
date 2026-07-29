import { afterEach, describe, expect, test } from "bun:test";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, mkdir, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { promisify } from "node:util";
import type { SessionConfig, Tool, ToolInvocation } from "@github/copilot-sdk";
import {
  CodexSecurity,
  type CodexSecurityConfig,
  type ScanWorkerStatus,
} from "../src/index.js";
import type {
  CopilotRuntimeOptions,
  CopilotTurnOptions,
  CopilotTurnResult,
} from "../src/copilot.js";

const run = promisify(execFile);
const temporaryDirectories: string[] = [];
const invocation: ToolInvocation = {
  sessionId: "session",
  toolCallId: "call",
  toolName: "test",
  arguments: {},
};

afterEach(async () => {
  await Promise.all(
    temporaryDirectories
      .splice(0)
      .map(async (path) => await rm(path, { recursive: true, force: true })),
  );
});

function promptValue(prompt: string, label: string): string {
  const line = prompt
    .split("\n")
    .find((candidate) => candidate.startsWith(`${label}: `));
  if (line === undefined) throw new Error(`Missing prompt value: ${label}`);
  return JSON.parse(line.slice(label.length + 2));
}

async function writeWithTool(
  tools: Tool[],
  path: string,
  payload: unknown,
): Promise<void> {
  const handler = tools.find(
    ({ name }) => name === "codex_security_write_file",
  )?.handler;
  if (handler === undefined) throw new Error("Missing scanner write tool");
  await handler({ path, content: `${JSON.stringify(payload)}\n` }, invocation);
}

describe("CodexSecurity Copilot orchestration", () => {
  test("runs a canonical scan through a constrained Copilot session", async () => {
    const root = await mkdtemp(join(tmpdir(), "codex-security-copilot-api-"));
    temporaryDirectories.push(root);
    const repository = join(root, "repository");
    const output = join(root, "output");
    const state = join(root, "state");
    await Promise.all([mkdir(repository), mkdir(state)]);
    await writeFile(join(repository, "app.ts"), "export const safe = true;\n");
    await run("git", ["init", "--quiet"], { cwd: repository });
    await run("git", ["add", "app.ts"], { cwd: repository });
    await run(
      "git",
      [
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.com",
        "commit",
        "--quiet",
        "-m",
        "fixture",
      ],
      { cwd: repository },
    );
    const revision = (
      await run("git", ["rev-parse", "HEAD"], { cwd: repository })
    ).stdout.trim();

    let clientOptions: CopilotRuntimeOptions | undefined;
    let session: SessionConfig | undefined;
    let closed = false;
    const workerStatuses: ScanWorkerStatus[] = [];
    const copilot = {
      async authentication() {
        return { isAuthenticated: true, authType: "gh-cli" as const };
      },
      async runTurn(options: CopilotTurnOptions): Promise<CopilotTurnResult> {
        session = options.session;
        const scanId = promptValue(options.prompt, "Canonical scan ID");
        const targetId = promptValue(options.prompt, "Canonical target ID");
        const displayName = promptValue(
          options.prompt,
          "Canonical target display name",
        );
        const tools = options.session.tools ?? [];
        await writeWithTool(tools, "scan-manifest.json", {
          scan: {
            status: "completed",
            target: {
              kind: "git_revision",
              targetId,
              displayName,
            },
            scope: { includePaths: ["."], excludePaths: [] },
          },
        });
        await writeWithTool(tools, "findings.json", { findings: [] });
        await writeWithTool(tools, "coverage.json", {
          scanId,
          mode: "repository",
          completeness: "complete",
          inventoryStrategy: "repository",
          includePaths: ["."],
          excludePaths: [],
          surfaces: [],
          explicitExclusions: [],
          deferred: [],
        });
        options.onEvent?.({
          type: "assistant.message",
          id: "worker-status",
          parentId: null,
          timestamp: "2026-01-01T00:00:00Z",
          data: {
            content:
              'CODEX_SECURITY_WORKER_STATUS {"phase":"file_review","planned":2,"started":1}',
            messageId: "worker-status",
            toolRequests: [],
          },
        });
        return {
          sessionId: "copilot-session",
          status: "completed",
          finalResponse: "Canonical drafts written.",
          model: "actual-copilot-model",
        };
      },
      async close() {
        closed = true;
      },
    };
    const Constructor = CodexSecurity as unknown as new (
      config: CodexSecurityConfig,
      dependencies: Record<string, unknown>,
    ) => CodexSecurity;
    const client = new Constructor(
      {},
      {
        createCopilot(options: CopilotRuntimeOptions) {
          clientOptions = options;
          return copilot;
        },
        environment: {
          ...process.env,
          CODEX_SECURITY_STATE_DIR: state,
        },
        resolvePluginPython: async () => "/usr/bin/python3",
        async runWorkbench(
          _options: unknown,
          args: readonly string[],
        ): Promise<Record<string, unknown>> {
          if (args[0] === "register-cli-scan") {
            return {
              scanDir: args[args.indexOf("--scan-dir") + 1],
              scanId: "11111111-1111-4111-8111-111111111111",
              targetId: "target-test",
            };
          }
          if (args[0] === "get-scan-feedback") {
            return {
              scanId: "11111111-1111-4111-8111-111111111111",
              targetId: "target-test",
              falsePositives: [],
            };
          }
          if (args[0] === "complete-scan") {
            const findings = {
              documentType: "codex-security.findings",
              schemaVersion: "1.0",
              scanId: "11111111-1111-4111-8111-111111111111",
              findings: [],
            };
            const coverage = {
              documentType: "codex-security.coverage",
              schemaVersion: "1.0",
              scanId: "11111111-1111-4111-8111-111111111111",
              mode: "repository",
              completeness: "complete",
              inventoryStrategy: "repository",
              includePaths: ["."],
              excludePaths: [],
              surfaces: [],
              explicitExclusions: [],
              deferred: [],
            };
            const findingsBytes = `${JSON.stringify(findings, null, 2)}\n`;
            const coverageBytes = `${JSON.stringify(coverage, null, 2)}\n`;
            const completedAt = "2026-01-01T00:01:00Z";
            const manifest = {
              documentType: "codex-security.scan-manifest",
              schemaVersion: "1.0",
              scan: {
                id: "11111111-1111-4111-8111-111111111111",
                producer: {
                  name: "codex-security-plugin",
                  version: "0.1.14",
                },
                status: "completed",
                startedAt: "2026-01-01T00:00:00Z",
                completedAt,
                sealedAt: completedAt,
                target: {
                  kind: "git_revision",
                  targetId: "target-test",
                  displayName: basename(repository),
                  revision,
                },
                scope: { includePaths: ["."], excludePaths: [] },
                coverageRef: "coverage.json",
                findingsRef: "findings.json",
                artifacts: [
                  {
                    path: "findings.json",
                    sha256: createHash("sha256")
                      .update(findingsBytes)
                      .digest("hex"),
                    mediaType: "application/json",
                  },
                  {
                    path: "coverage.json",
                    sha256: createHash("sha256")
                      .update(coverageBytes)
                      .digest("hex"),
                    mediaType: "application/json",
                  },
                ],
              },
            };
            await Promise.all([
              writeFile(join(output, "findings.json"), findingsBytes),
              writeFile(join(output, "coverage.json"), coverageBytes),
              writeFile(
                join(output, "scan-manifest.json"),
                `${JSON.stringify(manifest, null, 2)}\n`,
              ),
              writeFile(join(output, "report.md"), "# No findings\n"),
            ]);
            return { scanId: args[2] };
          }
          if (args[0] === "fail-scan") return {};
          throw new Error(`Unexpected workbench command: ${args[0]}`);
        },
      },
    );

    try {
      const result = await client.run(repository, {
        outputDir: output,
        onWorkerStatus: (status) => workerStatuses.push(status),
      });
      expect(result.manifest.scan.status).toBe("completed");
      expect(result.findings.findings).toEqual([]);
      expect(result.threadId).toBe("copilot-session");
      expect(result.turnResult.model).toBe("actual-copilot-model");
      expect(workerStatuses).toEqual([
        {
          kind: "dispatch",
          phase: "file_review",
          planned: 2,
          started: 1,
        },
      ]);
      expect(clientOptions?.clientOptions?.useLoggedInUser).toBe(true);
      expect(session?.workingDirectory).toBe(await realpath(repository));
      expect(session).toMatchObject({
        enableConfigDiscovery: false,
        skipCustomInstructions: true,
        enableHostGitOperations: false,
        enableSessionStore: false,
        remoteSession: "off",
      });
      const availableTools = session?.availableTools;
      const toolNames =
        availableTools === undefined
          ? []
          : Array.isArray(availableTools)
            ? availableTools
            : availableTools.toArray();
      expect(toolNames.some((name: string) => name.includes("bash"))).toBe(
        false,
      );
      expect(
        await session?.hooks?.onPreToolUse?.(
          {
            timestamp: new Date(),
            sessionId: "session",
            workingDirectory: repository,
            toolName: "bash",
            toolArgs: {},
          },
          { sessionId: "session" },
        ),
      ).toMatchObject({ permissionDecision: "deny" });
    } finally {
      await client.close();
    }
    expect(closed).toBe(true);
  });
});
