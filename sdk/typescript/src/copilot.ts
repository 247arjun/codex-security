import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { Readable, Writable } from "node:stream";
import * as acp from "@agentclientprotocol/sdk";
import { CodexSecurityError, PluginBootstrapError } from "./errors.js";
import { resolveTrustedExecutable } from "./trusted-executable.js";

const MAX_STDERR_BYTES = 1024 * 1024;

export interface CopilotTurnOptions {
  executable?: string;
  workingDirectory: string;
  additionalDirectories?: string[];
  pluginRoot?: string;
  environment?: NodeJS.ProcessEnv;
  model?: string;
  reasoningEffort?: string;
  prompt: string;
  signal?: AbortSignal;
  onSessionStarted?: (sessionId: string) => void;
  onMessage?: (text: string) => void;
  permissionPolicy?: "scan" | "deny-all";
}

export interface CopilotTurnResult {
  sessionId: string;
  finalResponse: string;
  stopReason: acp.StopReason;
  usage?: acp.Usage | null;
}

export async function runCopilotTurn(
  options: CopilotTurnOptions,
): Promise<CopilotTurnResult> {
  options.signal?.throwIfAborted();
  const environment = options.environment ?? process.env;
  const resolved = await resolveTrustedExecutable(
    options.executable ?? environment["COPILOT_CLI_PATH"] ?? "copilot",
    environment,
    options.workingDirectory,
  );
  if (resolved === null) {
    throw new PluginBootstrapError(
      "GitHub Copilot CLI is required. Install 'copilot' and run 'copilot login' before using Codex Security.",
    );
  }

  const args = [
    "--acp",
    "--stdio",
    "--no-auto-update",
    "--no-remote",
    "--no-remote-export",
    "--disable-builtin-mcps",
    "--no-custom-instructions",
    "--no-ask-user",
    "--mode",
    "autopilot",
    "--max-autopilot-continues",
    "20",
    ...(options.pluginRoot === undefined
      ? []
      : ["--plugin-dir", options.pluginRoot]),
    ...(options.model === undefined ? [] : ["--model", options.model]),
    ...(options.reasoningEffort === undefined
      ? []
      : ["--reasoning-effort", options.reasoningEffort]),
  ];
  const child = spawn(resolved.executable, args, {
    cwd: options.workingDirectory,
    env: resolved.environment,
    stdio: ["pipe", "pipe", "pipe"],
    windowsHide: true,
  });
  const stderr = captureStderr(child);
  const processFailure = childProcessFailure(child);
  try {
    const result = await Promise.race([
      runAcpTurn(child, options),
      processFailure.then((failure) => {
        throw failure;
      }),
    ]);
    return result;
  } catch (error) {
    options.signal?.throwIfAborted();
    const detail = stderr.value().trim();
    if (isAuthenticationFailure(error, detail)) {
      throw new PluginBootstrapError(
        "GitHub Copilot authentication is required. Run 'copilot login' and retry.",
        { cause: error },
      );
    }
    if (error instanceof CodexSecurityError) throw error;
    throw new CodexSecurityError(
      detail.length > 0
        ? `GitHub Copilot CLI failed: ${detail}`
        : "GitHub Copilot CLI failed.",
      { cause: error },
    );
  } finally {
    await terminateChild(child);
  }
}

async function runAcpTurn(
  child: ChildProcessWithoutNullStreams,
  options: CopilotTurnOptions,
): Promise<CopilotTurnResult> {
  const stream = acp.ndJsonStream(
    Writable.toWeb(child.stdin) as WritableStream<Uint8Array>,
    Readable.toWeb(child.stdout) as ReadableStream<Uint8Array>,
  );
  let sessionId: string | null = null;
  let finalResponse = "";
  const application = acp
    .client({ name: "codex-security" })
    .onRequest(acp.methods.client.session.requestPermission, ({ params }) => {
      if (
        options.permissionPolicy !== "scan" ||
        !isScanToolKind(params.toolCall.kind)
      ) {
        return { outcome: { outcome: "cancelled" as const } };
      }
      const allowed = params.options.find(
        (option) => option.kind === "allow_once",
      );
      return allowed === undefined
        ? { outcome: { outcome: "cancelled" as const } }
        : {
            outcome: {
              outcome: "selected" as const,
              optionId: allowed.optionId,
            },
          };
    })
    .onNotification(acp.methods.client.session.update, ({ params }) => {
      if (
        params.sessionId !== sessionId ||
        params.update.sessionUpdate !== "agent_message_chunk" ||
        params.update.content.type !== "text"
      ) {
        return;
      }

      finalResponse += params.update.content.text;
      options.onMessage?.(params.update.content.text);
    });

  return await application.connectWith(stream, async (context) => {
    const initialized = await context.request(
      acp.methods.agent.initialize,
      {
        protocolVersion: acp.PROTOCOL_VERSION,
        clientCapabilities: {},
        clientInfo: { name: "codex-security", version: "0.1.1" },
      },
      { cancellationSignal: options.signal },
    );
    if (initialized.protocolVersion !== acp.PROTOCOL_VERSION) {
      throw new PluginBootstrapError(
        `GitHub Copilot CLI negotiated unsupported ACP version ${initialized.protocolVersion}.`,
      );
    }
    const builder = context
      .buildSession(options.workingDirectory)
      .withAdditionalDirectories(
        [...new Set(options.additionalDirectories ?? [])].filter(
          (path) => path !== options.workingDirectory,
        ),
      );
    return await builder.withSession(async (session) => {
      sessionId = session.sessionId;
      const cancel = (): void => {
        void context
          .notify(acp.methods.agent.session.cancel, {
            sessionId: session.sessionId,
          })
          .catch(() => undefined);
      };
      options.signal?.addEventListener("abort", cancel, { once: true });
      try {
        options.onSessionStarted?.(session.sessionId);
        options.signal?.throwIfAborted();
        const response = await session.prompt(options.prompt, {
          cancellationSignal: options.signal,
        });
        if (response.stopReason !== "end_turn") {
          throw new CodexSecurityError(
            `GitHub Copilot stopped before completing the scan: ${response.stopReason}.`,
          );
        }
        return {
          sessionId: session.sessionId,
          finalResponse,
          stopReason: response.stopReason,
          usage: response.usage,
        };
      } finally {
        options.signal?.removeEventListener("abort", cancel);
      }
    });
  });
}

function isScanToolKind(kind: acp.ToolKind | null | undefined): boolean {
  return (
    kind !== undefined &&
    kind !== null &&
    ["read", "edit", "delete", "move", "search", "execute", "think"].includes(
      kind,
    )
  );
}

function captureStderr(child: ChildProcessWithoutNullStreams): {
  value(): string;
} {
  child.stderr.setEncoding("utf8");
  let value = "";
  child.stderr.on("data", (chunk: string) => {
    value = `${value}${chunk}`.slice(-MAX_STDERR_BYTES);
  });
  return { value: () => value };
}

function childProcessFailure(
  child: ChildProcessWithoutNullStreams,
): Promise<Error> {
  return new Promise((resolve) => {
    child.once("error", resolve);
    child.once("exit", (code, signal) => {
      resolve(
        new Error(
          `GitHub Copilot CLI exited before the ACP session completed (${signal ?? code ?? "unknown"}).`,
        ),
      );
    });
  });
}

async function terminateChild(
  child: ChildProcessWithoutNullStreams,
): Promise<void> {
  child.stdin.end();
  if (child.exitCode !== null || child.signalCode !== null) return;
  child.kill("SIGTERM");
  if (await waitForExit(child, 2_000)) return;
  child.kill("SIGKILL");
  await waitForExit(child, 2_000);
}

function waitForExit(
  child: ChildProcessWithoutNullStreams,
  timeoutMilliseconds: number,
): Promise<boolean> {
  if (child.exitCode !== null || child.signalCode !== null) {
    return Promise.resolve(true);
  }
  return new Promise((resolve) => {
    const onExit = (): void => {
      clearTimeout(timeout);
      resolve(true);
    };
    const timeout = setTimeout(() => {
      child.off("exit", onExit);
      resolve(child.exitCode !== null || child.signalCode !== null);
    }, timeoutMilliseconds);
    timeout.unref();
    child.once("exit", onExit);
  });
}

function isAuthenticationFailure(error: unknown, stderr: string): boolean {
  const message = `${error instanceof Error ? error.message : String(error)}\n${stderr}`;
  return /not logged in|not authenticated|authentication required|copilot login|401|unauthorized/iu.test(
    message,
  );
}
