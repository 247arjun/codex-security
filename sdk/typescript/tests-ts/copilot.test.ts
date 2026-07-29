import { chmod, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { PROTOCOL_VERSION } from "@agentclientprotocol/sdk";
import { runCopilotTurn } from "../src/copilot.js";

let root: string;
let executable: string;
let workingDirectory: string;

beforeAll(async () => {
  root = await mkdtemp(join(tmpdir(), "codex-security-acp-test-"));
  executable = join(root, "fake-copilot");
  workingDirectory = join(root, "work");
  await mkdir(workingDirectory);
  await writeFile(
    executable,
    `#!/usr/bin/env node
const readline = require("node:readline");
const sessionId = "fake-session";
let promptId;
const send = (value) => process.stdout.write(JSON.stringify(value) + "\\n");
const finish = (permission) => {
  send({ jsonrpc: "2.0", method: "session/update", params: {
    sessionId,
    update: { sessionUpdate: "agent_message_chunk", content: {
      type: "text",
      text: permission === undefined ? "completed" : JSON.stringify(permission),
    } },
  } });
  send({ jsonrpc: "2.0", id: promptId, result: {
    stopReason: "end_turn",
    usage: { totalTokens: 3, inputTokens: 2, outputTokens: 1 },
  } });
};
readline.createInterface({ input: process.stdin }).on("line", (line) => {
  const message = JSON.parse(line);
  if (message.method === "initialize") {
    if (process.env.FAKE_ACP_AUTH === "missing") {
      process.stderr.write("not logged in; run copilot login\\n");
      process.exit(1);
    }
    send({ jsonrpc: "2.0", id: message.id, result: {
      protocolVersion: ${PROTOCOL_VERSION},
      agentCapabilities: {},
    } });
  } else if (message.method === "session/new") {
    send({ jsonrpc: "2.0", id: message.id, result: { sessionId } });
  } else if (message.method === "session/prompt") {
    promptId = message.id;
    if (process.env.FAKE_ACP_WAIT === "1") return;
    const kind = process.env.FAKE_ACP_PERMISSION;
    if (kind) {
      send({ jsonrpc: "2.0", id: 900, method: "session/request_permission", params: {
        sessionId,
        toolCall: { toolCallId: "tool-1", kind },
        options: [{ optionId: "once", name: "Allow", kind: "allow_once" }],
      } });
    } else {
      finish();
    }
  } else if (message.method === "session/cancel" && promptId !== undefined) {
    send({ jsonrpc: "2.0", id: promptId, result: { stopReason: "cancelled" } });
  } else if (message.id === 900) {
    finish(message.result.outcome);
  }
});
`,
    { mode: 0o700 },
  );
  await chmod(executable, 0o700);
});

afterAll(async () => {
  await rm(root, { recursive: true, force: true });
});

describe("Copilot ACP adapter", () => {
  test("runs one ACP session and captures streamed output", async () => {
    const started: string[] = [];
    const result = await runCopilotTurn({
      executable,
      workingDirectory,
      prompt: "scan",
      onSessionStarted: (sessionId) => started.push(sessionId),
    });

    expect(started).toEqual(["fake-session"]);
    expect(result).toEqual({
      sessionId: "fake-session",
      finalResponse: "completed",
      stopReason: "end_turn",
      usage: { totalTokens: 3, inputTokens: 2, outputTokens: 1 },
    });
  });

  test("allows scan tools but denies comparison tools", async () => {
    const allowed = await runCopilotTurn({
      executable,
      workingDirectory,
      environment: { ...process.env, FAKE_ACP_PERMISSION: "read" },
      prompt: "scan",
      permissionPolicy: "scan",
    });
    const denied = await runCopilotTurn({
      executable,
      workingDirectory,
      environment: { ...process.env, FAKE_ACP_PERMISSION: "read" },
      prompt: "compare",
      permissionPolicy: "deny-all",
    });

    expect(JSON.parse(allowed.finalResponse)).toEqual({
      outcome: "selected",
      optionId: "once",
    });
    expect(JSON.parse(denied.finalResponse)).toEqual({ outcome: "cancelled" });
  });

  test("reports missing executable and authentication guidance", async () => {
    await expect(
      runCopilotTurn({
        executable: join(root, "missing"),
        workingDirectory,
        prompt: "scan",
      }),
    ).rejects.toThrow("Install 'copilot'");
    await expect(
      runCopilotTurn({
        executable,
        workingDirectory,
        environment: { ...process.env, FAKE_ACP_AUTH: "missing" },
        prompt: "scan",
      }),
    ).rejects.toThrow("copilot login");
  });

  test("cancels an active ACP prompt without an unhandled rejection", async () => {
    const controller = new AbortController();
    const unhandled: unknown[] = [];
    const onUnhandled = (error: unknown): void => {
      unhandled.push(error);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const turn = runCopilotTurn({
        executable,
        workingDirectory,
        environment: { ...process.env, FAKE_ACP_WAIT: "1" },
        prompt: "scan",
        signal: controller.signal,
        onSessionStarted: () => controller.abort(new Error("cancelled")),
      });
      await expect(turn).rejects.toThrow("cancelled");
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });
});
