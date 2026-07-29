import { describe, expect, test } from "bun:test";
import type {
  GetAuthStatusResponse,
  SessionConfig,
  SessionEvent,
} from "@github/copilot-sdk";
import {
  CopilotRuntime,
  copilotRuntimeEnvironment,
  type CopilotClientLike,
  type CopilotSessionLike,
} from "../src/copilot.js";
import { AuthenticationRequiredError } from "../src/errors.js";

const now = "2026-01-01T00:00:00.000Z";

function event(
  value:
    | {
        type: "assistant.message";
        data: { content: string; messageId: string };
      }
    | { type: "assistant.turn_end"; data: { turnId: string; model?: string } }
    | { type: "session.idle"; data: { aborted?: boolean } }
    | {
        type: "session.error";
        data: { errorType: string; message: string; statusCode?: number };
      },
): SessionEvent {
  return {
    ...value,
    id: crypto.randomUUID(),
    parentId: null,
    timestamp: now,
    ...(value.type === "session.idle" ? { ephemeral: true as const } : {}),
  } as SessionEvent;
}

class FakeSession implements CopilotSessionLike {
  readonly sessionId = "session-1";
  readonly calls: string[] = [];
  onEvent: (event: SessionEvent) => void = () => undefined;
  sendImpl: () => void = () => {
    this.onEvent(
      event({
        type: "assistant.message",
        data: { content: "complete", messageId: "message-1" },
      }),
    );
    this.onEvent(
      event({
        type: "assistant.turn_end",
        data: { turnId: "turn-1", model: "copilot-model" },
      }),
    );
    this.onEvent(event({ type: "session.idle", data: {} }));
  };
  abortImpl: () => void | Promise<void> = () => {
    this.onEvent(event({ type: "session.idle", data: { aborted: true } }));
  };
  disconnectImpl: () => void | Promise<void> = () => undefined;

  async send(prompt: string): Promise<string> {
    this.calls.push(`send:${prompt}`);
    this.sendImpl();
    return "message-1";
  }

  async abort(): Promise<void> {
    this.calls.push("abort");
    await this.abortImpl();
  }

  async disconnect(): Promise<void> {
    this.calls.push("disconnect");
    await this.disconnectImpl();
  }

  on(): () => void {
    return () => undefined;
  }
}

class FakeClient implements CopilotClientLike {
  readonly calls: string[] = [];
  readonly session = new FakeSession();
  authentication: GetAuthStatusResponse = {
    isAuthenticated: true,
    authType: "gh-cli",
  };
  sessionConfig?: SessionConfig;
  stopErrors: Error[] = [];
  pingImpl: () => void = () => undefined;

  async start(): Promise<void> {
    this.calls.push("start");
  }

  async stop(): Promise<Error[]> {
    this.calls.push("stop");
    return this.stopErrors;
  }

  async forceStop(): Promise<void> {
    this.calls.push("forceStop");
  }

  async ping(): Promise<unknown> {
    this.calls.push("ping");
    this.pingImpl();
    return {};
  }

  async getAuthStatus(): Promise<GetAuthStatusResponse> {
    this.calls.push("auth");
    return this.authentication;
  }

  async createSession(config: SessionConfig): Promise<CopilotSessionLike> {
    this.calls.push("createSession");
    this.sessionConfig = config;
    this.session.onEvent = (value) => config.onEvent?.(value);
    return this.session;
  }
}

describe("Copilot runtime", () => {
  test("filters inherited environment to runtime and authentication inputs", () => {
    expect(
      copilotRuntimeEnvironment({
        PATH: "/bin",
        COPILOT_GITHUB_TOKEN: "copilot",
        GITHUB_TOKEN: "github",
        GITHUB_COPILOT_CUSTOM: "custom",
        COPILOT_CLI_PATH: "/tmp/untrusted-copilot",
        COPILOT_SDK_DEFAULT_CONNECTION: "inprocess",
        OPENAI_API_KEY: "excluded",
        NODE_OPTIONS: "--require attacker.js",
      }),
    ).toEqual({
      PATH: "/bin",
      COPILOT_GITHUB_TOKEN: "copilot",
      GITHUB_TOKEN: "github",
    });
  });

  test("collects the final root response and closes the session and client", async () => {
    const client = new FakeClient();
    const runtime = new CopilotRuntime({ client });
    client.session.sendImpl = () => {
      client.session.onEvent({
        ...event({
          type: "assistant.message",
          data: { content: "worker", messageId: "worker-message" },
        }),
        agentId: "worker-1",
      });
      client.session.onEvent(
        event({
          type: "assistant.message",
          data: { content: "final", messageId: "message-1" },
        }),
      );
      client.session.onEvent(
        event({
          type: "assistant.turn_end",
          data: { turnId: "turn-1", model: "copilot-model" },
        }),
      );
      client.session.onEvent(event({ type: "session.idle", data: {} }));
    };

    await expect(
      runtime.runTurn({
        prompt: "scan",
        session: { workingDirectory: "/tmp" },
      }),
    ).resolves.toEqual({
      sessionId: "session-1",
      status: "completed",
      finalResponse: "final",
      model: "copilot-model",
    });
    expect(client.sessionConfig?.onEvent).toBeFunction();
    expect(client.session.calls).toEqual(["send:scan", "disconnect"]);
    await runtime.close();
    expect(client.calls).toEqual(["start", "auth", "createSession", "stop"]);
  });

  test("surfaces missing authentication before creating a session", async () => {
    const client = new FakeClient();
    client.authentication = {
      isAuthenticated: false,
      statusMessage: "No Copilot credentials",
    };
    const runtime = new CopilotRuntime({ client });

    await expect(
      runtime.runTurn({ prompt: "scan", session: {} }),
    ).rejects.toBeInstanceOf(AuthenticationRequiredError);
    expect(client.calls).not.toContain("createSession");
    await runtime.close();
    expect(client.calls).toEqual(["start", "auth", "stop"]);
  });

  test("bridges cancellation to session abort and disconnect", async () => {
    const client = new FakeClient();
    const runtime = new CopilotRuntime({ client });
    const controller = new AbortController();
    client.session.sendImpl = () => controller.abort(new Error("cancelled"));

    await expect(
      runtime.runTurn({
        prompt: "scan",
        session: {},
        signal: controller.signal,
      }),
    ).rejects.toThrow("cancelled");
    expect(client.session.calls).toEqual(["send:scan", "abort", "disconnect"]);
    await runtime.close();
  });

  test("rejects an active turn when the runtime connection is lost", async () => {
    const client = new FakeClient();
    client.session.sendImpl = () => undefined;
    client.pingImpl = () => {
      throw new Error("connection closed");
    };
    client.session.disconnectImpl = () => new Promise(() => undefined);
    const runtime = new CopilotRuntime({
      client,
      runtimeCheckIntervalMs: 1,
      runtimeCheckTimeoutMs: 50,
    });

    await expect(
      runtime.runTurn({ prompt: "scan", session: {} }),
    ).rejects.toThrow("runtime connection was lost");
    expect(client.session.calls).toEqual(["send:scan"]);
    expect(client.calls).toContain("forceStop");
    await runtime.close();
  });

  test("force-stops an abort RPC that hangs after terminal idle", async () => {
    const client = new FakeClient();
    const controller = new AbortController();
    client.session.sendImpl = () =>
      controller.abort(new Error("cancelled without idle"));
    client.session.abortImpl = () => {
      client.session.onEvent(
        event({ type: "session.idle", data: { aborted: true } }),
      );
      return new Promise(() => undefined);
    };
    const runtime = new CopilotRuntime({
      client,
      abortGracePeriodMs: 1,
      runtimeCheckIntervalMs: 1_000,
      runtimeCheckTimeoutMs: 50,
    });

    await expect(
      runtime.runTurn({
        prompt: "scan",
        session: {},
        signal: controller.signal,
      }),
    ).rejects.toThrow("cancelled without idle");
    expect(client.calls).toContain("forceStop");
    await runtime.close();
  });

  test("bounds session disconnect and force-stops the runtime", async () => {
    const client = new FakeClient();
    client.session.disconnectImpl = () => new Promise(() => undefined);
    const runtime = new CopilotRuntime({
      client,
      runtimeCheckIntervalMs: 1_000,
      runtimeCheckTimeoutMs: 1,
    });

    await expect(
      runtime.runTurn({ prompt: "scan", session: {} }),
    ).rejects.toThrow("session disconnect timed out");
    expect(client.calls).toContain("forceStop");
    await runtime.close();
  });

  test("rejects early session errors and force-stops failed cleanup", async () => {
    const client = new FakeClient();
    const originalCreate = client.createSession.bind(client);
    client.createSession = async (config) => {
      const session = await originalCreate(config);
      config.onEvent?.(
        event({
          type: "session.error",
          data: {
            errorType: "authentication",
            message: "expired",
            statusCode: 401,
          },
        }),
      );
      return session;
    };
    const runtime = new CopilotRuntime({ client });

    await expect(
      runtime.runTurn({ prompt: "scan", session: {} }),
    ).rejects.toBeInstanceOf(AuthenticationRequiredError);
    client.stopErrors = [new Error("still running")];
    await expect(runtime.close()).rejects.toBeInstanceOf(AggregateError);
    expect(client.calls).toContain("forceStop");
  });
});
