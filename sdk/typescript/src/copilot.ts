import {
  CopilotClient,
  RuntimeConnection,
  type CopilotClientOptions,
  type GetAuthStatusResponse,
  type SessionConfig,
  type SessionEvent,
} from "@github/copilot-sdk";
import { AuthenticationRequiredError, CodexSecurityError } from "./errors.js";

export interface CopilotClientLike {
  start(): Promise<void>;
  stop(): Promise<Error[]>;
  forceStop(): Promise<void>;
  ping(message?: string): Promise<unknown>;
  getAuthStatus(): Promise<GetAuthStatusResponse>;
  createSession(config: SessionConfig): Promise<CopilotSessionLike>;
}

export interface CopilotSessionLike {
  readonly sessionId: string;
  send(prompt: string): Promise<string>;
  abort(): Promise<void>;
  disconnect(): Promise<void>;
  on(handler: (event: SessionEvent) => void | Promise<void>): () => void;
}

export interface CopilotRuntimeOptions {
  client?: CopilotClientLike;
  clientOptions?: CopilotClientOptions;
  runtimeCheckIntervalMs?: number;
  runtimeCheckTimeoutMs?: number;
  abortGracePeriodMs?: number;
}

export function copilotRuntimeEnvironment(
  source: NodeJS.ProcessEnv = process.env,
): Record<string, string> {
  const allowed = new Set([
    "ALL_PROXY",
    "COMSPEC",
    "COPILOT_GITHUB_TOKEN",
    "GH_ENTERPRISE_TOKEN",
    "GH_HOST",
    "GH_TOKEN",
    "GITHUB_ENTERPRISE_TOKEN",
    "GITHUB_TOKEN",
    "HOME",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "LANG",
    "LC_ALL",
    "NO_PROXY",
    "PATH",
    "PATHEXT",
    "SSL_CERT_DIR",
    "SSL_CERT_FILE",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "USERPROFILE",
  ]);
  const environment: Record<string, string> = {};
  for (const [name, value] of Object.entries(source)) {
    const upper = name.toUpperCase();
    if (value !== undefined && allowed.has(upper)) {
      environment[name] = value;
    }
  }
  return environment;
}

export interface CopilotTurnOptions {
  prompt: string;
  session: Omit<SessionConfig, "onEvent">;
  signal?: AbortSignal;
  onEvent?: (event: SessionEvent) => void;
  onSessionStarted?: (sessionId: string) => void;
}

export interface CopilotTurnResult {
  sessionId: string;
  status: "completed";
  finalResponse: string;
  model?: string;
}

export class CopilotRuntime {
  readonly #client: CopilotClientLike;
  readonly #runtimeCheckIntervalMs: number;
  readonly #runtimeCheckTimeoutMs: number;
  readonly #abortGracePeriodMs: number;
  #startPromise: Promise<void> | null = null;
  #closePromise: Promise<void> | null = null;
  #clientStartAttempted = false;
  #closed = false;

  public constructor(options: CopilotRuntimeOptions = {}) {
    this.#client =
      options.client ??
      (new CopilotClient({
        ...options.clientOptions,
        mode: "empty",
        connection: RuntimeConnection.forStdio(),
      }) as CopilotClientLike);
    this.#runtimeCheckIntervalMs = positiveDuration(
      options.runtimeCheckIntervalMs,
      10_000,
    );
    this.#runtimeCheckTimeoutMs = positiveDuration(
      options.runtimeCheckTimeoutMs,
      10_000,
    );
    this.#abortGracePeriodMs = positiveDuration(
      options.abortGracePeriodMs,
      10_000,
    );
  }

  public async start(): Promise<void> {
    this.#requireOpen();
    if (this.#startPromise === null) {
      const startPromise = this.#startClient();
      this.#startPromise = startPromise;
      void startPromise.catch(() => {
        if (this.#startPromise === startPromise) this.#startPromise = null;
      });
    }
    await this.#startPromise;
    this.#requireOpen();
  }

  public async authentication(): Promise<GetAuthStatusResponse> {
    await this.start();
    return await this.#client.getAuthStatus();
  }

  public async runTurn(
    options: CopilotTurnOptions,
  ): Promise<CopilotTurnResult> {
    await this.start();
    throwIfAborted(options.signal);

    let session: CopilotSessionLike | null = null;
    let messageSubmitted = false;
    let finalResponse = "";
    let model: string | undefined;
    let settled = false;
    let failed = false;
    let runtimeUnhealthy = false;
    let resolveTerminal!: (aborted: boolean) => void;
    let rejectTerminal!: (error: unknown) => void;
    const terminal = new Promise<boolean>((resolve, reject) => {
      resolveTerminal = resolve;
      rejectTerminal = reject;
    });
    void terminal.catch(() => undefined);
    const handleEvent = (event: SessionEvent): void => {
      options.onEvent?.(event);
      if (event.agentId !== undefined) return;
      if (event.type === "assistant.message") {
        finalResponse = event.data.content;
      } else if (event.type === "assistant.turn_end") {
        model = event.data.model ?? model;
      } else if (event.type === "session.error" && !settled) {
        settled = true;
        rejectTerminal(copilotEventError(event));
      } else if (
        event.type === "session.idle" &&
        messageSubmitted &&
        !settled
      ) {
        settled = true;
        resolveTerminal(event.data.aborted === true);
      }
    };

    try {
      session = await this.#client.createSession({
        ...options.session,
        onEvent: handleEvent,
      });
      options.onSessionStarted?.(session.sessionId);
      throwIfAborted(options.signal);

      const activeSession = session;
      let abortPromise: Promise<void> | null = null;
      const abort = (): void => {
        if (abortPromise !== null) return;
        abortPromise = withTimeout(
          activeSession.abort(),
          this.#abortGracePeriodMs,
          "Copilot did not acknowledge cancellation before the runtime was force-stopped.",
        ).catch(async (error: unknown) => {
          let cancellationError = error;
          if (error instanceof CopilotTimeoutError) {
            try {
              await this.#forceStopRuntime();
            } catch (forceError) {
              cancellationError = new AggregateError(
                [error, normalizeCopilotError(forceError)],
                "Copilot cancellation and force-stop failed.",
                { cause: forceError },
              );
            }
          }
          if (!settled) {
            settled = true;
            rejectTerminal(cancellationError);
          }
          throw cancellationError;
        });
        void abortPromise.catch(() => undefined);
      };
      options.signal?.addEventListener("abort", abort, { once: true });
      const runtimeMonitor = monitorRuntime(
        this.#client,
        this.#runtimeCheckIntervalMs,
        this.#runtimeCheckTimeoutMs,
      );
      try {
        if (options.signal?.aborted) {
          abort();
          throwIfAborted(options.signal);
        }
        messageSubmitted = true;
        await Promise.race([
          activeSession.send(options.prompt),
          terminal.then(() => undefined),
          runtimeMonitor.failure,
        ]);
        const aborted = await Promise.race([terminal, runtimeMonitor.failure]);
        if (abortPromise !== null) await abortPromise;
        if (aborted || options.signal?.aborted) {
          throw (
            options.signal?.reason ?? new DOMException("Aborted", "AbortError")
          );
        }
      } finally {
        runtimeMonitor.stop();
        options.signal?.removeEventListener("abort", abort);
      }

      if (finalResponse.trim().length === 0) {
        throw new CodexSecurityError(
          "Copilot completed the turn without a final assistant message.",
        );
      }
      return {
        sessionId: session.sessionId,
        status: "completed",
        finalResponse,
        ...(model === undefined ? {} : { model }),
      };
    } catch (error) {
      failed = true;
      runtimeUnhealthy = error instanceof RuntimeConnectionLostError;
      if (options.signal?.aborted) {
        throw options.signal.reason ?? error;
      }
      throw normalizeCopilotError(error);
    } finally {
      if (session !== null && this.#clientStartAttempted) {
        const closedBeforeCleanup = this.#closed;
        if (runtimeUnhealthy) {
          try {
            await this.#forceStopRuntime();
          } catch (error) {
            if (!failed) throw normalizeCopilotError(error);
          }
        } else {
          try {
            await withTimeout(
              session.disconnect(),
              this.#runtimeCheckTimeoutMs,
              "Copilot session disconnect timed out.",
            );
          } catch (error) {
            let cleanupError = normalizeCopilotError(error);
            if (error instanceof CopilotTimeoutError) {
              try {
                await this.#forceStopRuntime();
              } catch (forceError) {
                cleanupError = new AggregateError(
                  [cleanupError, normalizeCopilotError(forceError)],
                  "Copilot session cleanup and force-stop failed.",
                  { cause: forceError },
                );
              }
            }
            if (!failed && !closedBeforeCleanup) throw cleanupError;
          }
        }
      }
    }
  }

  public async close(): Promise<void> {
    if (this.#closePromise !== null) return await this.#closePromise;
    this.#closed = true;
    this.#closePromise = this.#finishClose();
    await this.#closePromise;
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  async #startClient(): Promise<void> {
    try {
      this.#clientStartAttempted = true;
      await this.#client.start();
      const authentication = await this.#client.getAuthStatus();
      if (!authentication.isAuthenticated) {
        throw new AuthenticationRequiredError(
          authentication.statusMessage?.trim() ||
            "GitHub Copilot authentication is required. Run 'gh auth login', or set COPILOT_GITHUB_TOKEN, GH_TOKEN, or GITHUB_TOKEN.",
        );
      }
    } catch (error) {
      throw normalizeCopilotError(error);
    }
  }

  async #finishClose(): Promise<void> {
    const started = this.#startPromise;
    if (started !== null) await started.catch(() => undefined);
    if (!this.#clientStartAttempted) return;
    let errors: Error[];
    try {
      errors = await this.#client.stop();
    } catch (error) {
      try {
        await this.#client.forceStop();
      } catch (forceError) {
        throw new AggregateError(
          [normalizeCopilotError(error), normalizeCopilotError(forceError)],
          "Copilot runtime cleanup and force-stop failed.",
          { cause: error },
        );
      }
      throw normalizeCopilotError(error);
    }
    if (errors.length > 0) {
      try {
        await this.#client.forceStop();
      } catch (forceError) {
        throw new AggregateError(
          [...errors, normalizeCopilotError(forceError)],
          "Copilot runtime cleanup and force-stop failed.",
          { cause: errors[0] },
        );
      }
      throw new AggregateError(
        errors,
        "Copilot runtime cleanup failed; the runtime was force-stopped.",
      );
    }
    this.#clientStartAttempted = false;
  }

  async #forceStopRuntime(): Promise<void> {
    this.#closed = true;
    await withTimeout(
      this.#client.forceStop(),
      this.#runtimeCheckTimeoutMs,
      "Copilot runtime force-stop timed out.",
    );
    this.#clientStartAttempted = false;
  }

  #requireOpen(): void {
    if (this.#closed) {
      throw new CodexSecurityError("Copilot runtime is closed.");
    }
  }
}

function copilotEventError(
  event: Extract<SessionEvent, { type: "session.error" }>,
): CodexSecurityError {
  const detail = event.data.statusCode
    ? `${event.data.message} (HTTP ${event.data.statusCode})`
    : event.data.message;
  if (event.data.errorType === "authentication") {
    return new AuthenticationRequiredError(
      `${detail}. Run 'gh auth login', or set COPILOT_GITHUB_TOKEN, GH_TOKEN, or GITHUB_TOKEN.`,
    );
  }
  return new CodexSecurityError(detail);
}

function normalizeCopilotError(error: unknown): Error {
  if (error instanceof CodexSecurityError) return error;
  const message = error instanceof Error ? error.message : String(error);
  if (/\b(?:auth|login|credential|unauthorized|401)\b/iu.test(message)) {
    return new AuthenticationRequiredError(
      `${message}. Run 'gh auth login', or set COPILOT_GITHUB_TOKEN, GH_TOKEN, or GITHUB_TOKEN.`,
      { cause: error },
    );
  }
  return new CodexSecurityError(`Copilot SDK failed: ${message}`, {
    cause: error,
  });
}

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw signal.reason ?? new DOMException("Aborted", "AbortError");
  }
}

interface RuntimeMonitor {
  readonly failure: Promise<never>;
  stop(): void;
}

class CopilotTimeoutError extends CodexSecurityError {}

class RuntimeConnectionLostError extends CodexSecurityError {}

function monitorRuntime(
  client: CopilotClientLike,
  intervalMs: number,
  timeoutMs: number,
): RuntimeMonitor {
  let stopped = false;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let rejectFailure!: (error: unknown) => void;
  const failure = new Promise<never>((_resolve, reject) => {
    rejectFailure = reject;
  });
  void failure.catch(() => undefined);
  const check = async (): Promise<void> => {
    try {
      await withTimeout(
        client.ping("codex-security-runtime-health"),
        timeoutMs,
        "Copilot runtime health check timed out.",
      );
    } catch (error) {
      if (!stopped) {
        rejectFailure(
          new RuntimeConnectionLostError(
            `Copilot runtime connection was lost: ${
              error instanceof Error ? error.message : String(error)
            }`,
            { cause: error },
          ),
        );
      }
      return;
    }
    if (!stopped) timer = setTimeout(() => void check(), intervalMs);
  };
  timer = setTimeout(() => void check(), intervalMs);
  return {
    failure,
    stop() {
      stopped = true;
      if (timer !== null) clearTimeout(timer);
    },
  };
}

async function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  message: string,
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | null = null;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(
          () => reject(new CopilotTimeoutError(message)),
          timeoutMs,
        );
      }),
    ]);
  } finally {
    if (timer !== null) clearTimeout(timer);
  }
}

function positiveDuration(value: number | undefined, fallback: number): number {
  if (value === undefined) return fallback;
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new CodexSecurityError(
      "Copilot runtime timing values must be positive integers.",
    );
  }
  return value;
}
