import type { SessionEvent } from "@github/copilot-sdk";
import { describe, expect, test } from "bun:test";
import { workerStatusFromEvent } from "../src/worker-progress.js";

function messageEvent(
  content: string,
  agentId?: string,
): Extract<SessionEvent, { type: "assistant.message" }> {
  return {
    type: "assistant.message",
    id: "event-1",
    parentId: null,
    timestamp: "2026-01-01T00:00:00Z",
    ...(agentId === undefined ? {} : { agentId }),
    data: {
      content,
      messageId: "message-1",
      toolRequests: [],
    },
  };
}

describe("worker progress events", () => {
  test("reads a bounded dispatch marker from a root Copilot message", () => {
    expect(
      workerStatusFromEvent(
        messageEvent(
          'Reviewing the ranked worklist.\nCODEX_SECURITY_WORKER_STATUS {"phase":"file_review","planned":6,"started":3}',
        ),
      ),
    ).toEqual({
      kind: "dispatch",
      phase: "file_review",
      planned: 6,
      started: 3,
    });
    expect(
      workerStatusFromEvent(
        messageEvent(
          'CODEX_SECURITY_WORKER_STATUS {"phase":"ranking","planned":6,"started":0}',
        ),
      ),
    ).toEqual({ kind: "dispatch", phase: "ranking", planned: 6, started: 0 });
  });

  test("ignores subagent, unrelated, malformed, conflicting, and oversized events", () => {
    for (const event of [
      messageEvent(
        'CODEX_SECURITY_WORKER_STATUS {"phase":"ranking","planned":2,"started":1}',
        "subagent-1",
      ),
      messageEvent("No worker status in this response."),
      messageEvent("CODEX_SECURITY_WORKER_STATUS not-json"),
      messageEvent(
        'CODEX_SECURITY_WORKER_STATUS {"phase":"ranking","planned":2,"started":3}',
      ),
      messageEvent(
        'CODEX_SECURITY_WORKER_STATUS {"phase":"ranking","planned":-1,"started":0}',
      ),
      messageEvent(
        'CODEX_SECURITY_WORKER_STATUS {"phase":"discovery","planned":2,"started":1}',
      ),
      messageEvent(
        'CODEX_SECURITY_WORKER_STATUS {"phase":"ranking","planned":2,"started":1,"path":"/repository"}',
      ),
      messageEvent(
        'CODEX_SECURITY_WORKER_STATUS {"phase":"ranking","planned":2,"started":1}\nCODEX_SECURITY_WORKER_STATUS {"phase":"ranking","planned":2,"started":0}',
      ),
      messageEvent(`CODEX_SECURITY_WORKER_STATUS ${" ".repeat(65 * 1024)}`),
    ]) {
      expect(workerStatusFromEvent(event)).toBeNull();
    }
  });
});
