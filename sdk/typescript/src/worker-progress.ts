import type { SessionEvent } from "@github/copilot-sdk";

const MAX_WORKER_STATUS_BYTES = 64 * 1024;
const MAX_WORKER_COUNT = 1024;
const WORKER_STATUS_PREFIX = "CODEX_SECURITY_WORKER_STATUS ";
const WORKER_PHASES = new Set([
  "ranking",
  "file_review",
  "validation",
  "attack_path",
]);

export type ScanWorkerPhase =
  | "ranking"
  | "file_review"
  | "validation"
  | "attack_path";

export interface ScanWorkerStatus {
  kind: "dispatch";
  phase: ScanWorkerPhase;
  planned: number;
  started: number;
}

export function workerStatusFromEvent(
  event: SessionEvent,
): ScanWorkerStatus | null {
  if (event.type !== "assistant.message" || event.agentId !== undefined) {
    return null;
  }
  return dispatchStatus(event.data.content);
}

function dispatchStatus(message: string): ScanWorkerStatus | null {
  if (Buffer.byteLength(message, "utf8") > MAX_WORKER_STATUS_BYTES) {
    return null;
  }
  const markers = message
    .split(/\r?\n/u)
    .filter((line) => line.startsWith(WORKER_STATUS_PREFIX));
  const marker = markers[0];
  if (markers.length !== 1 || marker === undefined) return null;
  let payload: unknown;
  try {
    payload = JSON.parse(marker.slice(WORKER_STATUS_PREFIX.length));
  } catch {
    return null;
  }
  if (
    !isRecord(payload) ||
    Object.keys(payload).length !== 3 ||
    typeof payload["phase"] !== "string" ||
    !WORKER_PHASES.has(payload["phase"]) ||
    !isWorkerCount(payload["planned"]) ||
    !isWorkerCount(payload["started"]) ||
    payload["started"] > payload["planned"]
  ) {
    return null;
  }
  return {
    kind: "dispatch",
    phase: payload["phase"] as ScanWorkerPhase,
    planned: payload["planned"],
    started: payload["started"],
  };
}

function isWorkerCount(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 0 &&
    value <= MAX_WORKER_COUNT
  );
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
