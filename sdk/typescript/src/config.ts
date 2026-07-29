import { ConfigurationError } from "./errors.js";

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonValue[] | JsonObject;
export interface JsonObject {
  [key: string]: JsonValue;
}

export type CopilotReasoningEffort = "low" | "medium" | "high" | "xhigh";

export interface CodexSecurityConfig {
  pluginPath?: string;
  copilotPath?: string;
  pythonPath?: string;
  model?: string;
  reasoningEffort?: CopilotReasoningEffort;
}

export interface ScanModelConfiguration {
  model: string;
  reasoningEffort: CopilotReasoningEffort;
}

export const DEFAULT_COPILOT_CONFIG: Readonly<JsonObject> = {
  model: "auto",
  reasoningEffort: "medium",
};

export function scanModelConfiguration(
  config: Readonly<JsonObject>,
): ScanModelConfiguration {
  const model = config["model"] ?? "auto";
  if (typeof model !== "string" || model.trim().length === 0) {
    throw new ConfigurationError(
      "The configured Copilot model must be a nonempty string.",
    );
  }
  const reasoningEffort = config["reasoningEffort"] ?? "medium";
  if (!isReasoningEffort(reasoningEffort)) {
    throw new ConfigurationError(
      "The configured Copilot reasoning effort must be low, medium, high, or xhigh.",
    );
  }
  return { model, reasoningEffort };
}

export async function mergedCopilotConfig(
  config: CodexSecurityConfig,
): Promise<JsonObject> {
  const model = config.model ?? "auto";
  if (model.trim().length === 0) {
    throw new ConfigurationError("model must be a nonempty string.");
  }
  const reasoningEffort = config.reasoningEffort ?? "medium";
  if (!isReasoningEffort(reasoningEffort)) {
    throw new ConfigurationError(
      "reasoningEffort must be low, medium, high, or xhigh.",
    );
  }
  return { model, reasoningEffort };
}

function isReasoningEffort(value: unknown): value is CopilotReasoningEffort {
  return (
    typeof value === "string" &&
    ["low", "medium", "high", "xhigh"].includes(value)
  );
}
