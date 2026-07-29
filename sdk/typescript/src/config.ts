import type { SessionConfig } from "@github/copilot-sdk";
import { ConfigurationError } from "./errors.js";

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonValue[] | JsonObject;
export interface JsonObject {
  [key: string]: JsonValue;
}

export interface CodexSecurityConfig {
  pluginPath?: string;
  model?: string;
  reasoningEffort?: NonNullable<SessionConfig["reasoningEffort"]>;
  pythonPath?: string;
}

export interface CopilotModelConfiguration {
  model?: string;
  reasoningEffort?: NonNullable<SessionConfig["reasoningEffort"]>;
}

export function copilotModelConfiguration(
  config: Readonly<CodexSecurityConfig>,
): CopilotModelConfiguration {
  if (config.model !== undefined && config.model.trim().length === 0) {
    throw new ConfigurationError(
      "The configured Copilot model must be a nonempty string.",
    );
  }
  return {
    ...(config.model === undefined ? {} : { model: config.model }),
    ...(config.reasoningEffort === undefined
      ? {}
      : { reasoningEffort: config.reasoningEffort }),
  };
}
