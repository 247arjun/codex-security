import { describe, expect, test } from "bun:test";
import {
  DEFAULT_COPILOT_CONFIG,
  mergedCopilotConfig,
  scanModelConfiguration,
} from "../src/config.js";

describe("Copilot configuration", () => {
  test("lets Copilot select the model by default", async () => {
    expect(scanModelConfiguration(DEFAULT_COPILOT_CONFIG)).toEqual({
      model: "auto",
      reasoningEffort: "medium",
    });
    expect(await mergedCopilotConfig({})).toEqual({
      model: "auto",
      reasoningEffort: "medium",
    });
  });

  test("accepts explicit local CLI overrides", async () => {
    expect(
      await mergedCopilotConfig({
        model: "gpt-5.6-terra",
        reasoningEffort: "high",
        copilotPath: "/usr/local/bin/copilot",
      }),
    ).toEqual({ model: "gpt-5.6-terra", reasoningEffort: "high" });
  });
});
