import { describe, expect, test } from "bun:test";
import {
  matchScanFindings,
  type ScanComparisonInput,
  type ScanComparisonResult,
} from "../src/scan-comparison.js";
import type { CopilotTurnOptions } from "../src/copilot.js";

const input: ScanComparisonInput = {
  before: [{ occurrenceId: "before-1" }],
  after: [{ occurrenceId: "after-1" }],
};

const response: ScanComparisonResult = {
  matches: [
    {
      beforeOccurrenceIds: ["before-1"],
      afterOccurrenceIds: ["after-1"],
      confidence: "high",
      reason: "Same root cause.",
    },
  ],
  uncertain: [],
};

describe("scan comparison", () => {
  test("uses a tool-free Copilot ACP turn and validates the result", async () => {
    let call: CopilotTurnOptions | undefined;
    const result = await matchScanFindings(input, {
      workingDirectory: "/tmp/comparison",
      runCopilotTurn: async (options) => {
        call = options;
        return {
          sessionId: "comparison",
          finalResponse: JSON.stringify(response),
          stopReason: "end_turn",
        };
      },
    });

    expect(result).toEqual(response);
    expect(call?.permissionPolicy).toBe("deny-all");
    expect(call?.prompt).toContain("Return JSON only");
    expect(call?.prompt).toContain(JSON.stringify(input));
  });

  test("rejects malformed and invented model output", async () => {
    await expect(
      matchScanFindings(input, {
        runCopilotTurn: async () => ({
          sessionId: "comparison",
          finalResponse: "not-json",
          stopReason: "end_turn",
        }),
      }),
    ).rejects.toThrow("invalid JSON");
    await expect(
      matchScanFindings(input, {
        runCopilotTurn: async () => ({
          sessionId: "comparison",
          finalResponse: JSON.stringify({
            matches: [
              {
                ...response.matches[0],
                afterOccurrenceIds: ["invented"],
              },
            ],
            uncertain: [],
          }),
          stopReason: "end_turn",
        }),
      }),
    ).rejects.toThrow("unknown after occurrence");
  });
});
