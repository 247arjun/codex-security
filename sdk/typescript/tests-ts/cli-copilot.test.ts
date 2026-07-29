import { Writable } from "node:stream";
import { describe, expect, test } from "bun:test";
import { main } from "../src/cli.js";

function capture(): { output: Writable; text(): string } {
  let value = "";
  return {
    output: new Writable({
      write(chunk, _encoding, callback) {
        value += chunk.toString();
        callback();
      },
    }),
    text: () => value,
  };
}

describe("Copilot CLI surface", () => {
  test("reports the local Copilot and ACP integration", async () => {
    const stdout = capture();
    const stderr = capture();
    expect(
      await main(["info", "--format", "json"], stdout.output, stderr.output),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toMatchObject({
      copilotExecutable: "copilot",
      acpSdkVersion: "1.3.0",
      model: "auto",
    });
  });

  test("removes Codex authentication, config, and cost flags", async () => {
    for (const flag of ["--auth", "--codex", "--max-cost"]) {
      const stdout = capture();
      const stderr = capture();
      expect(
        await main(
          ["scan", ".", flag, "value", "--dry-run"],
          stdout.output,
          stderr.output,
        ),
      ).toBe(2);
      expect(stderr.text()).toContain("codex-security:");
      expect(stderr.text()).not.toContain("Running scan");
    }
  });
});
