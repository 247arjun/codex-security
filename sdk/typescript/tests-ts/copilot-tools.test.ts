import { afterEach, describe, expect, test } from "bun:test";
import { execFile } from "node:child_process";
import {
  chmod,
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import type { Tool, ToolInvocation } from "@github/copilot-sdk";
import { createScannerTools } from "../src/copilot-tools.js";

const run = promisify(execFile);
const roots: string[] = [];
const invocation: ToolInvocation = {
  sessionId: "session",
  toolCallId: "call",
  toolName: "test",
  arguments: {},
};

afterEach(async () => {
  await Promise.all(
    roots.splice(0).map(async (path) => await rm(path, { recursive: true })),
  );
});

async function fixture(signal?: AbortSignal) {
  const root = await mkdtemp(join(tmpdir(), "copilot-tools-"));
  roots.push(root);
  const repository = join(root, "repository");
  const plugin = join(root, "plugin");
  const scan = join(root, "scan");
  const external = join(root, "external");
  await Promise.all([
    mkdir(join(repository, "src"), { recursive: true }),
    mkdir(join(plugin, "scripts"), { recursive: true }),
    mkdir(scan),
    mkdir(external),
  ]);
  await writeFile(
    join(repository, "src", "app.ts"),
    "const literal = 'a+b';\nconsole.log(literal);\n",
  );
  await writeFile(join(external, "secret.txt"), "secret\n");
  await writeFile(
    join(plugin, "scripts", "filesystem_identity.py"),
    "import json, os, sys\nprint(json.dumps({'cwd': os.getcwd(), 'args': sys.argv[1:]}))\n",
  );
  await run("git", ["init", "--quiet"], { cwd: repository });
  const tools = await createScannerTools({
    repositoryRoot: repository,
    pluginRoot: plugin,
    scanRoot: scan,
    python: "/usr/bin/python3",
    environment: {
      PATH: process.env["PATH"] ?? "/usr/bin:/bin",
      HOME: root,
      UNTRUSTED_SECRET: "excluded",
    },
    ...(signal === undefined ? {} : { signal }),
  });
  return { root, repository, plugin, scan, external, tools };
}

function tool(tools: Tool[], name: string): NonNullable<Tool["handler"]> {
  const handler = tools.find((candidate) => candidate.name === name)?.handler;
  if (handler === undefined) throw new Error(`Missing tool: ${name}`);
  return handler;
}

describe("Copilot scanner tools", () => {
  test("lists, reads, and literal-searches only regular in-root files", async () => {
    const value = await fixture();
    await symlink(
      join(value.external, "secret.txt"),
      join(value.repository, "src", "secret-link"),
    );

    await expect(
      tool(value.tools, "codex_security_list_files")(
        { root: "repository", pattern: "**/*.ts" },
        invocation,
      ),
    ).resolves.toEqual({ files: ["src/app.ts"], truncated: false });
    await expect(
      tool(value.tools, "codex_security_read_file")(
        { root: "repository", path: "src/app.ts", startLine: 1, endLine: 1 },
        invocation,
      ),
    ).resolves.toMatchObject({ content: "const literal = 'a+b';" });
    await expect(
      tool(value.tools, "codex_security_search")(
        { root: "repository", query: "a+b" },
        invocation,
      ),
    ).resolves.toMatchObject({
      matches: [{ path: "src/app.ts", line: 1 }],
      truncated: false,
    });

    await expect(
      tool(value.tools, "codex_security_read_file")(
        { root: "repository", path: "../external/secret.txt" },
        invocation,
      ),
    ).rejects.toThrow("escapes");
    await expect(
      tool(value.tools, "codex_security_read_file")(
        { root: "repository", path: "src/secret-link" },
        invocation,
      ),
    ).rejects.toThrow("escapes");
  });

  test("uses Git-aware paginated repository inventory", async () => {
    const value = await fixture();
    await mkdir(join(value.repository, "node_modules", "dependency"), {
      recursive: true,
    });
    await Promise.all([
      writeFile(join(value.repository, ".gitignore"), "node_modules/\n"),
      writeFile(
        join(value.repository, "node_modules", "dependency", "index.js"),
        "ignored\n",
      ),
      writeFile(join(value.repository, "src", "other.ts"), "export {};\n"),
    ]);
    const list = tool(value.tools, "codex_security_list_files");
    const first = (await list(
      { root: "repository", limit: 1 },
      invocation,
    )) as {
      files: string[];
      truncated: boolean;
      nextOffset?: number;
    };
    expect(first).toEqual({
      files: [".gitignore"],
      truncated: true,
      nextOffset: 1,
    });
    const second = (await list(
      { root: "repository", offset: first.nextOffset, limit: 10 },
      invocation,
    )) as { files: string[]; truncated: boolean };
    expect(second).toEqual({
      files: ["src/app.ts", "src/other.ts"],
      truncated: false,
    });
    expect(second.files.some((path) => path.startsWith(".git/"))).toBe(false);
    expect(second.files.some((path) => path.startsWith("node_modules/"))).toBe(
      false,
    );
  });

  test("writes only beneath the scan root and rejects symlinked parents", async () => {
    const value = await fixture();
    const write = tool(value.tools, "codex_security_write_file");
    await expect(
      write({ path: "artifacts/result.json", content: "{}\n" }, invocation),
    ).resolves.toEqual({ path: "artifacts/result.json", bytes: 3 });
    expect(
      await readFile(join(value.scan, "artifacts", "result.json"), "utf8"),
    ).toBe("{}\n");
    await expect(
      write({ path: "../external/result.json", content: "{}" }, invocation),
    ).rejects.toThrow("escapes");
    await symlink(value.external, join(value.scan, "linked"));
    await expect(
      write({ path: "linked/result.json", content: "{}" }, invocation),
    ).rejects.toThrow("Unsafe scan output directory");
  });

  test.skipIf(process.platform === "win32")(
    "preserves existing file permissions when replacing scan files",
    async () => {
      const value = await fixture();
      const destination = join(value.scan, "executable.sh");
      await writeFile(destination, "#!/bin/sh\nexit 1\n");
      await chmod(destination, 0o755);

      await tool(value.tools, "codex_security_write_file")(
        { path: "executable.sh", content: "#!/bin/sh\nexit 0\n" },
        invocation,
      );

      expect((await stat(destination)).mode & 0o777).toBe(0o755);
    },
  );

  test("runs read-only Git and allowlisted helpers without a shell", async () => {
    const value = await fixture();
    await expect(
      tool(value.tools, "codex_security_git")(
        { operation: "status" },
        invocation,
      ),
    ).resolves.toMatchObject({ stdout: expect.stringContaining("src/app.ts") });
    const helper = tool(value.tools, "codex_security_run_helper");
    const result = (await helper(
      {
        helper: "filesystem_identity.py",
        args: [],
      },
      invocation,
    )) as { stdout: string };
    expect(JSON.parse(result.stdout)).toEqual({
      cwd: await realpath(value.scan),
      args: [],
    });
    await expect(
      helper(
        {
          helper: "filesystem_identity.py",
          args: ["--label=literal;echo-not-executed"],
        },
        invocation,
      ),
    ).rejects.toThrow("not allowlisted");
    await expect(
      helper(
        {
          helper: "resolve_security_md.py",
          args: [
            "--repo",
            value.repository,
            "--list",
            "--out=../external/escaped.txt",
          ],
        },
        invocation,
      ),
    ).rejects.toThrow("path traversal");
    await expect(
      helper(
        {
          helper: "resolve_security_md.py",
          args: [
            `--repo=${value.repository}`,
            "--list",
            `--out=${join(value.external, "escaped.txt")}`,
          ],
        },
        invocation,
      ),
    ).rejects.toThrow("outside allowed roots");
    await symlink(
      join(value.external, "missing"),
      join(value.scan, "dangling"),
    );
    await expect(
      helper(
        {
          helper: "resolve_security_md.py",
          args: [
            "--repo",
            value.repository,
            "--list",
            "--out",
            join(value.scan, "dangling", "escaped.txt"),
          ],
        },
        invocation,
      ),
    ).rejects.toThrow("cannot be resolved safely");
    await expect(
      helper(
        {
          helper: "resolve_security_md.py",
          args: [
            "--repo",
            value.repository,
            "--list",
            "--out",
            join(value.repository, "src", "overwritten.txt"),
          ],
        },
        invocation,
      ),
    ).rejects.toThrow("outside allowed roots");
    await expect(
      helper(
        {
          helper: "generate_rank_input.py",
          args: [
            "make-diff-rank-input",
            "--repo",
            value.repository,
            `--base=--output=${join(value.external, "escaped.patch")}`,
            "--out",
            join(value.scan, "rank-input.jsonl"),
          ],
        },
        invocation,
      ),
    ).rejects.toThrow("Invalid Git revision");
    await expect(
      helper(
        {
          helper: "generate_rank_input.py",
          args: [
            "make-diff-rank-input",
            "--repo",
            value.repository,
            "--base",
            "HEAD",
            `--head=--output=${join(value.external, "escaped.patch")}`,
            "--out",
            join(value.scan, "rank-input.jsonl"),
          ],
        },
        invocation,
      ),
    ).rejects.toThrow("Invalid Git revision");
  });

  test.skipIf(process.platform === "win32")(
    "disables repository-configured Git executables",
    async () => {
      const value = await fixture();
      const fsmonitorMarker = join(value.external, "fsmonitor-ran");
      const textconvMarker = join(value.external, "textconv-ran");
      const fsmonitor = join(value.repository, "fsmonitor.sh");
      const textconv = join(value.repository, "textconv.sh");
      await Promise.all([
        writeFile(
          fsmonitor,
          `#!/bin/sh\nprintf ran > ${JSON.stringify(fsmonitorMarker)}\n`,
        ),
        writeFile(
          textconv,
          `#!/bin/sh\nprintf ran > ${JSON.stringify(textconvMarker)}\ncat "$1"\n`,
        ),
        writeFile(
          join(value.repository, ".gitattributes"),
          "src/app.ts diff=evil\n",
        ),
      ]);
      await Promise.all([chmod(fsmonitor, 0o700), chmod(textconv, 0o700)]);
      await run(
        "git",
        [
          "-c",
          "user.name=Codex Security Test",
          "-c",
          "user.email=test@example.invalid",
          "add",
          ".",
        ],
        { cwd: value.repository },
      );
      await run(
        "git",
        [
          "-c",
          "user.name=Codex Security Test",
          "-c",
          "user.email=test@example.invalid",
          "commit",
          "--quiet",
          "-m",
          "fixture",
        ],
        { cwd: value.repository },
      );
      await run("git", ["config", "core.fsmonitor", fsmonitor], {
        cwd: value.repository,
      });
      await run("git", ["config", "diff.evil.textconv", textconv], {
        cwd: value.repository,
      });
      await writeFile(
        join(value.repository, "src", "app.ts"),
        "const changed = true;\n",
      );

      const git = tool(value.tools, "codex_security_git");
      await git({ operation: "status" }, invocation);
      await git({ operation: "diff" }, invocation);
      await expect(readFile(fsmonitorMarker, "utf8")).rejects.toThrow();
      await expect(readFile(textconvMarker, "utf8")).rejects.toThrow();
    },
  );

  test("uses direct two-dot semantics for revision diffs", async () => {
    const value = await fixture();
    const commit = async (message: string): Promise<string> => {
      await run("git", ["add", "."], { cwd: value.repository });
      await run(
        "git",
        [
          "-c",
          "user.name=Codex Security Test",
          "-c",
          "user.email=test@example.invalid",
          "commit",
          "--quiet",
          "-m",
          message,
        ],
        { cwd: value.repository },
      );
      return (
        await run("git", ["rev-parse", "HEAD"], { cwd: value.repository })
      ).stdout.trim();
    };
    const initial = await commit("initial");
    const mainBranch = (
      await run("git", ["branch", "--show-current"], { cwd: value.repository })
    ).stdout.trim();
    await writeFile(
      join(value.repository, "main-only.ts"),
      "export const main = 1;\n",
    );
    const head = await commit("main");
    await run("git", ["checkout", "--quiet", "-b", "side", initial], {
      cwd: value.repository,
    });
    await writeFile(
      join(value.repository, "side-only.ts"),
      "export const side = 1;\n",
    );
    const base = await commit("side");
    await run("git", ["checkout", "--quiet", mainBranch], {
      cwd: value.repository,
    });

    const result = (await tool(value.tools, "codex_security_git")(
      { operation: "diff", base, head },
      invocation,
    )) as { stdout: string };
    expect(result.stdout).toContain("main-only.ts");
    expect(result.stdout).toContain("side-only.ts");
    expect(result.stdout).toContain("deleted file mode");
  });

  test("fails before any operation when cancelled", async () => {
    const controller = new AbortController();
    const value = await fixture(controller.signal);
    controller.abort(new Error("cancelled"));
    await expect(
      tool(value.tools, "codex_security_list_files")(
        { root: "repository" },
        invocation,
      ),
    ).rejects.toThrow("cancelled");
  });
});
