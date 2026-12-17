import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { discoverMultiUserFleet } from "../src/integrations/fleet.js";

describe("ctxguard Phase 2: Multi-User MDM Fleet Init", () => {
  it("discovers and wires AI clients across multiple user profiles without dropping stray SKILL.md", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ctxguard-multiuser-"));
    try {
      const u1 = path.join(tmp, "alice");
      const u2 = path.join(tmp, "bob");
      fs.mkdirSync(path.join(u1, ".cursor"), { recursive: true });
      fs.mkdirSync(path.join(u2, ".codex"), { recursive: true });
      fs.writeFileSync(
        path.join(u1, ".cursor", "mcp.json"),
        JSON.stringify({ mcpServers: { existing: { command: "echo" } } }, null, 2),
      );
      fs.writeFileSync(path.join(u2, ".codex", "config.toml"), 'model = "gpt-5"\n');

      const report = discoverMultiUserFleet({
        userHomes: [u1, u2],
        dryRun: false,
      });

      assert.ok(report.summary.wired >= 2);
      const cursorCfg = JSON.parse(fs.readFileSync(path.join(u1, ".cursor", "mcp.json"), "utf-8"));
      assert.ok(cursorCfg.mcpServers.existing);
      assert.ok(cursorCfg.mcpServers.ctxguard);

      const codexCfg = fs.readFileSync(path.join(u2, ".codex", "config.toml"), "utf-8");
      assert.ok(codexCfg.includes("[mcp_servers.ctxguard]"));
      // Ensure multi-user MDM onboarding does not drop workspace SKILL.md into user home root
      assert.equal(fs.existsSync(path.join(u1, "SKILL.md")), false);
      assert.equal(fs.existsSync(path.join(u2, "SKILL.md")), false);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
