#!/usr/bin/env node
import { HELP_TEXT, VERSION } from "./cli/helpers.js";

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === "-h" || cmd === "--help") {
    console.log(HELP_TEXT.trim());
    return;
  }
  if (cmd === "-v" || cmd === "--version") {
    console.log(VERSION);
    return;
  }

  const [{ CtxGuardEngine }, { dispatchCliCommand }] = await Promise.all([
    import("./core/engine.js"),
    import("./cli/commands.js"),
  ]);
  const engine = new CtxGuardEngine(process.cwd());
  let keepEngineOpen = false;
  try {
    const res = await dispatchCliCommand(cmd, args, engine);
    keepEngineOpen = Boolean(res.keepEngineOpen);
  } finally {
    if (!keepEngineOpen) {
      engine.close();
    }
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
