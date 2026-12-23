#!/usr/bin/env node
/**
 * Runs an agent in a closed room, with AIF as its way to act.
 *   node src/agent-room/main.ts <agent.json> [-- command arguments...]      the command replaces "command" of the file
 * In the room /aif/mcp.json is an MCP configuration for AIF's tools. See docs/platform/AGENT_ROOM.md.
 */
import path from 'node:path';
import { loadAgentRoom } from './config.ts';
import { launchAgent } from './launch.ts';
const argv = process.argv.slice(2); const file = argv.shift(); if (!file || (argv.length && argv[0] !== '--')) { console.error('usage: main.ts <agent.json> [-- command arguments...]'); process.exit(2); }
try {
  const c = loadAgentRoom(path.resolve(file)); if (argv.length > 1) c.command = argv.slice(1);
  const a = await launchAgent(c, { secret: [path.resolve(file)], say: (s) => process.stderr.write(`aif-room: ${s}\n`) });
  for (const s of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) process.on(s, a.stop);
  process.exit(await a.exit);
} catch (e) { console.error(`aif-room: refusing to start: ${(e as Error).message}`); process.exit(2); }
