# Criterion 14 sandbox (Session 3)

`sandbox/run.sh <agent-env> <evidence-dir>` runs, on one Linux host, as root (for namespaces):

- **host namespace**: `provider.ts` (synthetic downstream provider over TCP, bearer token only AIF holds) and
  `src/mcp/socket-main.ts` (AIF MCP gateway on a unix socket, keyring mode, SQLite);
- **sandbox**: new network namespace (only its own loopback), new mount namespace (read-only binds of the agent runtime),
  empty environment, uid 65534, no capabilities: `bypass_probe.py`, `py_client.py` (official Python MCP SDK, independent
  client), the local model server (`qwen_openai_server.py`, Qwen3-0.6B GGUF) and `agent.py` (OpenAI Agents SDK, unmodified,
  `MCPServerStdio` -> `relay.py` -> AIF socket).

`<agent-env>` must contain `venv/` (Python 3.13: `llama-cpp-python==0.3.16`, `openai-agents==0.6.1`, `openai==2.9.0`,
`mcp==1.30.0`; full lock in the evidence) and `model/Qwen3-0.6B-Q4_K_M.gguf` (sha256
`ac2d97712095a558e31573f62f466a3f9d93990898b0ec79d7c974c1780d524a`, obtained from npm packages `tripilot-model-qwen-part-1..5`
0.1.0-alpha.1; upstream provenance NOT independently verified).

What it shows and what it does not: see `AIF_MCP_INTEGRATION_REPORT.md`. It is ONE host, ONE agent framework, ONE small model
and TWO MCP clients; it is not evidence of zero-code coverage across frameworks or deployments.

Since 2026-12-23 AIF accepts agents only from an agent room it examined itself. This older sandbox is not one, so a repeat needs the development
exception (`docs/platform/AGENT_ROOM.md`). For real use take the agent room; this folder stays as the record of Session 3.
