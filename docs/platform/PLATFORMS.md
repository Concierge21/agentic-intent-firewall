# Platforms: where AIF enforces, and where it only watches

As of 2026-12-23. **Enforced** means: AIF examined the agent's room itself, and an agent outside a room is refused. **Administration only** means: AIF starts, its dashboard and records work, and no agent on that computer can act.

| Platform | Agents on the same computer | Connectors | Evidence |
|---|---|---|---|
| Linux, Intel/AMD (x64), AIF inside its [boundary](BOUNDARY.md) | **Enforced**, in agent rooms | isolated | run here, started by the administrator, one computer (Ubuntu) |
| Linux without the boundary (AIF started directly, or by the Host Manager) | **Refused** since 2026-12-23: other programs of that account could read AIF's keys. Administration only | isolated | run here |
| Linux, ARM (arm64) | built, **not proven**: the system-call filter was written from the kernel's tables and never ran on such a processor | same as x64, untested | none on real hardware |
| Linux without user namespaces for ordinary users | with the boundary rooms do not need them. Connectors do: without them only AIF's own web connector starts | the same | refusal follows from the design; not run on such a system |
| Windows | **Refused.** Administration only | web connectors only, not isolated by the system | never run on Windows |
| Mac | **Refused.** Administration only | web connectors only, not isolated by the system | never run on a Mac |
| Windows with WSL2, or a Linux virtual machine on either | counts as Linux if AIF **and** the agent are inside it. Files of the outer computer that are mounted there are visible to AIF, not to the room | as Linux | not run |
| Agent on another computer | refused, unless the owner lists its address. **Not enforced isolation:** the owner vouches for it | – | the address check is tested with simulated addresses; no second computer |

## Why Windows and Mac are refused
Both have real mechanisms. Neither was found to give the same guarantees in a form this project can verify now.

| Mechanism | What it gives | What is missing for "enforced" |
|---|---|---|
| **Windows AppContainer** (and its stricter form LPAC) | separate identity, files and network closed by default. Microsoft lists it as a security boundary it repairs | allowing one local filter and nothing else needs a firewall rule in addition; details of LPAC are not fully documented; AIF needs its own check of a running container; needs a native helper program |
| **Windows restricted tokens, job objects** | limits on rights and child processes | not a boundary for files and network on their own |
| **Separate Windows account + firewall rule** | file separation as strong as Windows accounts | needs an administrator to install; per-account outgoing rules have to be verified by AIF each time |
| **Hyper-V, Windows Sandbox, WSL2 virtual machine** | the strongest separation on Windows | the connection between AIF and the virtual machine has to be built and verified |
| **Mac `sandbox-exec` (Seatbelt)** | files and network limited per process, inherited by children. Agent products use it today | Apple marks it as deprecated; there is no official replacement for arbitrary command-line programs; no documented way for AIF to ask from outside which rules a process runs under |
| **Mac App Sandbox** | supported by Apple | for signed apps with fixed rights, not for any agent program |
| **Linux virtual machine on a Mac** (Virtualization framework) | the strongest separation on a Mac | as Hyper-V |

Sources: [Microsoft security servicing criteria](https://www.microsoft.com/en-us/msrc/windows-security-servicing-criteria), [Microsoft Q&A on LPAC](https://learn.microsoft.com/en-us/answers/questions/6042024/does-windows-lpac-with-zero-capabilities-guarantee), [Apple container issue 737](https://github.com/apple/containerization/issues/737), [OpenAI on the Codex sandbox](https://openai.com/index/inside-the-codex-sandbox/).

**Direction:** on both systems a small Linux virtual machine that holds AIF's agent room. It reuses the examined Linux code instead of two new, weaker variants. Not built.

## What would change a row
1. The room's hostile test (`test/agent-room/agent-room.test.ts`) and the examination test (`test/agent-room/isolation.test.ts`) run on that system, on a real computer.
2. AIF, not the launcher, establishes that the room is sound, and an ended or altered room is refused.
3. The sabotage set (`verification/mutants/default-deny.json`) is noticed there too.

Until then the answer on that system is a refusal, not an alarm. Blockers: EB-11 and EB-12 in `BLOCKER_REGISTER.md`.
