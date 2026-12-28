# Security of the host runtime

## How a request travels

```
this computer's browser ──► local port ─┐
                                        ├─► front door (gate) ─► dashboard server ─► AIF engine ─► database file
other device ─► tunnel ──► remote port ─┘    can only refuse      fixed route list    decides everything
```

All four ports are on 127.0.0.1. The remote port exists only while remote access is on. The database has no port. The engine, the policy checks, approvals and audit are the same code in all three modes; the front door has no AIF credentials and cannot approve or allow anything.

## Rules and where they are enforced

| Requirement | How |
|---|---|
| Database never public | It is a file; no program serves it. `src/host/gate.ts` serves named files only |
| No admin interface without sign-in | Host controls: one-time launcher link, then an HttpOnly session. AIF: its own sign-in |
| Encrypted remote connection | The tunnel's HTTPS; browsers are told to use nothing else (HSTS). The cookie is not sent without it |
| Authentication and authorization | Paired device **and** AIF account. Pairing alone gives nothing |
| Least privilege, short-lived | Device access 12 h at most, 2 h unused; remote access ends after the chosen time. A paired device can only look and switch remote access **off** |
| Secrets | Files readable by the owner only. The tunnel token is passed as a file, never on a command line, never logged. Tunnel programs receive no AIF settings |
| Only authorized services exposed | The tunnel reaches one port. The dashboard's fixed route list still applies: agent and administration routes are not reachable |
| Rate limits | Per address, overall, and separately for pairing. AIF's own sign-in limits see the real address |
| Logs | Every remote request (no contents), every remote-access decision, in a hash-chained journal |
| Off switch | First refuses, then cuts connections, closes the port, ends device sessions, and only then stops the tunnel program |
| Tunnel cannot bypass AIF | Local and remote are told apart by port, never by headers. A tunnel pointed at the local port is refused |
| Never claims to be online wrongly | Status is the last successful check, a few seconds old at most. The remote address counts only if a random challenge sent through it was answered by this host |

## What this does not protect against

- **Somebody who controls your computer controls AIF.** Its keys, database, anchors and logs are all there. Malware running under your account can read them. The journal shows accidents and partial changes, not a determined local attacker.
- **Cloudflare can read traffic** that goes through its tunnels, including the AIF session. Do not use modes with that note for data it must not see.
- **The off switch protects this computer, not the address.** Whoever controls the tunnel account could point the address elsewhere and imitate the sign-in page. Check the address and use two-step sign-in on that account.
- Other programs on this computer can connect to the remote port and invent a client address. This affects logs and per-address limits, not pairing or sign-in.
- The launcher link is visible to other accounts on the same computer for a moment. It works once, for 2 minutes.
- An attacker can make the public pairing page slow or use up the pairing limit. Nobody gets in that way.
- AIF requires a second factor before you can approve anything; it asks you to set it up after you sign in. Do that before you allow remote access: until then your password alone signs in. It does not stop a fake sign-in page that passes your code on at once.
- A personal computer sleeps, restarts and loses its connection. No uptime is promised.
- On Windows, file protection depends on `icacls`. AIF refuses to start if that fails. Not yet tested on a real Windows computer.

## New outside dependencies

None is needed for local use, and none was added to `package.json`.

| Dependency | Purpose | Risk | Without it |
|---|---|---|---|
| Tailscale (optional) | Private network, HTTPS name, optional public address | Its account controls who is in the network; Funnel is a beta feature | Modes B and "Funnel" off |
| cloudflared (optional) | Public address | Reads traffic; the quick kind has no uptime promise | Cloudflare modes off |
| `one.one.one.one`, `dns.google` | Tells whether there is internet: opens and closes a connection, sends nothing | They see your address. Change or switch off under `connectivity` in `host/config.json` | Internet shows "Not checked" |
| Your webhook (optional) | Alerts | It learns when AIF starts, fails or is opened to remote access, in one of 12 fixed sentences; no names, numbers or causes. The address has to be https (or http to 127.0.0.1). A redirect is not followed. An address in your own network is refused unless `alerts.allowPrivateNetwork` in `host/config.json` is `true`; metadata services are refused always | No alerts |

## Changes to existing parts

- `dashboard/serve.mjs`: when the Host Manager starts it, it accepts requests only from the front door, and passes on the client address the front door reports. Unchanged otherwise.
- `dashboard/src/api.ts`, `app.ts`: same-origin requests now carry cookies (needed for the pairing cookie). AIF itself still uses only its bearer token; the front door never passes cookies on.
- `src/config.ts`, `keyring.ts`, `cli.ts`, `sqlite/anchor.ts`, `sqlite/db.ts`: file-permission checks are skipped on Windows, where Node's mode bits mean nothing and refused every key; a file is synced through a writable handle. No change on Mac and Linux.
- The enforcement engine, policies, approvals, ledger and the 15 criteria are untouched.
