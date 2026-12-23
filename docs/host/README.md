# AIF on your own computer

AIF runs on your computer and opens in your browser. No hosting is needed. When you want to use it from another device, you turn on remote access for a few hours; it is off otherwise.

## Start

You need Node.js 22.18 or newer (the LTS version from nodejs.org). Internet is needed once, to download two libraries.

| Computer | Do this |
|---|---|
| Windows | Double-click `launch/start-aif-windows.cmd` |
| Mac | Double-click `launch/start-aif.command` (the first time: right-click, Open) |
| Linux | Run `launch/start-aif.command` |

Keep the window open while you use AIF. The browser opens by itself once AIF has passed its checks. The first time, you create your administrator account there. Write down the organization ID it shows: you need it to sign in.

After your first sign-in AIF asks you to set up a second factor. You need an authenticator app on your phone. Until you have done it you can look at everything, but not approve. Save the ten recovery codes somewhere else than on that phone.

Starting AIF a second time does not start a second copy. It opens the one that is running.

To stop: press Ctrl+C in the window, or use **Host & access → Shut down AIF**.

> **Windows and Mac have not been tested on real computers yet.** Everything was tested on Linux. See [VERIFICATION](VERIFICATION.md).

## Three ways to use it

| | A. Local | B. Private remote | C. Public online |
|---|---|---|---|
| Who can reach it | Only this computer | Devices in your own Tailscale network that you paired | Anyone reaches the pairing page; only paired devices with an AIF account get in |
| Public website | No | No | Yes, a pairing page |
| Needs | Nothing more | Tailscale on both devices | `cloudflared`, or Tailscale Funnel |
| Works when this computer is off or asleep | No | No | No |
| Who can read the traffic | Nobody | Nobody: it is encrypted between your devices | With Cloudflare: Cloudflare could. With Tailscale Funnel: not the relay |
| Cost | Electricity | See the cost table | See the cost table |

**Private remote is the better choice for your own devices.** Use a public address for a short demonstration.

An internet connection alone does not make a computer reachable from outside: home routers and mobile networks block incoming connections. That is why B and C need a tunnel program. It connects outwards, and requests come back through that connection. AIF opens no port on your router.

## Turn on remote access

1. Install the program (`tailscale` or `cloudflared`) yourself from its maker. AIF does not download it, create accounts or buy anything.
2. In AIF open **Host & access**, choose a way to connect, read the notes, choose how long, and turn it on.
3. AIF sends a request out through the tunnel and waits for it to come back. Only then does it show the address as online.
4. Choose **Create pairing code**. On the other device open the address, type the code, then sign in to AIF.

A code works once, for 10 minutes. A device stays paired for up to 12 hours, or until it was unused for 2 hours, or until you remove it.

**Turn off remote access now** ends all outside access at once and signs every device out. It works from the host screen, from a paired device, and from the command line even when the browser is closed.

### Address with your own domain (Cloudflare)

1. In the Cloudflare dashboard create a tunnel, and give it your host name with the service `http://127.0.0.1:4183` (any free port).
2. Save the tunnel token in `secrets/tunnel.token` inside the AIF folder.
3. Enter the host name and the same port on the Host & access screen.

## Commands

Run `node src/host/main.ts` with one of these words, in the AIF program folder:

| Word | What it does |
|---|---|
| `status` | Shows what is running |
| `remote-off` | Switches remote access off now |
| `stop` | Shuts AIF down |
| `logs` | Shows what happened on this host |
| `backup <new file>` | Copies the database, also while AIF runs |
| `restore <backup file>` | Puts a backup in place. Read [RECOVERY](RECOVERY.md) first |
| `reset-password` | New password for the administrator |
| `reset-second-factor` | Phone and recovery codes are lost: switches the administrator's second factor off. Stop AIF first |

## Your agents
**With this simple start no agent of yours can act; AIF only watches.** Other programs of your account could read AIF's keys, so AIF accepts no agents (since 2026-12-23). To let agents work, run AIF on Linux inside its [boundary](../platform/BOUNDARY.md).

## AIF's own agents

On Linux AIF checks itself once a day with five internal agents. They have no network. The result is on the Host & access screen; what needs you is in the log. Switch it off with `"agents": { "everyHours": 0 }` in `host/config.json`.

## What it costs

Read on 2026-12-22. Prices change.

| Part | Cost |
|---|---|
| AIF on your computer | Electricity. The screen calculates it from watts, hours and your price |
| Tailscale | Free Personal plan for **non-commercial** use, up to 6 users. For business use: Standard, 8 USD per user per month |
| Cloudflare Quick Tunnel | Free. For testing only, no uptime promise, new address each time, at most 200 requests at once |
| Cloudflare Tunnel with your domain | Free, plus a domain (about 10 USD a year for a .com) |
| Cloud hosting | None. If AIF must stay reachable while your computer is off, you need a paid server |
| AI models, outside APIs | AIF itself calls none |

Sources: Tailscale and Cloudflare plan pages as reported by third parties, and Cloudflare's Quick Tunnel documentation. Check the makers' own price pages before you decide.

## Your files

In `.aif-host` in your user folder (change it with `AIF_HOME`): `data` (database), `anchors` (protects against an old database being put back), `keys`, `secrets`, `host` (logs, devices, settings). Never copy `anchors` together with `data`.
