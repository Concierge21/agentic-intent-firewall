# When something goes wrong

AIF does the first steps itself. The reasons are in **Host & access → What happened on this host** and in `host/recovery.log`.

| What happened | What AIF does | What you do |
|---|---|---|
| Power loss, crash, forced stop | On the next start: full check of the database, then the start. Remote access stays off unless you chose otherwise | Nothing, unless it lists operations with an unknown outcome |
| The engine crashes or freezes | Notices within seconds, shows AIF as not available, restarts it with growing pauses, at most 5 times in 5 minutes | If it gives up: read the reason, then **Restart AIF** |
| No internet | Keeps working on this computer. Remote access and alerts wait | Nothing |
| The computer slept | Checks everything again before it shows anything as online | Nothing |
| The tunnel stops | Shows "Not reachable", restarts the tunnel program | If it stays that way: turn remote access off and on |
| The temporary address changed | Shows the new one; the old one is refused | Pair your devices again |
| The port is used by another program | Uses the next free port and says so | Nothing |
| "The database is not safe to use" | **Does not start the engine** | See below |

## The database is not safe to use

AIF will not run on a damaged database or on an older copy, because an older copy has forgotten used approvals, spending and removed accounts.

1. Do not delete anything. Copy the whole AIF folder somewhere safe first.
2. *"the database file is missing"* or *"cannot be proven current"*: somebody or something moved or replaced files (a sync program, a restore, a copied folder). Put the original `data` and `anchors` folders back.
3. *"the database file is damaged"* and no original: restore the newest backup with `restore <file>`.

After a restore, for safety: every organization is blocked, open approvals are cancelled, everybody must sign in again, agents need new keys, and unfinished operations count as unknown. Before you unblock: compare the outside systems (payments, email) with AIF for the time since the backup. **A backup cannot bring back what happened after it was made.**

## Operations with an unknown outcome

If AIF stopped while an agent's operation was running, nobody can know from here whether the outside system finished it. AIF never repeats it. Look in the outside system, then settle it in AIF.

## What waits while offline

Only alerts to your own webhook. Each has an ID, so a repeat can be recognised. Payments, messages, deletions and every other agent operation are never put in a queue.

An alert is tried at most 12 times within 3 days. When it is given up, the recovery log says so with a reason and one of three ends: not sent, failed, or unknown (it may have arrived). It is given up at once when the receiver refuses it for good, answers with a redirect, or when you changed the address after it was queued. The alert's text is not repeated there.

## You lost your phone

1. Sign in with one of your recovery codes in place of the code. Then set up the new phone: account menu, "Second factor".
2. No recovery codes either: stop AIF and run `node src/host/main.ts reset-second-factor` on this computer. Every sign-in ends, your password stays. Start AIF, sign in and set it up again.

Codes are refused although the phone is right: check that phone and computer show the same time.

## You think somebody got in

1. **Turn off remote access now** (or `node src/host/main.ts remote-off`, or pull the network cable).
2. `reset-password`: this ends every earlier sign-in. It does not switch your second factor off.
3. Read `host/access.log` (every remote request) and the Audit Center.
4. Cloudflare with your own domain: make a new tunnel token in their dashboard. Tailscale: remove unknown devices there.

## Backups

While AIF runs it makes an **encrypted** backup every 24 hours in the `backups` folder, opens it again and checks it. A failure is written to the log, sent to your alert address, and tried again after an hour. Settings in `host/config.json`: `"backup": { "everyHours": 24, "folder": "" }`; put a folder on another disk or computer in `folder`, or `0` to switch it off.

AIF **never deletes** a backup. Look at the folder now and then and remove old ones yourself.

`backup <new file>` makes one now, for example before an update. `restore <file>` opens both kinds.

Keep a separate private copy of the `keys` folder: it holds the signing keys **and** `backup.key`. Without them no backup can be used, by anybody.
