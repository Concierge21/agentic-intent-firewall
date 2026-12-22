# What was tested, and what was not (2026-12-22)

Tested by the same AI agent that wrote the code, on one Linux machine. This is not an independent review.

**The stand-in.** No real tunnel program was run. The remote tests use a separate stand-in process (`test/host/fake-tunnel.mjs`) that listens on the machine's network address with real HTTPS and forwards to AIF the way the documentation of `cloudflared` and `tailscale` describes. "Another device" was a second browser with its own profile, and separate HTTP clients, on the same machine.

| # | Required check | Result | Kind of evidence |
|---|---|---|---|
| 1 | Local startup works | Pass | Tested here, real launcher, real processes |
| 2 | Browser opens automatically | Pass on Linux with a stand-in browser that confirms AIF already answers when it is opened. **Windows and Mac: not tested**, only the command that would be run was checked | Tested here, partly |
| 3 | Works without paid hosting | Pass: started, signed in and read data in a network that contained nothing but this computer | Tested here |
| 4 | Shutdown and restart recovery | Pass: normal stop, Host Manager killed, everything killed at once, engine crashed, engine frozen, damaged, missing and rolled-back database | Tested here. A real power cut was not made |
| 5 | Internet lost and back | Pass, with the internet test replaced by a switch; "no network at all" was real | Tested here, partly simulated |
| 6 | Secure remote access from a separate authorized device | **Not done.** The complete flow works with the stand-in and a second browser. A physically separate device needs a real tunnel program | Needs the owner |
| 7 | Unauthorized remote access rejected | Pass with the stand-in: 16 addresses without pairing, correct AIF password without pairing, guessed and reused codes, forged headers, floods, wrong host name, removed device, expired session | Tested here. Repeat through the real provider |
| 8 | Database not publicly exposed | Pass: every listening port of every AIF process is on 127.0.0.1 with remote access off and on; the network address refuses them | Tested here |
| 9 | Tunnel failure detected | Pass with the stand-in: program killed, stops forwarding, address changes, no internet | Tested here. Provider-side failures need a real provider |
| 10 | No duplicate processes or unsafe queued actions | Pass: one engine, one dashboard, one tunnel after each recovery; second start refused; payment and unknown queue items refused at the door and again before sending | Tested here |

## Needs an account, program or device of the owner

| What | Needs |
|---|---|
| Quick public address | `cloudflared` installed. No account |
| Own domain | Cloudflare account, domain, tunnel token. **`--token-file` could not be confirmed in the documentation pages found; it needs a recent `cloudflared`** |
| Private access | Tailscale account, two devices |
| Public address with Tailscale | The same, with Funnel allowed |
| Windows and Mac start | One computer of each |

## Finish checks 6, 7 and 9 yourself (about 15 minutes)

1. Start AIF. Turn on **Tailscale (private network)**.
2. On your phone, with Wi-Fi off, open the address. You must see only the pairing page.
3. Type a wrong code. It must be refused. Then pair, and sign in.
4. On the computer press **Turn off remote access now**. The phone must lose AIF within seconds.
5. Turn it on again and disconnect the computer from the internet. The screen must stop saying "Online". Reconnect: it must recover.
6. Write down date, devices and result here.

## Numbers

| Run | Result |
|---|---|
| Complete test suite, clean copy | 550 of 550 (510 earlier + 40 new) |
| Same core tests on the SQLite store | 67 of 67 |
| Dashboard tests (7.2, 7.3, 7.4, unit and proxy) | 27 of 27 |
| Browser: live dashboard, demo views, text injection | 58, 37 and 23 checks pass |
| Browser: older end-to-end scripts for 7.3 and 7.4 | **Fail**, in the same way on the previous release: their demonstration agent is suspended before the approval they need. Not caused by this work, not fixed here |
| Sabotage: one safety rule broken at a time | 40 of 40 noticed, after two missing tests were added; three unchanged control copies pass |

## Bugs that testing found, now fixed

- Key files were refused on every Windows computer: AIF could not have started there.
- The dashboard never sent the pairing cookie. A paired phone fell back to demonstration data. Only the real browser run showed this.
- Ending the launcher left AIF running without its window.
- The top bar said "LIVE" for up to a minute after the host was gone.
