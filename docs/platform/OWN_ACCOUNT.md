# A user account only for AIF (Linux)

**Why.** A program under AIF's account can read AIF's keys and the provider passwords and act without AIF. No code in AIF can prevent that (case B2). An account of its own does.

AIF looks at every start whether it has one. That is **watching, not protection**: the start message says `ACCOUNT_NOT_OWN` when other programs run under the account, people can sign in to it, or it is the administrator. With `AIF_REQUIRE_OWN_ACCOUNT=1` AIF refuses to start then.

## Setting it up
As administrator, with AIF in `/opt/aif` (owned by root) and Node 22 at `/usr/bin/node`:

```bash
useradd --system --home-dir /var/lib/aif --shell /usr/sbin/nologin aif
```
```bash
install -m 644 /opt/aif/deploy/linux/aif.service /etc/systemd/system/aif.service
```
```bash
systemctl daemon-reload
```

Create the keys and the first administrator as described in the README, as user `aif`. Put connector passwords into `/etc/aif`, owner `aif`, mode 600. Then:

```bash
systemctl enable --now aif
```

Check: `journalctl -u aif` shows `"ownAccount":{"state":"own"`.

**Moving:** stop AIF, copy database, anchors and keys to `/var/lib/aif` and `/var/lib/aif-anchors`, give them to `aif`, remove the old copies **and change every provider password**: programs of your account could read the old ones.

## Tested, and not
- Tested: a second account cannot read the password file; AIF's own can; the shipped server refuses without its own account (`test/security/own-account.test.ts`); the unit file is accepted by `systemd-analyze verify`.
- **Not tested:** the service under a running systemd, and agent rooms or connectors started from this service. They need an administrator's help for namespaces on some systems.
- The administrator of the computer remains above AIF. Windows and Mac: no such setup yet.
