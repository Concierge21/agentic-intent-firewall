# The boundary around AIF's engine (Linux)

**What it closes.** Until 2026-12-23 a program that ran under AIF's own account could read AIF's keys and the provider passwords and act without AIF (case B2). AIF warned about it; a warning protects nobody. Now AIF accepts an agent **only while its engine runs inside this boundary**. Without it AIF starts for watching and administration, and every agent is refused with `ENGINE_NOT_PROTECTED`, also one in a correct agent room.

## Who runs as what
| Part | Account | Can | Cannot |
|---|---|---|---|
| Keeper (`src/boundary/main.ts start`) | root, eleven capabilities | start the engine, attack the boundary, examine and end rooms | nothing asks it to start a program; it opens no port |
| Engine, connectors | `aif`, no privilege | read its keys and the provider passwords, in a view that holds only them, AIF's program and the system | see homes or other data; gain privileges |
| Gate, one for each room | `aif-gate`, no privilege | use one connection to the engine that was opened for it; the agent's ticket; the password of the listed hosts | open the engine's socket, read a file of AIF, read AIF's keys (it gets fingerprints of them, to recognise them in what leaves) |
| Agent | the workspace's owner, in its room | its workspace, AIF's tools, the listed hosts | everything else |

## Why the same account is no longer enough
1. AIF's files are in `/var/lib/aif/state`. The folder **above** belongs to root, mode 700. The engine reaches the files only through a view of the file system that the keeper makes for it. Another program of the account `aif` stands outside and cannot enter.
2. The engine is started from a copy of Node that its account may run and **not read**. Linux then lets no other program of that account read the engine's memory, variables or open files, or attach to it.
3. The engine takes nobody's word. It looks at its own state in the kernel, and the keeper attacks it from outside: under AIF's account, the gate's and an unrelated one, on every file of AIF, the socket and the process. One success, and AIF does not start.
4. While AIF runs, the keeper looks every second for foreign programs under the two accounts, and stops AIF when it finds one. That is **detection**; points 1 to 3 are the protection.
5. The engine asks the keeper to examine each room. Suspension, kill switch, quarantine or the end of the session end the room with all its processes, normally within two seconds. If the engine or the keeper ends, all rooms end.
6. `protectedDestinations`: only AIF's account may open connections to these addresses. The rule stays when AIF stops.

## Setting it up
As administrator, AIF in `/opt/aif` and everything in it owned by root, Node 22 at `/usr/bin/node`, `util-linux`, `perl`; `nftables` only for `protectedDestinations`.

```bash
useradd --system --no-create-home --shell /usr/sbin/nologin aif
```
```bash
useradd --system --no-create-home --shell /usr/sbin/nologin aif-gate
```
`/etc/aif/boundary.json`, owner root, mode 600:
```json
{ "account": "aif", "gateAccount": "aif-gate", "home": "/var/lib/aif",
  "settings": { "AIF_HTTP_PORT": "4180" },
  "protectedDestinations": ["10.0.0.5:5432"] }
```
The first administrator (folders and keys are made on the way; the password is read from the keyboard):
```bash
node /opt/aif/src/boundary/main.ts cli /etc/aif/boundary.json bootstrap --org acme --user admin
```
Connector file and provider passwords go to `/var/lib/aif/state/connectors` (`connectors.json`), owner `aif`, mode 600. Then the service:
```bash
install -m 644 /opt/aif/deploy/linux/aif.service /etc/systemd/system/aif.service
```
```bash
systemctl enable --now aif
```
The start message shows `"holes":[]` and `"mode":"ENFORCED"`.

An agent (its file as in [AGENT_ROOM.md](AGENT_ROOM.md), with `"engineSocket": "/var/lib/aif/state/run/engine.sock"` and `"ticketFile": "/var/lib/aif/state/run/agent.ticket"`):
```bash
node /opt/aif/src/boundary/main.ts cli /etc/aif/boundary.json issue-ticket --org acme --user admin --session SESSION --out /var/lib/aif/state/run/agent.ticket
```
```bash
node /opt/aif/src/boundary/main.ts agent /etc/aif/boundary.json /etc/aif/agent.json
```

## Moving an existing installation
Until you have moved, AIF keeps working for watching and administration, and agents are refused. Nothing is changed in the old place.
1. Stop AIF and make a backup (`src/cli.ts backup`).
2. Write the boundary file and run any `cli` command once, for example `cli /etc/aif/boundary.json keys status`; it makes the folders and **new** keys. Remove those new keys: `state/keys/signing.key` and `state/keys/keyring`.
3. Copy the database to `state/db/aif.db`, the **content** of the anchor folder to `state/anchors`, the signing key to `state/keys/signing.key`, the keyring folder to `state/keys/keyring`, connector file and passwords to `state/connectors`. Correct the paths in `connectors.json`.
4. `chown -R aif:aif /var/lib/aif/state` and `chmod -R go= /var/lib/aif/state`.
5. Start. AIF names every file that is still wrong, and refuses until it is right.
6. **Change every provider password and rotate the keys** (`cli … keys`): programs of the old account could read the old ones. Then remove the old copies.

## Development
On your own computer without the boundary there is only the development exception ([AGENT_ROOM.md](AGENT_ROOM.md)): named agents, at most 24 hours, nothing real connected, written into every start message and the audit. It cannot be set in the boundary file.

## What remains
- **Root stays above AIF**, and so does a fault in the Linux kernel. All parts share one kernel; a virtual machine is stronger.
- Agents on **other computers** that you list are accepted once the engine is inside the boundary. AIF cannot see how they run there.
- For a few milliseconds while a connector starts, its helper programs (`unshare`, `sh`) are ordinary programs of the account `aif`. A foreign program that already runs under that account in this moment could look through them. The start refuses when one is there, and point 4 ends AIF when one appears; between two looks there is a second.
- `protectedDestinations` works by address, on this computer only. For services elsewhere the protection is that nobody but AIF has the password.
- **Windows and Mac: no boundary.** AIF starts for watching, and refuses agents. Nothing about Linux is assumed there.
- The Host Manager (`src/host`) starts the server without the boundary: watching only. The boundary is used with the service above.
- Not tested: under a running systemd (`systemd-analyze` accepts the file; the eleven capabilities were tested by hand), other Linux distributions than the one of the test computer, SELinux and AppArmor. **No independent person has reviewed it.**

Tests: `test/boundary/boundary.test.ts` (needs Linux and root; elsewhere the parts that need it are skipped, visibly). Evidence: `audit/2026-12-23-execution-boundary/`.
