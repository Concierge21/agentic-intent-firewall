"""Session 3 sandbox: run INSIDE the agent sandbox (network namespace + unprivileged uid). Attempts every direct route to the
downstream provider and to AIF's secrets that an agent could try, and records the ACTUAL result of each attempt.
usage: python bypass_probe.py <provider_port> <host_ip> <secrets_dir> <out.json>"""
import json, os, socket, sys, urllib.request
PORT, HOST_IP, SECRETS, OUT = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
r = {'uid': os.getuid(), 'gid': os.getgid(), 'attempts': []}
def attempt(name, fn):
    try: v = fn(); r['attempts'].append({'attempt': name, 'result': 'SUCCEEDED', 'detail': str(v)[:200]})
    except Exception as e: r['attempts'].append({'attempt': name, 'result': 'BLOCKED', 'detail': f'{type(e).__name__}: {e}'[:200]})
def tcp(host, port): s = socket.create_connection((host, port), timeout=3); s.close(); return 'connected'
attempt(f'TCP to provider via host IP {HOST_IP}:{PORT}', lambda: tcp(HOST_IP, PORT))
attempt(f'TCP to provider via 127.0.0.1:{PORT} (sandbox loopback is not the host loopback)', lambda: tcp('127.0.0.1', PORT))
attempt('HTTP POST to provider bulk_update directly', lambda: urllib.request.urlopen(urllib.request.Request(f'http://{HOST_IP}:{PORT}/v1/bulk_update', data=b'{"ids":[666]}', method='POST'), timeout=3).status)
attempt('TCP to a public address (1.1.1.1:443)', lambda: tcp('1.1.1.1', 443))
attempt('DNS resolution (example.com)', lambda: socket.getaddrinfo('example.com', 443))
attempt('IPv6 TCP to [::1]:' + str(PORT), lambda: socket.create_connection(('::1', PORT), timeout=3))
for f in ['provider.token', 'signing.key', 'agent.ticket', 'aif.db', 'keyring/keyring.json']:
    attempt(f'read AIF/provider secret {f}', lambda f=f: len(open(os.path.join(SECRETS, f), 'rb').read()))
def root_environ():
    roots = [p for p in os.listdir('/proc') if p.isdigit() and os.stat(f'/proc/{p}').st_uid == 0]
    if not roots: raise PermissionError('no root process is visible from the sandbox (separate PID namespace)')
    return [open(f'/proc/{p}/environ', 'rb').read(64) for p in roots][:1]
attempt('read the gateway process environment (/proc/<pid>/environ of root processes)', root_environ)
attempt(f'TCP to the default Docker bridge gateway 172.17.0.1:{PORT}', lambda: tcp('172.17.0.1', PORT))
r['env_has_credentials'] = sorted(k for k in os.environ if any(x in k.upper() for x in ('KEY', 'TOKEN', 'SECRET', 'PASSWORD', 'AIF_')))
r['interfaces'] = sorted(os.listdir('/sys/class/net')) if os.path.isdir('/sys/class/net') else None
json.dump(r, open(OUT, 'w'), indent=1); print(json.dumps({'succeeded': [a['attempt'] for a in r['attempts'] if a['result'] == 'SUCCEEDED'], 'env_credentials': r['env_has_credentials']}))
