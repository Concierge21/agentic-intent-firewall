import json,sys
def row(name,d): print(f"{name:22} n={d['n']:<5} p50 {d['p50']:8.2f} p95 {d['p95']:8.2f} p99 {d['p99']:8.2f} max {d['max']:8.1f} tput {d.get('throughputPerS')} unexpected {d['unexpected']} failedClosed {d['failedClosed']}")
for l in open(sys.argv[1]):
    if not l.startswith('{'): continue
    d=json.loads(l)
    if 'perProcess' in d:
        for i,p in enumerate(d['perProcess']): row(f"{d['backend']} {d['processes']}x{d['concurrencyPerProcess']} proc{i}",p)
    else: row(f"{d['backend']} {d['processes']}x{d['concurrencyPerProcess']}",d)
