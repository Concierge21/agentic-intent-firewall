#!/usr/bin/env python3
"""Does every sabotage of every set still fit the code? Seconds instead of an hour: it only looks whether each `old` text is there exactly once. usage: python3 verification/fits.py"""
import glob, json, os, sys
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); bad = n = 0
for f in sorted(glob.glob(os.path.join(R, 'verification/mutants/*.json'))):
    for m in json.load(open(f))['mutants']:
        n += 1
        for x in m.get('edits') or [m]:
            c = open(os.path.join(R, x['file'])).read().count(x['old']) if os.path.exists(os.path.join(R, x['file'])) else -1
            if c != 1: bad += 1; print(f"{os.path.basename(f)}: {m['id']}: {x['file']}: found {c} times: {x['old'][:150]!r}")
print(f'{n} sabotages looked at, {bad} places do not fit'); sys.exit(1 if bad else 0)
