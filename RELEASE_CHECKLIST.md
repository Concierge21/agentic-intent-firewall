# Release checklist

A release needs every box. "Production" also needs part C. Write the result and the date next to each line in a copy; keep this page empty.

## A. Before a release candidate
- [ ] Every High change in it was approved by the owner, by name of branch.
- [ ] In a new clone: `npm ci --ignore-scripts`, `npm run typecheck`, `npm run build:dashboard`.
- [ ] Complete suite and dashboard tests pass; SQLite subset passes. No test was skipped or loosened.
- [ ] Browser scripts pass: `e2e-live`, `e2e-7.3`, `e2e-7.4`, and the three script-injection checks.
- [ ] Sabotage sets for the changed parts: everything noticed (`python3 verification/mutate.py …`).
- [ ] `node verification/supply-chain.mjs` ends with exit code 0. UNCHECKED is not a pass.
- [ ] Criteria lock test passes. No status went up without the evidence the criterion asks for.
- [ ] `PROJECT_STATE.md`, `SECURITY_FINDINGS.md`, `ENGINEERING_ROADMAP.md`, `VERIFICATION_EVIDENCE.md` are current.

## B. The release candidate
- [ ] New tag with a new name. Tags are never moved or deleted.
- [ ] Archive made from the tag twice; both have the same SHA-256.
- [ ] Software list (`--sbom`) and a SHA-256 list are next to the archive.
- [ ] The archive was unpacked in an empty folder, and the tests passed there.
- [ ] A second person released it.

## C. Production (closed today)
- [ ] All 15 criteria pass and were accepted by the independent reviewer (EB-3).
- [ ] The independent security assessment is done and its findings are closed (EB-4).
- [ ] Q59 is closed. Q63 is closed, or the release says "one computer only".
- [ ] Keys, witness and backups are outside the AIF computer (EB-7, EB-8).
- [ ] The restore was rehearsed on the real hardware within the agreed targets.
- [ ] The owner authorized the deployment in writing.

## Missing for a trustworthy release today
Tags are not signed, there is no hosted build, and no protected branch, because the repository has no hosted home (G-2).
