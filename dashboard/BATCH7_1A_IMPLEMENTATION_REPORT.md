# Batch 7.1A: AIF Command Center visual foundation (implementation report)

**Scope:** frontend only, synthetic demo data. **Not connected to the AIF backend.** No HTTP API inspection or integration; no change to the enforcement engine, authentication, database or security policies. Backend integration is a later batch and has not been started.

## What was built
A working single-page browser application in `dashboard/`, served by a small read-only static server:
- **Shell:** branded sidebar (8 sections, active state, approval count, "Soon" tag for Settings), sticky top bar (breadcrumb, search, notifications, account menu), mobile navigation drawer with backdrop, Escape to close panels.
- **Command Center:** four headline metrics with deltas, protection status, decision distribution (donut), approval overview with timeline, activity trends (line chart), financial protection summary, recent security events. The **24h / 7d / 30d** range control changes the metrics, the chart and the labels.
- **Agent Activity:** searchable, filterable event table (text search, agent filter, decision chips) with expandable rows showing agent ID, tool, correlation ID, destination and explanation.
- **Threat Monitoring:** detection counters, security event history, detection breakdown bars, explicit note that MCP tool poisoning and DNS-rebinding detection are not implemented.
- **Approvals:** pending decisions with financial exposure and risk, approval history. Approve/Reject are **disabled and labelled unavailable**; decisions need the authenticated API and separation-of-duties checks.
- **Financial Protection, Audit Center, Agents:** overview screens with demo data. **Settings:** marked planned.
- **Honesty rules in the UI:** a DEMO DATA banner on every screen, a DEMO MODE marker in the sidebar, notifications labelled demo, and an account menu stating that the identity is synthetic, there is no session, and sign-out is unavailable. Protection status shows **Demo only / Not verified / Not connected / Unknown** and "Last sync: Never". It never shows ACTIVE or PROTECTED.

## Files
| File | Origin |
|---|---|
| `src/app.ts`, `src/ui.ts`, `src/demo-data.ts`, `public/index.html`, `public/styles.css`, `serve.mjs` | earlier Batch 7.1 attempt (14:22-14:27), continued and fixed here |
| `tsconfig.json`, `src/dom.ts`, `src/data.ts`, `src/format.ts`, `src/icons.ts` | the five files from 16:20-16:22: **preserved byte-identical** (checksums in the workspace log). They compile but are not yet used by the app; they are an alternative foundation to merge or drop later |
| `tsconfig.app.json` (new) | build config that extends the preserved `tsconfig.json` and emits into `public/` |
| `public/boot.js` (new) | loading-screen and startup-error helper as an external file, so the strict CSP needs no inline script |
| `public/*.js` (generated) | build output |

Note: at 16:20 the earlier attempt's original `tsconfig.json` was overwritten by the current one; its previous content was not recoverable. The app builds cleanly with the current one.

## Defects found and fixed in this batch
1. **App did not start:** the inline bootstrap script was blocked by the server's own CSP (`script-src 'self'`). Moved it to `public/boot.js`; the CSP stays strict. The error message is now rendered with `textContent`, not `innerHTML`.
2. **External font request** (Google Fonts) failed offline and was an unneeded third-party call. Removed; the CSP now allows only same-origin fonts. Inter is used when installed locally, with a system-font fallback.
3. **Misleading status badges:** "Operational" and "Enforcing" in green, and a fake "Last sync" time. Replaced with Demo only / Not verified and "Never: no backend connected".
4. **Time-range control changed nothing.** Added range-aware synthetic series; the 7-day figures are unchanged.
5. **Account chip looked clickable but did nothing.** Now a real menu, with unavailable items disabled.
6. **Mobile drawer links could not be tapped** (the backdrop sat above the drawer because of a stacking context). Fixed.
7. Clipped last x-axis label; wrong close icon on notifications; empty search label; crowded mobile header; and an unverified claim in the Threat Monitoring note, now reworded.

Security headers added to `serve.mjs`: `referrer-policy: no-referrer`, `x-frame-options: DENY`, `frame-ancestors 'none'`. It serves GET/HEAD only, from `public/` only (a path-traversal request answered 403), and binds to 127.0.0.1.

## Verification (executed)
- `npx tsc -p dashboard/tsconfig.app.json`: build exit 0 (strict mode).
- Browser checks (Chromium via Playwright, `logs/ui-checks.log`): **37/37 passed**. They cover: no console errors or failed requests; all 8 routes render without horizontal overflow; demo labelling present on every route; status badges make no protection claim; the range control changes the data; notifications open and close (button and Escape); the account menu opens and closes and sign-out is disabled; activity filter, search and expandable rows work; the sidebar works from the keyboard; tablet and phone widths have no overflow; and the phone drawer opens and closes on navigation.
- Core project: `npx tsc --noEmit` passes. A recursive diff shows the AIF source, tests and docs are identical to the Batch 5 release (only `dashboard/` was added). The release archive and all earlier deliverables are unchanged.
- Not run in this batch: the AIF test suites (no engine code changed), automated accessibility audit, cross-browser testing (Chromium only).

## How to run
```bash
cd aif                                        # the Batch 7.1 workspace
npx tsc -p dashboard/tsconfig.app.json        # build
node dashboard/serve.mjs 4173                 # then open http://127.0.0.1:4173
```

## Known limitations
- Everything shown is synthetic. The numbers are illustrative and do not describe any real system.
- Templates in `app.ts` build HTML strings (escaped with `esc()`). Inline style attributes require `style-src 'unsafe-inline'` (styles only; scripts stay `'self'`). Before real data is shown this should move to DOM construction with `textContent`, as `src/dom.ts` does.
- Global search and the activity filters work only on the in-memory demo rows; the Agents, Financial and Audit screens are overviews without deep interaction.
- Two parallel foundations exist (see Files), and should be consolidated in the next batch.
