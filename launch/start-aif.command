#!/bin/sh
# Mac and Linux: double-click (Mac) or run this file. It starts AIF and opens it in the browser.
cd "$(dirname "$0")/.." || exit 1
hold() { [ -t 0 ] && { printf '\n  Press Enter to close this window. '; read -r _; }; exit 1; }
command -v node >/dev/null 2>&1 || { printf '\n  AIF needs Node.js 22.18 or newer. Install the LTS version from nodejs.org, then start AIF again.\n'; hold; }
node launch/prepare.mjs || hold
# exec: the window's stop signals reach AIF itself, and nothing is left behind when this script is ended
AIF_LAUNCHER=1 exec node --no-warnings src/host/main.ts "$@"
