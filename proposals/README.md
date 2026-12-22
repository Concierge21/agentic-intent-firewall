# Changes waiting for a decision

**chg-dlp-timestamps** (HIGH, not applied). About 1 in 10 millisecond timestamps in a write is read as a card number and held.
All agent gates passed on commit 31f7955; human approval and a separate release decision are missing. Evidence: `cycle-dlp-change.json` in the release archive.
It loosens a detector: 13-digit numbers starting with 1 stop counting as cards. To apply after approval: `git apply proposals/chg-dlp-timestamps.patch`, then the full test suite.
