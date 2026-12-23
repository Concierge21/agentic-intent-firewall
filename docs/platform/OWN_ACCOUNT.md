# A user account only for AIF: replaced by the boundary

**Since 2026-12-23 use [BOUNDARY.md](BOUNDARY.md).** An account of its own keeps other accounts out. It did not keep out a program that runs under the same account, and nothing forced anybody to set it up. The boundary does both, and AIF accepts no agents without it. `deploy/linux/aif.service` starts AIF inside the boundary now.

What stays useful where AIF only watches: the start message says `ACCOUNT_NOT_OWN` when other programs run under AIF's account, people can sign in to it, or it is the administrator. With `AIF_REQUIRE_OWN_ACCOUNT=1` AIF refuses to start then. This is watching, not protection (`test/security/own-account.test.ts`).
