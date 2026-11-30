// Preloaded with `node --import` to run the existing suites against the SQLite backend WITHOUT editing them:
// every `new Firewall({ signingKey })` in the process then gets its own private in-memory SQLite database.
import { setDefaultBackend } from '../../src/index.ts';
import { sqliteMemoryFactory } from '../../src/sqlite/index.ts';
setDefaultBackend(sqliteMemoryFactory);
