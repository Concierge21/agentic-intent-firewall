/**
 * Batch 3 entry point: HTTP API + administrator authentication. Import this module only when you want the server:
 * it loads @noble/hashes (Argon2id). `src/index.ts` (the enforcement core) never imports it, so in-memory use of the
 * core stays dependency-free.
 */
export { createApi, buildRoutes, outcomeStatus } from './server.ts';
export type { Api, ApiOptions, RouteDef, Access, Ctx, Reply } from './server.ts';
export { AdminAuth } from '../auth/admin-auth.ts';
export type { AdminIdentity, AdminAuthOptions, LoginResult } from '../auth/admin-auth.ts';
export { PasswordHasher, OWASP_MIN, checkKdfParams, passwordProblem, parsePhc } from '../auth/password.ts';
export type { KdfParams, HasherOptions } from '../auth/password.ts';
