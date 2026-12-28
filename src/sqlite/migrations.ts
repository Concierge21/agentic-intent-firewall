import { sha256 } from '../crypto.ts';
import type { Db } from './db.ts';

export interface Migration { id: number; name: string; sql: string }

const ROLES = "'SUPER_ADMIN','ORG_ADMIN','SECURITY_ENGINEER','SECURITY_ANALYST','APPROVER','AUDITOR'";

/**
 * APPEND-ONLY list. NEVER edit a migration that has shipped: its checksum is recorded in schema_migrations and a mismatch
 * stops startup. Fix forward with a NEW migration (higher id). Every migration runs in its own transaction.
 *
 * Schema decisions
 *  - STRICT tables + CHECK constraints: wrong types / unknown states are rejected by the database, not just by code.
 *  - Tenant isolation in the schema: child rows reference their parent through COMPOSITE foreign keys that include org_id
 *    (e.g. sessions(agent_id, org_id) -> agents(id, org_id)), so a row of org B can never point at org A's agent.
 *  - audit, policy_versions and execution_events are protected by triggers: UPDATE (and DELETE for audit/policy) aborts.
 *  - approvals: a PARTIAL UNIQUE index lets only one PENDING approval exist per exact request (dedupe across processes).
 *  - executions is the replay guard and the state machine: id = the execution token's jti (PRIMARY KEY), every state
 *    change is a compare-and-set UPDATE ... WHERE state = <expected>.
 *  - idempotency has PRIMARY KEY (org_id, agent_id, key): a key can be recorded once, ever.
 *  - spend is stored as INTEGER micro-units (1e-6) so repeated reserve/release cannot drift like floating point would.
 */
export const MIGRATIONS: Migration[] = [
  { id: 1, name: 'core directory: orgs, users, tools, agents, sessions', sql: `
    CREATE TABLE orgs (
      id TEXT PRIMARY KEY, name TEXT NOT NULL,
      suspended INTEGER NOT NULL DEFAULT 0 CHECK (suspended IN (0,1)),
      trusted_domains TEXT NOT NULL, defaults TEXT NOT NULL, risk_mapping TEXT NOT NULL
    ) STRICT;
    CREATE TABLE users (
      id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id),
      role TEXT NOT NULL CHECK (role IN (${ROLES})),
      UNIQUE (id, org_id)
    ) STRICT;
    CREATE TABLE tools (
      org_id TEXT NOT NULL REFERENCES orgs(id), name TEXT NOT NULL, spec TEXT NOT NULL,
      PRIMARY KEY (org_id, name)
    ) STRICT;
    CREATE TABLE agents (
      id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id), name TEXT NOT NULL,
      key_hash TEXT NOT NULL, status TEXT NOT NULL CHECK (status IN ('active','suspended','revoked')),
      epoch INTEGER NOT NULL, grants TEXT NOT NULL, limits TEXT NOT NULL, environment TEXT NOT NULL,
      key_issued_at INTEGER,
      UNIQUE (id, org_id)
    ) STRICT;
    CREATE INDEX idx_agents_org ON agents(org_id);
    CREATE TABLE sessions (
      id TEXT PRIMARY KEY, org_id TEXT NOT NULL, agent_id TEXT NOT NULL, user_id TEXT NOT NULL,
      instruction TEXT NOT NULL, scope_tools TEXT,
      tainted INTEGER NOT NULL DEFAULT 0 CHECK (tainted IN (0,1)),
      injection_suspected INTEGER NOT NULL DEFAULT 0 CHECK (injection_suspected IN (0,1)),
      taint_sources TEXT NOT NULL DEFAULT '[]',
      created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
      FOREIGN KEY (agent_id, org_id) REFERENCES agents(id, org_id),
      UNIQUE (id, org_id)
    ) STRICT;` },

  { id: 2, name: 'governance: policy versions, approvals, audit chain, incidents', sql: `
    CREATE TABLE policy_versions (
      org_id TEXT NOT NULL REFERENCES orgs(id), version INTEGER NOT NULL, rules TEXT NOT NULL, note TEXT NOT NULL,
      changed_by TEXT NOT NULL, ts INTEGER NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL,
      PRIMARY KEY (org_id, version)
    ) STRICT;
    CREATE TRIGGER policy_versions_no_update BEFORE UPDATE ON policy_versions BEGIN SELECT RAISE(ABORT, 'policy history is immutable'); END;
    CREATE TRIGGER policy_versions_no_delete BEFORE DELETE ON policy_versions BEGIN SELECT RAISE(ABORT, 'policy history is immutable'); END;

    CREATE TABLE approvals (
      id TEXT PRIMARY KEY, org_id TEXT NOT NULL, agent_id TEXT NOT NULL, session_id TEXT NOT NULL, requested_by TEXT NOT NULL,
      tool TEXT NOT NULL, args TEXT NOT NULL, policy_version INTEGER NOT NULL, dedupe_key TEXT NOT NULL, binding_hash TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('PENDING','APPROVED','REJECTED','EXPIRED','REVOKED','CONSUMED')),
      created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
      decided_by TEXT, decided_at INTEGER, reason TEXT, sig TEXT, summary TEXT NOT NULL,
      FOREIGN KEY (agent_id, org_id) REFERENCES agents(id, org_id),
      FOREIGN KEY (session_id, org_id) REFERENCES sessions(id, org_id)
    ) STRICT;
    CREATE UNIQUE INDEX uq_approvals_pending ON approvals(dedupe_key) WHERE status = 'PENDING';
    CREATE INDEX idx_approvals_org_status ON approvals(org_id, status);

    CREATE TABLE audit (
      org_id TEXT NOT NULL, seq INTEGER NOT NULL, ts INTEGER NOT NULL, type TEXT NOT NULL, correlation_id TEXT NOT NULL,
      data TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL, sig TEXT NOT NULL,
      PRIMARY KEY (org_id, seq)
    ) STRICT;
    CREATE INDEX idx_audit_type ON audit(org_id, type);
    CREATE INDEX idx_audit_corr ON audit(correlation_id);
    CREATE INDEX idx_audit_ts ON audit(org_id, ts);
    CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
    CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;

    CREATE TABLE incidents (
      id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id), category TEXT NOT NULL, severity TEXT NOT NULL,
      agent_id TEXT, session_id TEXT, correlation_id TEXT NOT NULL, summary TEXT NOT NULL, containment TEXT NOT NULL,
      status TEXT NOT NULL, created_at INTEGER NOT NULL
    ) STRICT;
    CREATE INDEX idx_incidents_org ON incidents(org_id, created_at);` },

  { id: 3, name: 'enforcement state: idempotency, spend reservations, execution ledger and its event trail', sql: `
    CREATE TABLE idempotency (
      org_id TEXT NOT NULL, agent_id TEXT NOT NULL, key TEXT NOT NULL, args_hash TEXT NOT NULL, created_at INTEGER NOT NULL,
      PRIMARY KEY (org_id, agent_id, key)
    ) STRICT;
    CREATE TABLE spend (
      agent_id TEXT NOT NULL, day INTEGER NOT NULL, micro INTEGER NOT NULL DEFAULT 0 CHECK (micro >= 0),
      PRIMARY KEY (agent_id, day)
    ) STRICT;
    CREATE TABLE executions (
      id TEXT PRIMARY KEY, org_id TEXT NOT NULL, agent_id TEXT NOT NULL, session_id TEXT NOT NULL, tool TEXT NOT NULL,
      args_hash TEXT NOT NULL, side_effecting INTEGER NOT NULL CHECK (side_effecting IN (0,1)),
      amount REAL, idem_key TEXT, approval_id TEXT, correlation_id TEXT NOT NULL,
      state TEXT NOT NULL CHECK (state IN ('PENDING','EXECUTING','SUCCEEDED','FAILED','UNKNOWN')),
      authorized_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, started_at INTEGER, finished_at INTEGER, detail TEXT,
      FOREIGN KEY (agent_id, org_id) REFERENCES agents(id, org_id),
      FOREIGN KEY (session_id, org_id) REFERENCES sessions(id, org_id)
    ) STRICT;
    CREATE INDEX idx_exec_org_state ON executions(org_id, state);
    CREATE INDEX idx_exec_active_op ON executions(org_id, agent_id, tool, args_hash) WHERE state IN ('PENDING','EXECUTING','UNKNOWN');
    CREATE INDEX idx_exec_pending_expiry ON executions(expires_at) WHERE state = 'PENDING';
    CREATE INDEX idx_exec_executing_start ON executions(started_at) WHERE state = 'EXECUTING';
    CREATE TABLE execution_events (
      exec_id TEXT NOT NULL REFERENCES executions(id) ON DELETE CASCADE, seq INTEGER NOT NULL,
      state TEXT NOT NULL, at INTEGER NOT NULL, detail TEXT,
      PRIMARY KEY (exec_id, seq)
    ) STRICT;
    CREATE TRIGGER execution_events_no_update BEFORE UPDATE ON execution_events BEGIN SELECT RAISE(ABORT, 'execution history is append-only'); END;` },

  // Batch 2.1 closure (owner-authorized): the table Batch 3's administrator authentication will use. Schema only: no code
  // issues or checks tokens yet. Only a hash is ever stored; a token belongs to exactly one user OF ITS ORGANIZATION
  // (composite foreign key); it must expire; revocation is permanent; identity fields are immutable; rows are never deleted.
  { id: 4, name: 'administrator tokens: hashed, org-scoped, expiring, permanently revocable', sql: `
    CREATE TABLE admin_tokens (
      id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
      org_id TEXT NOT NULL, user_id TEXT NOT NULL,
      token_hash TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64 AND token_hash NOT GLOB '*[^0-9a-f]*'),
      label TEXT NOT NULL DEFAULT '' CHECK (length(label) <= 200),
      created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
      revoked_at INTEGER, revoked_by TEXT, last_used_at INTEGER,
      CHECK (expires_at > created_at),
      CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)),
      CHECK (revoked_at IS NULL OR revoked_at >= created_at),
      FOREIGN KEY (user_id, org_id) REFERENCES users(id, org_id)
    ) STRICT;
    CREATE INDEX idx_admin_tokens_org_user ON admin_tokens(org_id, user_id);
    CREATE TRIGGER admin_tokens_identity_immutable BEFORE UPDATE ON admin_tokens
      WHEN NEW.id IS NOT OLD.id OR NEW.org_id IS NOT OLD.org_id OR NEW.user_id IS NOT OLD.user_id OR NEW.token_hash IS NOT OLD.token_hash
        OR NEW.created_at IS NOT OLD.created_at OR NEW.expires_at > OLD.expires_at
      BEGIN SELECT RAISE(ABORT, 'admin token identity is immutable (expiry may only be shortened)'); END;
    CREATE TRIGGER admin_tokens_revocation_permanent BEFORE UPDATE ON admin_tokens
      WHEN OLD.revoked_at IS NOT NULL AND (NEW.revoked_at IS NOT OLD.revoked_at OR NEW.revoked_by IS NOT OLD.revoked_by)
      BEGIN SELECT RAISE(ABORT, 'a revoked admin token stays revoked'); END;
    CREATE TRIGGER admin_tokens_no_delete BEFORE DELETE ON admin_tokens BEGIN SELECT RAISE(ABORT, 'admin tokens are revoked, never deleted'); END;` },

  // Batch 3 (owner-authorized 2026-11-06): password credentials for administrator login and the SHARED login-throttle counters.
  //  - admin_credentials: one Argon2id PHC string per user (the database refuses anything that is not an argon2id v=19 PHC
  //    string, so a plaintext or legacy hash cannot be stored by mistake); a credential belongs to a user OF ITS ORGANIZATION
  //    (composite foreign key); identity is immutable; disabling is permanent; rows are never deleted.
  //  - auth_throttle: fixed-window attempt counters keyed by scope (per account "acct:<org>:<user>", per source "ip:<addr>").
  //    Shared by every process on the database, charged BEFORE a password is checked, inside one write transaction, so
  //    concurrent requests (in any process) cannot exceed the limit. Expired windows may be pruned (DELETE is allowed here).
  { id: 5, name: 'administrator password credentials (argon2id) and shared login throttling', sql: `
    CREATE TABLE admin_credentials (
      user_id TEXT PRIMARY KEY, org_id TEXT NOT NULL,
      password_hash TEXT NOT NULL CHECK (length(password_hash) BETWEEN 60 AND 256 AND password_hash GLOB '$argon2id$v=19$m=*,t=*,p=*$*$*'),
      created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
      disabled_at INTEGER, disabled_by TEXT,
      CHECK (updated_at >= created_at),
      CHECK ((disabled_at IS NULL) = (disabled_by IS NULL)),
      FOREIGN KEY (user_id, org_id) REFERENCES users(id, org_id)
    ) STRICT;
    CREATE TRIGGER admin_credentials_identity_immutable BEFORE UPDATE ON admin_credentials
      WHEN NEW.user_id IS NOT OLD.user_id OR NEW.org_id IS NOT OLD.org_id OR NEW.created_at IS NOT OLD.created_at
      BEGIN SELECT RAISE(ABORT, 'admin credential identity is immutable'); END;
    CREATE TRIGGER admin_credentials_disable_permanent BEFORE UPDATE ON admin_credentials
      WHEN OLD.disabled_at IS NOT NULL
      BEGIN SELECT RAISE(ABORT, 'a disabled admin credential stays disabled'); END;
    CREATE TRIGGER admin_credentials_no_delete BEFORE DELETE ON admin_credentials BEGIN SELECT RAISE(ABORT, 'admin credentials are disabled, never deleted'); END;
    CREATE TABLE auth_throttle (
      scope TEXT PRIMARY KEY CHECK (length(scope) BETWEEN 3 AND 300),
      window_start INTEGER NOT NULL, attempts INTEGER NOT NULL CHECK (attempts >= 0), updated_at INTEGER NOT NULL
    ) STRICT;` },
  { id: 6, name: 'completion: session intent contracts, session usage, execution intent journal', sql: `
    CREATE TABLE session_contracts (
      session_id TEXT PRIMARY KEY REFERENCES sessions(id), org_id TEXT NOT NULL,
      version INTEGER NOT NULL CHECK (version >= 1), contract TEXT NOT NULL CHECK (json_valid(contract)),
      contract_hash TEXT NOT NULL CHECK (length(contract_hash) = 64), updated_by TEXT NOT NULL, updated_at INTEGER NOT NULL
    ) STRICT;
    CREATE TRIGGER session_contracts_identity BEFORE UPDATE ON session_contracts
      WHEN NEW.session_id IS NOT OLD.session_id OR NEW.org_id IS NOT OLD.org_id OR NEW.version <> OLD.version + 1
      BEGIN SELECT RAISE(ABORT, 'session contract identity is immutable and versions only increase by one'); END;
    CREATE TRIGGER session_contracts_no_delete BEFORE DELETE ON session_contracts BEGIN SELECT RAISE(ABORT, 'session contracts are never deleted'); END;
    CREATE TABLE session_usage (
      session_id TEXT NOT NULL REFERENCES sessions(id), tool TEXT NOT NULL,
      actions INTEGER NOT NULL CHECK (actions >= 0), amount_micro INTEGER NOT NULL CHECK (amount_micro >= 0),
      PRIMARY KEY (session_id, tool)
    ) STRICT;
    CREATE TRIGGER session_usage_monotonic BEFORE UPDATE ON session_usage
      WHEN NEW.actions < OLD.actions OR NEW.amount_micro < OLD.amount_micro
      BEGIN SELECT RAISE(ABORT, 'session usage never decreases'); END;
    CREATE TRIGGER session_usage_no_delete BEFORE DELETE ON session_usage BEGIN SELECT RAISE(ABORT, 'session usage is never deleted'); END;
    CREATE TABLE intent_journal (
      org_id TEXT NOT NULL, request_id TEXT NOT NULL CHECK (length(request_id) BETWEEN 8 AND 128),
      op_hash TEXT NOT NULL CHECK (length(op_hash) = 64), op_hash_version INTEGER NOT NULL CHECK (op_hash_version >= 1),
      state TEXT NOT NULL CHECK (state IN ('DISPATCHED','COMPLETED','FAILED','UNKNOWN')),
      execution_id TEXT NOT NULL, idem_key TEXT NOT NULL CHECK (length(idem_key) = 64),
      provider_class TEXT NOT NULL CHECK (provider_class IN ('P1','P2','P3','P4')),
      created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, detail TEXT,
      PRIMARY KEY (org_id, request_id)
    ) STRICT;
    CREATE TRIGGER intent_journal_transitions BEFORE UPDATE ON intent_journal
      WHEN NEW.org_id IS NOT OLD.org_id OR NEW.request_id IS NOT OLD.request_id OR NEW.op_hash IS NOT OLD.op_hash
        OR NEW.execution_id IS NOT OLD.execution_id OR NEW.idem_key IS NOT OLD.idem_key OR NEW.created_at IS NOT OLD.created_at
        OR NOT ((OLD.state = 'DISPATCHED' AND NEW.state IN ('COMPLETED','FAILED','UNKNOWN')) OR (OLD.state = 'UNKNOWN' AND NEW.state IN ('COMPLETED','FAILED')))
      BEGIN SELECT RAISE(ABORT, 'illegal intent journal change: an entry is never re-dispatched or rewritten'); END;
    CREATE TRIGGER intent_journal_no_delete BEFORE DELETE ON intent_journal BEGIN SELECT RAISE(ABORT, 'the intent journal is append-only'); END;` },
  { id: 7, name: 'completion S2: journal outcome and agent, durable containment counters, org DLP policies', sql: `
    ALTER TABLE intent_journal ADD COLUMN agent_id TEXT;
    ALTER TABLE intent_journal ADD COLUMN outcome TEXT CHECK (outcome IS NULL OR json_valid(outcome));
    CREATE TRIGGER intent_journal_outcome_once BEFORE UPDATE ON intent_journal
      WHEN NEW.agent_id IS NOT OLD.agent_id OR (OLD.outcome IS NOT NULL AND NEW.outcome IS NOT OLD.outcome)
        OR (NEW.outcome IS NOT NULL AND NEW.state <> 'COMPLETED')
      BEGIN SELECT RAISE(ABORT, 'intent journal outcome is written once, only for COMPLETED, and the agent never changes'); END;
    CREATE TABLE containment_events (
      agent_id TEXT NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('call','sig','violation')), key TEXT NOT NULL, at INTEGER NOT NULL
    ) STRICT;
    CREATE INDEX idx_containment ON containment_events(agent_id, kind, key, at);
    CREATE TABLE org_dlp_policies (
      org_id TEXT PRIMARY KEY REFERENCES orgs(id), version INTEGER NOT NULL CHECK (version >= 1),
      policy TEXT NOT NULL CHECK (json_valid(policy)), updated_by TEXT NOT NULL, updated_at INTEGER NOT NULL
    ) STRICT;
    CREATE TRIGGER org_dlp_versioned BEFORE UPDATE ON org_dlp_policies
      WHEN NEW.org_id IS NOT OLD.org_id OR NEW.version <> OLD.version + 1
      BEGIN SELECT RAISE(ABORT, 'org DLP policy versions only increase by one'); END;
    CREATE TRIGGER org_dlp_no_delete BEFORE DELETE ON org_dlp_policies BEGIN SELECT RAISE(ABORT, 'org DLP policies are never deleted'); END;` },
  // Number 8 is kept free on purpose: it is reserved for the Q59 decision (completion/AIF_Q59_DECISION_PACKAGE.md, option B).
  // The database refuses a secret that is not in its encrypted form, and a time step that goes back while the secret stays the same.
  { id: 9, name: 'second factor of administrators: encrypted secret, last used time step, hashed recovery codes', sql: `
    CREATE TABLE admin_second_factors (
      user_id TEXT PRIMARY KEY, org_id TEXT NOT NULL,
      secret TEXT CHECK (secret IS NULL OR (secret GLOB 'v1.*' AND length(secret) BETWEEN 63 AND 303)),
      pending TEXT CHECK (pending IS NULL OR (pending GLOB 'v1.*' AND length(pending) BETWEEN 63 AND 303)), pending_at INTEGER,
      last_step INTEGER NOT NULL CHECK (last_step >= 0), recovery TEXT NOT NULL CHECK (json_valid(recovery)),
      created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
      CHECK ((pending IS NULL) = (pending_at IS NULL)),
      FOREIGN KEY (user_id, org_id) REFERENCES users(id, org_id)
    ) STRICT;
    CREATE TRIGGER admin_second_factors_guard BEFORE UPDATE ON admin_second_factors
      WHEN NEW.user_id IS NOT OLD.user_id OR NEW.org_id IS NOT OLD.org_id OR (NEW.secret IS OLD.secret AND NEW.last_step < OLD.last_step)
      BEGIN SELECT RAISE(ABORT, 'second factor: identity is immutable and a used time step stays used'); END;
    CREATE TRIGGER admin_second_factors_no_delete BEFORE DELETE ON admin_second_factors BEGIN SELECT RAISE(ABORT, 'second factors are switched off, never deleted'); END;` },
  { id: 10, name: 'taint follows the agent: find its tainted sessions quickly', sql: `
    CREATE INDEX idx_sessions_tainted ON sessions(agent_id, expires_at) WHERE tainted = 1;` },
  { id: 11, name: 'short-lived agent credentials: tickets, credentials, used proofs, latest time seen; pieces sent in several messages', sql: `
    CREATE TABLE agent_tickets (
      id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id), agent_id TEXT NOT NULL REFERENCES agents(id), session_id TEXT NOT NULL REFERENCES sessions(id),
      secret_hash TEXT NOT NULL CHECK (length(secret_hash) = 64), epoch INTEGER NOT NULL, created_by TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
      used_at INTEGER, dropped_at INTEGER, credential_id TEXT
    ) STRICT;
    CREATE INDEX idx_agent_tickets_session ON agent_tickets(session_id);
    CREATE TRIGGER agent_tickets_guard BEFORE UPDATE ON agent_tickets
      WHEN NEW.id IS NOT OLD.id OR NEW.org_id IS NOT OLD.org_id OR NEW.agent_id IS NOT OLD.agent_id OR NEW.session_id IS NOT OLD.session_id OR NEW.secret_hash IS NOT OLD.secret_hash OR NEW.epoch IS NOT OLD.epoch
        OR NEW.created_at IS NOT OLD.created_at OR NEW.expires_at IS NOT OLD.expires_at OR (OLD.used_at IS NOT NULL AND NEW.used_at IS NOT OLD.used_at) OR (OLD.dropped_at IS NOT NULL AND NEW.dropped_at IS NOT OLD.dropped_at) OR (OLD.credential_id IS NOT NULL AND NEW.credential_id IS NOT OLD.credential_id)
      BEGIN SELECT RAISE(ABORT, 'agent tickets: a used or dropped ticket stays so, and what it stands for is immutable'); END;
    CREATE TABLE agent_credentials (
      id TEXT PRIMARY KEY, family TEXT NOT NULL, gen INTEGER NOT NULL CHECK (gen >= 1), org_id TEXT NOT NULL REFERENCES orgs(id), agent_id TEXT NOT NULL REFERENCES agents(id), session_id TEXT NOT NULL REFERENCES sessions(id),
      user_id TEXT NOT NULL, workspace TEXT NOT NULL, public_key TEXT NOT NULL CHECK (length(public_key) = 43), tools TEXT NOT NULL, context TEXT NOT NULL, epoch INTEGER NOT NULL, issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
      superseded_at INTEGER, next_id TEXT, revoked_at INTEGER, revoked_for TEXT, UNIQUE (family, gen)
    ) STRICT;
    CREATE INDEX idx_agent_credentials_session ON agent_credentials(session_id);
    CREATE INDEX idx_agent_credentials_agent ON agent_credentials(agent_id);
    CREATE INDEX idx_agent_credentials_org ON agent_credentials(org_id, expires_at);
    CREATE TRIGGER agent_credentials_guard BEFORE UPDATE ON agent_credentials
      WHEN NEW.id IS NOT OLD.id OR NEW.family IS NOT OLD.family OR NEW.gen IS NOT OLD.gen OR NEW.org_id IS NOT OLD.org_id OR NEW.agent_id IS NOT OLD.agent_id OR NEW.session_id IS NOT OLD.session_id OR NEW.user_id IS NOT OLD.user_id
        OR NEW.workspace IS NOT OLD.workspace OR NEW.public_key IS NOT OLD.public_key OR NEW.tools IS NOT OLD.tools OR NEW.context IS NOT OLD.context OR NEW.epoch IS NOT OLD.epoch OR NEW.issued_at IS NOT OLD.issued_at OR NEW.expires_at IS NOT OLD.expires_at
        OR (OLD.superseded_at IS NOT NULL AND (NEW.superseded_at IS NOT OLD.superseded_at OR NEW.next_id IS NOT OLD.next_id)) OR (OLD.revoked_at IS NOT NULL AND (NEW.revoked_at IS NOT OLD.revoked_at OR NEW.revoked_for IS NOT OLD.revoked_for))
      BEGIN SELECT RAISE(ABORT, 'agent credentials: rights and lifetime are immutable, and a revoked credential stays revoked'); END;
    CREATE TABLE agent_proofs (credential_id TEXT NOT NULL, nonce TEXT NOT NULL, used_at INTEGER NOT NULL, PRIMARY KEY (credential_id, nonce)) STRICT, WITHOUT ROWID;
    CREATE INDEX idx_agent_proofs_used ON agent_proofs(used_at);
    CREATE TRIGGER agent_proofs_no_update BEFORE UPDATE ON agent_proofs BEGIN SELECT RAISE(ABORT, 'a used proof stays used'); END;
    CREATE TABLE agent_clock (org_id TEXT PRIMARY KEY, seen INTEGER NOT NULL) STRICT;
    CREATE TABLE agent_outgoing (seq INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT NOT NULL REFERENCES orgs(id), agent_id TEXT NOT NULL REFERENCES agents(id), at INTEGER NOT NULL, sealed TEXT NOT NULL) STRICT;
    CREATE INDEX idx_agent_outgoing ON agent_outgoing(agent_id, seq);
    CREATE INDEX idx_agent_outgoing_at ON agent_outgoing(at);` },
  // One intention, one effect (docs/platform/IDEMPOTENCY.md). One row per authorization of a payment, deletion or other declared operation.
  //  - rows are never deleted: a payment is remembered for good, and the count of earlier ones is part of the key the provider gets;
  //  - operation_keys says under which identities a record is found. A changed contract adds keys, it never takes one away;
  //  - the partial unique index and the trigger on executions are second lines behind the checks of the engine: one open operation at a time, and no
  //    payment starts without its record;
  //  - what earlier versions did is taken over: from the ledger, and what the ledger has dropped after a day from the audit and the request journal.
  //    Those records say with what they were called as far as the audit shows it; the rest counts as "could be anything of that amount".
  { id: 12, name: 'one intention, one effect: a durable history of operations, their identity, their evidence and its gaps', sql: `
    CREATE TABLE operations (
      execution_id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id), tool TEXT NOT NULL, op_key TEXT NOT NULL,
      occurrence INTEGER NOT NULL CHECK (occurrence >= 1), attempt INTEGER NOT NULL CHECK (attempt >= 1),
      provider_key TEXT CHECK (provider_key IS NULL OR length(provider_key) = 64), details_hash TEXT NOT NULL, amount REAL, currency TEXT, args TEXT,
      agent_id TEXT NOT NULL, session_id TEXT NOT NULL, workspace TEXT, request_id TEXT, approval_id TEXT, contract_version INTEGER,
      origin TEXT NOT NULL CHECK (origin IN ('aif','before','recorded')), state TEXT NOT NULL CHECK (state IN ('OPEN','UNKNOWN','DONE','REFUSED','NOT_DONE','NOT_SENT')),
      opened_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, answer TEXT,
      CHECK (provider_key IS NOT NULL OR origin <> 'aif')
    ) STRICT;
    CREATE TABLE operation_keys (org_id TEXT NOT NULL, key TEXT NOT NULL, execution_id TEXT NOT NULL REFERENCES operations(execution_id), PRIMARY KEY (org_id, key, execution_id)) STRICT, WITHOUT ROWID;
    CREATE TABLE operation_contracts (org_id TEXT NOT NULL REFERENCES orgs(id), tool TEXT NOT NULL, contract TEXT NOT NULL, PRIMARY KEY (org_id, tool, contract)) STRICT, WITHOUT ROWID;
    CREATE TABLE reconciliations (
      seq INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT NOT NULL REFERENCES orgs(id), execution_id TEXT NOT NULL REFERENCES operations(execution_id),
      outcome TEXT NOT NULL CHECK (outcome IN ('DONE','NOT_DONE')), source TEXT NOT NULL CHECK (source IN ('provider-dashboard','provider-api','provider-support','bank-statement','other-record')),
      reference TEXT NOT NULL CHECK (length(reference) >= 3), checked_at INTEGER NOT NULL, note TEXT NOT NULL, by_user TEXT NOT NULL, at INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE history_gaps (
      id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id), reason TEXT NOT NULL, known_until INTEGER NOT NULL, found_at INTEGER NOT NULL,
      closed_at INTEGER, closed_by TEXT, evidence TEXT, CHECK ((closed_at IS NULL) = (closed_by IS NULL) AND (closed_at IS NULL) = (evidence IS NULL))
    ) STRICT;

    CREATE TEMP TABLE m12_said AS SELECT org_id, seq, ts, type, correlation_id, json_extract(data,'$.executionId') AS id, json_extract(data,'$.executionState') AS st, json_extract(data,'$.outcome') AS outcome, json_extract(data,'$.requestId') AS rid,
        json_extract(data,'$.tool') AS tool, json_extract(data,'$.agentId') AS agent, json_extract(data,'$.note') AS note, json_extract(data,'$.by') AS by_user
      FROM audit WHERE type IN ('execution','execution.late_result','execution.late_result_conflict','admin.execution.resolved') AND json_extract(data,'$.executionId') IS NOT NULL;
    CREATE INDEX temp.m12_said_id ON m12_said(org_id, id);
    CREATE TEMP TABLE m12_allowed AS SELECT org_id, seq, correlation_id, json_extract(data,'$.requestId') AS rid, json_extract(data,'$.tool') AS tool, json_extract(data,'$.agentId') AS agent, json_extract(data,'$.sessionId') AS session,
        json_extract(data,'$.approvalId') AS approval, json_extract(data,'$.argsHash') AS args_hash, CASE WHEN json_type(data,'$.args') = 'object' THEN json_extract(data,'$.args') END AS args
      FROM audit WHERE type = 'decision' AND json_extract(data,'$.status') = 'AUTHORIZED';
    CREATE INDEX temp.m12_allowed_rid ON m12_allowed(org_id, rid); CREATE INDEX temp.m12_allowed_corr ON m12_allowed(org_id, correlation_id);
    CREATE TEMP TABLE m12_journal AS SELECT org_id, execution_id AS id, MAX(request_id) AS rid, MAX(idem_key) AS idem_key, MAX(state) AS state, MIN(created_at) AS at FROM intent_journal GROUP BY org_id, execution_id;
    CREATE UNIQUE INDEX temp.m12_journal_id ON m12_journal(org_id, id);
    CREATE TEMP TABLE m12_all AS
      SELECT e.org_id, e.id, e.tool, e.agent_id AS agent, e.session_id AS session, e.approval_id AS approval, e.args_hash, e.amount, e.correlation_id AS corr, j.rid, j.idem_key, e.authorized_at AS opened_at, COALESCE(e.finished_at, e.started_at, e.authorized_at) AS updated_at,
          CASE WHEN e.state = 'SUCCEEDED' OR EXISTS (SELECT 1 FROM m12_said s WHERE s.org_id = e.org_id AND s.id = e.id AND s.type LIKE 'execution.late_result%') THEN 'DONE' WHEN e.state = 'UNKNOWN' THEN 'UNKNOWN'
            WHEN e.state <> 'FAILED' THEN 'OPEN' WHEN EXISTS (SELECT 1 FROM execution_events v WHERE v.exec_id = e.id AND v.state = 'UNKNOWN') THEN 'NOT_DONE' END AS state
        FROM executions e LEFT JOIN m12_journal j ON j.org_id = e.org_id AND j.id = e.id WHERE e.side_effecting = 1
      UNION ALL
      SELECT x.org_id, x.id, x.tool, x.agent, NULL, NULL, NULL, NULL, x.corr, COALESCE(x.rid, j.rid), j.idem_key, x.first_at, x.last_at,
          CASE WHEN x.done OR j.state = 'COMPLETED' THEN 'DONE' WHEN x.denied THEN 'NOT_DONE' WHEN x.unknown THEN 'UNKNOWN' END
        FROM (SELECT org_id, id, MAX(tool) AS tool, MAX(agent) AS agent, MAX(CASE WHEN type = 'execution' THEN correlation_id END) AS corr, MAX(rid) AS rid, MIN(ts) AS first_at, MAX(ts) AS last_at,
                MAX(st IS 'SUCCEEDED' OR type LIKE 'execution.late_result%' OR (type = 'admin.execution.resolved' AND outcome = 'SUCCEEDED')) AS done, MAX(type = 'admin.execution.resolved' AND outcome = 'FAILED') AS denied, MAX(st IS 'UNKNOWN') AS unknown
              FROM m12_said GROUP BY org_id, id) x LEFT JOIN m12_journal j ON j.org_id = x.org_id AND j.id = x.id
        WHERE x.tool IS NOT NULL AND NOT EXISTS (SELECT 1 FROM executions e WHERE e.id = x.id)
          AND COALESCE((SELECT json_extract(t.spec,'$.kind') FROM tools t WHERE t.org_id = x.org_id AND t.name = x.tool), 'write') <> 'read';
    CREATE TEMP TABLE m12_found AS SELECT a.org_id, a.id, MAX(d.args_hash) AS args_hash, MAX(d.session) AS session, MAX(d.approval) AS approval, MAX(d.args) AS args, COUNT(DISTINCT d.args_hash) AS n
      FROM m12_all a CROSS JOIN m12_allowed d ON d.org_id = a.org_id AND d.rid = a.rid AND d.tool = a.tool AND d.agent = a.agent AND (a.args_hash IS NULL OR d.args_hash = a.args_hash)
      WHERE a.state IS NOT NULL AND a.rid IS NOT NULL GROUP BY a.org_id, a.id
      UNION ALL SELECT a.org_id, a.id, MAX(d.args_hash), MAX(d.session), MAX(d.approval), MAX(d.args), COUNT(DISTINCT d.args_hash)
      FROM m12_all a CROSS JOIN m12_allowed d ON d.org_id = a.org_id AND d.correlation_id = a.corr AND d.tool = a.tool AND d.agent = a.agent AND (a.args_hash IS NULL OR d.args_hash = a.args_hash)
      WHERE a.state IS NOT NULL AND a.rid IS NULL GROUP BY a.org_id, a.id;
    CREATE UNIQUE INDEX temp.m12_found_id ON m12_found(org_id, id);
    INSERT INTO operations (execution_id, org_id, tool, op_key, occurrence, attempt, provider_key, details_hash, amount, args, agent_id, session_id, request_id, approval_id, origin, state, opened_at, updated_at)
      SELECT a.id, a.org_id, a.tool, 'before:' || a.id, 1, 1, a.idem_key, COALESCE(a.args_hash, CASE WHEN f.n = 1 THEN f.args_hash END, 'unknown'),
        COALESCE(a.amount, CASE WHEN f.n = 1 THEN (SELECT CASE WHEN json_type(f.args, '$."' || json_extract(t.spec,'$.amountField') || '"') IN ('integer','real') THEN CAST(json_extract(f.args, '$."' || json_extract(t.spec,'$.amountField') || '"') AS REAL) END FROM tools t WHERE t.org_id = a.org_id AND t.name = a.tool) END),
        CASE WHEN f.n = 1 THEN (SELECT json_group_object(x.key, json(CASE x.type WHEN 'text' THEN json_quote(x.value) WHEN 'true' THEN 'true' WHEN 'false' THEN 'false' ELSE x.atom END)) FROM json_each(f.args) x WHERE x.type IN ('integer','real','true','false') OR (x.type = 'text' AND length(x.value) <= 200)) END,
        COALESCE(a.agent, 'unknown'), COALESCE(a.session, f.session, 'unknown'), a.rid, COALESCE(a.approval, f.approval), 'before', a.state, a.opened_at, a.updated_at
      FROM m12_all a LEFT JOIN m12_found f ON f.org_id = a.org_id AND f.id = a.id WHERE a.state IS NOT NULL AND EXISTS (SELECT 1 FROM orgs o WHERE o.id = a.org_id) ORDER BY a.opened_at;
    INSERT INTO operation_keys SELECT org_id, 'args:' || tool || ':' || details_hash, execution_id FROM operations WHERE details_hash <> 'unknown';
    INSERT INTO reconciliations (org_id, execution_id, outcome, source, reference, checked_at, note, by_user, at)
      SELECT s.org_id, s.id, CASE s.outcome WHEN 'SUCCEEDED' THEN 'DONE' ELSE 'NOT_DONE' END, 'other-record', 'audit entry ' || s.seq, s.ts, COALESCE(s.note, ''), COALESCE(s.by_user, 'unknown'), s.ts
      FROM m12_said s JOIN operations o ON o.execution_id = s.id AND o.org_id = s.org_id WHERE s.type = 'admin.execution.resolved' ORDER BY s.ts;
    DROP TABLE temp.m12_found; DROP TABLE temp.m12_all; DROP TABLE temp.m12_journal; DROP TABLE temp.m12_allowed; DROP TABLE temp.m12_said;

    CREATE UNIQUE INDEX idx_operations_open ON operations(org_id, tool, op_key) WHERE state IN ('OPEN','UNKNOWN') AND origin = 'aif';
    CREATE INDEX idx_operations_tool ON operations(org_id, tool, updated_at); CREATE INDEX idx_operations_state ON operations(org_id, state, updated_at);
    CREATE INDEX idx_reconciliations ON reconciliations(execution_id, seq);
    CREATE TRIGGER operations_guard BEFORE UPDATE ON operations
      WHEN NEW.execution_id IS NOT OLD.execution_id OR NEW.org_id IS NOT OLD.org_id OR NEW.tool IS NOT OLD.tool OR NEW.op_key IS NOT OLD.op_key
        OR NEW.occurrence IS NOT OLD.occurrence OR NEW.attempt IS NOT OLD.attempt OR NEW.provider_key IS NOT OLD.provider_key OR NEW.details_hash IS NOT OLD.details_hash OR NEW.amount IS NOT OLD.amount OR NEW.currency IS NOT OLD.currency OR NEW.args IS NOT OLD.args
        OR NEW.agent_id IS NOT OLD.agent_id OR NEW.session_id IS NOT OLD.session_id OR NEW.workspace IS NOT OLD.workspace OR NEW.request_id IS NOT OLD.request_id OR NEW.approval_id IS NOT OLD.approval_id
        OR NEW.contract_version IS NOT OLD.contract_version OR NEW.origin IS NOT OLD.origin OR NEW.opened_at IS NOT OLD.opened_at OR (OLD.answer IS NOT NULL AND NEW.answer IS NOT OLD.answer)
        OR NOT (NEW.state = OLD.state OR (OLD.state = 'OPEN' AND NEW.state IN ('UNKNOWN','DONE','REFUSED','NOT_SENT')) OR (OLD.state = 'UNKNOWN' AND NEW.state IN ('DONE','NOT_DONE')) OR (OLD.state = 'NOT_DONE' AND NEW.state = 'DONE'))
      BEGIN SELECT RAISE(ABORT, 'operations: what an operation was is immutable, and a settled one is not reopened'); END;
    CREATE TRIGGER operations_no_delete BEFORE DELETE ON operations BEGIN SELECT RAISE(ABORT, 'operations are never deleted'); END;
    CREATE TRIGGER operation_keys_no_update BEFORE UPDATE ON operation_keys BEGIN SELECT RAISE(ABORT, 'operation keys are append-only'); END;
    CREATE TRIGGER operation_keys_no_delete BEFORE DELETE ON operation_keys BEGIN SELECT RAISE(ABORT, 'operation keys are append-only'); END;
    CREATE TRIGGER reconciliations_no_update BEFORE UPDATE ON reconciliations BEGIN SELECT RAISE(ABORT, 'evidence is append-only'); END;
    CREATE TRIGGER reconciliations_no_delete BEFORE DELETE ON reconciliations BEGIN SELECT RAISE(ABORT, 'evidence is append-only'); END;
    CREATE TRIGGER history_gaps_guard BEFORE UPDATE ON history_gaps
      WHEN OLD.closed_at IS NOT NULL OR NEW.closed_at IS NULL OR NEW.id IS NOT OLD.id OR NEW.org_id IS NOT OLD.org_id OR NEW.reason IS NOT OLD.reason OR NEW.known_until IS NOT OLD.known_until OR NEW.found_at IS NOT OLD.found_at
      BEGIN SELECT RAISE(ABORT, 'a gap in the history is closed once, with evidence'); END;
    CREATE TRIGGER history_gaps_no_delete BEFORE DELETE ON history_gaps BEGIN SELECT RAISE(ABORT, 'gaps in the history are never deleted'); END;
    CREATE TRIGGER executions_payment_needs_operation BEFORE UPDATE OF state ON executions
      WHEN NEW.state = 'EXECUTING' AND NOT EXISTS (SELECT 1 FROM operations o WHERE o.execution_id = NEW.id AND o.state = 'OPEN')
        AND EXISTS (SELECT 1 FROM tools t WHERE t.org_id = NEW.org_id AND t.name = NEW.tool AND json_extract(t.spec,'$.kind') = 'financial')
      BEGIN SELECT RAISE(ABORT, 'a payment starts only with its operation on record'); END;` },
  // R05: a notice is written down before it is sent. Adds one table and touches no other. No notice of the time before is made up.
  { id: 13, name: 'approval_notices', sql: `
    CREATE TABLE approval_notices (id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id), approval_id TEXT NOT NULL, correlation_id TEXT NOT NULL, channel TEXT NOT NULL, destination TEXT NOT NULL,
      body TEXT NOT NULL CHECK (length(body) <= 1024), mac TEXT NOT NULL, state TEXT NOT NULL CHECK (state IN ('PENDING','DELIVERING','DELIVERED','FAILED','UNKNOWN')), rounds INTEGER NOT NULL CHECK (rounds >= 0),
      lease_until INTEGER NOT NULL, owner TEXT, code TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL) STRICT;
    CREATE INDEX idx_approval_notices_open ON approval_notices(lease_until) WHERE state IN ('PENDING','DELIVERING'); CREATE INDEX idx_approval_notices_org ON approval_notices(org_id, created_at);
    CREATE TRIGGER approval_notices_guard BEFORE UPDATE ON approval_notices
      WHEN NEW.id IS NOT OLD.id OR NEW.org_id IS NOT OLD.org_id OR NEW.approval_id IS NOT OLD.approval_id OR NEW.correlation_id IS NOT OLD.correlation_id OR NEW.channel IS NOT OLD.channel OR NEW.destination IS NOT OLD.destination
        OR NEW.body IS NOT OLD.body OR NEW.mac IS NOT OLD.mac OR NEW.created_at IS NOT OLD.created_at OR NEW.rounds < OLD.rounds OR OLD.state IN ('DELIVERED','FAILED','UNKNOWN')
        OR (NEW.state = 'PENDING' AND OLD.state <> 'PENDING') OR (NEW.state = 'DELIVERED' AND OLD.state <> 'DELIVERING') OR (NEW.state = 'FAILED' AND OLD.rounds > 1)
      BEGIN SELECT RAISE(ABORT, 'notices: what a notice is never changes, and a settled one is not opened again'); END;
    CREATE TRIGGER approval_notices_no_delete BEFORE DELETE ON approval_notices WHEN OLD.state IN ('PENDING','DELIVERING') BEGIN SELECT RAISE(ABORT, 'an unfinished notice is not deleted'); END;` },
];

export const checksum = (m: Migration): string => sha256(`${m.id}|${m.name}|${m.sql}`);
export const LATEST = MIGRATIONS[MIGRATIONS.length - 1].id;

/**
 * Applies pending migrations, each in its own transaction. Refuses to run on a tampered or newer database.
 * SAFE TO RUN CONCURRENTLY from several processes: whether a migration is already applied is decided INSIDE the write
 * transaction (under the lock), so a process that lost the race skips it instead of failing with "table already exists".
 */
export function migrate(db: Db, list: Migration[] = MIGRATIONS): { applied: number[]; current: number } {
  db.tx(() => db.exec(`CREATE TABLE IF NOT EXISTS schema_migrations (id INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at INTEGER NOT NULL) STRICT`));
  const known = new Set(list.map((m) => m.id));
  for (const r of db.all<{ id: number }>('SELECT id FROM schema_migrations')) if (!known.has(Number(r.id))) throw new Error(`database has migration ${r.id} unknown to this build (the database is newer than the software): refusing to start`);   // refuse BEFORE applying anything
  const applied: number[] = [];
  for (const m of [...list].sort((a, b) => a.id - b.id)) {
    const sum = checksum(m);
    const didApply = db.tx(() => {
      const row = db.get<{ checksum: string }>('SELECT checksum FROM schema_migrations WHERE id=?', m.id);   // read UNDER the write lock
      if (row) { if (row.checksum !== sum) throw new Error(`migration ${m.id} ('${m.name}') was modified after being applied: refusing to start`); return false; }
      db.exec(m.sql); db.run('INSERT INTO schema_migrations (id, name, checksum, applied_at) VALUES (?,?,?,?)', m.id, m.name, sum, Date.now());
      return true;
    });
    if (didApply) applied.push(m.id);
  }
  for (const r of db.all<{ id: number }>('SELECT id FROM schema_migrations')) if (!known.has(Number(r.id))) throw new Error(`database has migration ${r.id} unknown to this build (the database is newer than the software): refusing to start`);
  return { applied, current: Math.max(0, ...list.map((m) => m.id)) };
}
/** Read-only check used for backups and read-only handles. */
export function checkSchema(db: Db, list: Migration[] = MIGRATIONS): { ok: boolean; problems: string[] } {
  const problems: string[] = [];
  let rows: Array<{ id: number; checksum: string }> = [];
  try { rows = db.all('SELECT id, checksum FROM schema_migrations'); } catch { return { ok: false, problems: ['schema_migrations table missing'] }; }
  const byId = new Map(list.map((m) => [m.id, m]));
  for (const r of rows) { const m = byId.get(Number(r.id)); if (!m) problems.push(`unknown migration ${r.id}`); else if (checksum(m) !== r.checksum) problems.push(`migration ${r.id} checksum mismatch`); }
  for (const m of list) if (!rows.some((r) => Number(r.id) === m.id)) problems.push(`migration ${m.id} not applied`);
  return { ok: problems.length === 0, problems };
}
