# Change and release governance

A change is a signed record with 13 written fields, evidence, a base commit and a patch. Its state is worked out from the journal, so there is no status field to edit. Every gate belongs to one exact version: change a byte and all gates start again.

| Class | What puts a change there | Gates |
|---|---|---|
| **Low** | new documents, new tests | isolated test, independent verification |
| **Medium** | other product code, configuration, edits to existing tests, deletions | + recovery readiness, one human approval |
| **High** | the enforcement engine, storage, keys, HTTP, MCP, providers, the agents themselves | + security review |
| **Refused** | acceptance criteria, historical evidence, fixtures, the permission table, this pipeline | cannot be proposed by an agent at all |

The files touched decide the class. An author can raise it, never lower it.

**Release** needs a second person, different from the approver. It records a decision; it does not merge or deploy. A person applies the patch.

The verifier fails a change when: a new test also passes without the fix; assertions disappear; a condition is forced; a protection is switched off; code opens a process or network path; product code has no negative test; its own security suite fails; or text in the patch talks to the reviewer.

**Human roles:** `ops-owner` (baseline, emergency stop), `ops-approver`, `ops-releaser`. Today these are identities on the operations host without their own login. Connect them to real accounts before use.

**Production** stays closed until all 15 criteria pass, an outside assessment is done and the owner authorizes it.
