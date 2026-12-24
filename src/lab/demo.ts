/** The attack lab in the terminal: node src/lab/demo.ts. The real engine, simulated outside systems, no network, no keys, nothing written to disk. Exit code 1 if anything is not as expected. */
import { runLab } from './scenarios.ts';
process.stdout.on('error', () => process.exit());      // the reader closed early
const results = await runLab(); const out = (s = '') => process.stdout.write(s + '\n');
for (const r of results) {
  out(`\n${r.passed ? 'PASS' : 'FAIL'}  ${r.title}`); out(`      Attack:   ${r.attack}`); out(`      Control:  ${r.control}`);
  for (const s of r.steps) if (s.status) out(`      ${s.actor.padEnd(9)} ${s.action.padEnd(28)} ${s.status}${s.codes?.length ? `  [${[...new Set(s.codes)].join(', ')}]` : ''}`);
  out(`      Effects that reached the outside system: ${r.downstream.observed} (expected ${r.downstream.expected}); audit chain ${r.audit.ok ? 'valid' : 'INVALID'}, ${r.audit.entries} entries`);
}
const ok = results.filter((r) => r.passed).length; out(`\n${ok} of ${results.length} scenarios as expected. Outside systems are simulated.`); process.exitCode = ok === results.length ? 0 : 1;
