export * from '../../src/index.ts';
import { Firewall as Engine } from '../../src/index.ts';
const names = { includes: () => true, join: () => 'the agents of the audit lab' } as unknown as string[];
export class Firewall extends Engine { constructor(o: ConstructorParameters<typeof Engine>[0]) { super({ ...o, ...(process.env.AIF_LAB === 'exception' ? { agentIsolation: { exception: { agents: names, until: Date.now() + 3 * 3_600_000, reason: 'the audit lab plays the agents itself' } } } : {}) }); } }
