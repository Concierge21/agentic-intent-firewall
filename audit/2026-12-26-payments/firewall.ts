/** The firewall of the execution-boundary audit, whose owner now also says what identifies a payment. Without that, the lab's payment tool would pay nothing at all. */
import { Firewall as Before } from '../2026-12-23-execution-boundary/firewall.ts';
export * from '../2026-12-23-execution-boundary/firewall.ts';
export class Firewall extends Before {
  registerTool(...a: Parameters<Before['registerTool']>) {
    const [user, org, t, o] = a; return super.registerTool(user, org, t.name === 'issue_refund' && !process.env.AIF_LAB_NO_CONTRACT ? { ...t, operation: { identity: ['customer_id'], reference: 'none', currency: 'EUR' } } : t, o);
  }
}
