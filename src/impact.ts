import type { Adapter } from './adapters.ts';
import type { ToolKind, ToolSpec } from './types.ts';

export interface ImpactMetadata { affectedCount?: number; connectedSystems?: string[]; reversible?: boolean; dataClassification?: string }
export interface ImpactReport {
  complete: boolean;
  known: { financialExposure?: number; affectedCount?: number; reversible?: boolean; dataSensitivity?: string; connectedSystems?: string[] };
  /** Where every known figure came from. Nothing here is estimated or invented. */
  provenance: Record<string, 'tool_args' | 'tool_catalog' | 'adapter_metadata'>;
  /** Figures an approver needs for this kind of action but that AIF could not establish. */
  missing: string[];
  notes: string[];
}
const REQUIRED: Record<ToolKind, string[]> = {
  read: [], network: [], write: ['affectedCount'], financial: ['financialExposure', 'reversible'],
  destructive: ['affectedCount', 'reversible'], export: ['affectedCount', 'dataSensitivity'], disclose: ['dataSensitivity'],
};

/** Pre-execution impact assessment using ONLY facts from the request, the tool catalog, or the adapter's real resource metadata. */
export async function assessImpact(spec: ToolSpec, args: Record<string, unknown>, amount: number | undefined, adapter?: Adapter): Promise<ImpactReport> {
  const known: ImpactReport['known'] = {}; const provenance: ImpactReport['provenance'] = {}; const notes: string[] = [];
  if (amount !== undefined) { known.financialExposure = amount; provenance.financialExposure = 'tool_args'; }
  if (spec.sensitivity) { known.dataSensitivity = spec.sensitivity; provenance.dataSensitivity = 'tool_catalog'; }
  if (spec.reversible !== undefined) { known.reversible = spec.reversible; provenance.reversible = 'tool_catalog'; }
  if (spec.countField) {
    const v = args[spec.countField];
    const n = Array.isArray(v) ? v.length : typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : undefined;
    if (n !== undefined) { known.affectedCount = n; provenance.affectedCount = 'tool_args'; }
  }
  known.connectedSystems = [spec.adapter]; provenance.connectedSystems = 'tool_catalog';

  if (adapter?.describeImpact) {
    try {
      let t: ReturnType<typeof setTimeout>;
      const timeout = new Promise<never>((_, rej) => { t = setTimeout(() => rej(new Error('timeout')), 2000); });
      const m = await Promise.race([adapter.describeImpact(spec.name, args), timeout]).finally(() => clearTimeout(t));
      if (m.affectedCount !== undefined && known.affectedCount === undefined) { known.affectedCount = m.affectedCount; provenance.affectedCount = 'adapter_metadata'; }
      if (m.reversible !== undefined && known.reversible === undefined) { known.reversible = m.reversible; provenance.reversible = 'adapter_metadata'; }
      if (m.dataClassification && known.dataSensitivity === undefined) { known.dataSensitivity = m.dataClassification; provenance.dataSensitivity = 'adapter_metadata'; }
      if (m.connectedSystems?.length) { known.connectedSystems = [...new Set([...(known.connectedSystems ?? []), ...m.connectedSystems])]; provenance.connectedSystems = 'adapter_metadata'; }
    } catch (e) { notes.push(`adapter impact lookup failed (${(e as Error).message}); no figures were substituted`); }
  } else if (REQUIRED[spec.kind].length) notes.push(`adapter '${spec.adapter}' exposes no resource metadata`);

  const missing = REQUIRED[spec.kind].filter((k) => (known as Record<string, unknown>)[k] === undefined);
  if (missing.length) notes.push('Impact estimate is INCOMPLETE: missing figures are unknown, not zero.');
  return { complete: missing.length === 0, known, provenance, missing, notes };
}
