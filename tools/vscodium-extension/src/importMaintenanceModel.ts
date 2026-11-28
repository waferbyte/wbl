// Presentation of compiler-produced plans only. WBL parsing, resolution,
// ownership, propagation, verification and source writes remain in wbl-imports.
export interface ImportPlan {
  schema: string;
  id: string;
  project: string;
  directory: string;
  manifestSHA256: string;
  manifestIdentity: unknown;
  sources: Array<{ path: string; sha256: string; owned: boolean; identity: unknown }>;
  changes: Array<{ path: string; beforeSHA256: string; afterSHA256: string; replacements: Array<{ line: number; target: string; before: string; after: string; external: boolean }> }>;
  externalReviews: Array<{ importer: string; target: string; before: string; actual: string; accepted: boolean; line: number }>;
  acceptExternal: Record<string, string>;
  blocked: boolean;
  proposedImportsVerified: boolean;
}

export function parseImportPlan(value: unknown): ImportPlan {
  const p = value as ImportPlan;
  if (!p || p.schema !== 'wbl-import-plan-v1' || !/^[0-9a-f]{64}$/.test(p.id) ||
      !p.proposedImportsVerified || !Array.isArray(p.sources) || !Array.isArray(p.changes) ||
      !Array.isArray(p.externalReviews) || typeof p.project !== 'string' || typeof p.directory !== 'string') {
    throw new Error('Import tool returned an invalid or unverified proposal. No source was changed.');
  }
  return p;
}

export function sameImportProposal(a: ImportPlan, b: ImportPlan): boolean {
  const content = (p: ImportPlan) => ({ project: p.project, directory: p.directory, manifestSHA256: p.manifestSHA256,
    manifestIdentity: p.manifestIdentity, sources: p.sources, changes: p.changes });
  return JSON.stringify(content(a)) === JSON.stringify(content(b));
}

export function externalAcceptanceArguments(plan: ImportPlan): string[] {
  const targets = new Map<string, string>();
  for (const r of plan.externalReviews) {
    if (!/^[0-9a-f]{64}$/.test(r.actual) || (targets.has(r.target) && targets.get(r.target) !== r.actual)) {
      throw new Error('External review contains an ambiguous source identity.');
    }
    targets.set(r.target, r.actual);
  }
  return [...targets.entries()].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
    .flatMap(([target, digest]) => ['--accept-external', `${target}=${digest}`]);
}

export function importPlanPreview(p: ImportPlan): string {
  const lines = ['WBL exact import hash review', `Plan: ${p.id}`, `Project: ${p.project}`,
    `${p.changes.length} files; ${p.sources.length} selected source snapshots.`,
    'Only the displayed SHA-256 tokens may change. UTF-8 text, comments and line endings remain untouched.',
    'Use WBL: Apply Reviewed Import Hash Changes to explicitly commit this plan.',
    p.blocked ? 'BLOCKED: changed external hashes require WBL: Accept Reviewed External Import Hashes first.' : 'External review: no unaccepted changes.', ''];
  for (const c of p.changes) {
    lines.push(c.path, `  file SHA-256 ${c.beforeSHA256} -> ${c.afterSHA256}`);
    for (const r of c.replacements) lines.push(`  line ${r.line}: ${r.target}${r.external ? ' [external]' : ''}`, `    - ${r.before}`, `    + ${r.after}`);
  }
  for (const r of p.externalReviews) lines.push('', `EXTERNAL accepted=${r.accepted}: ${r.target}`, `  previous pin: ${r.before}`, `  reviewed actual: ${r.actual}`);
  return lines.join('\n') + '\n';
}
