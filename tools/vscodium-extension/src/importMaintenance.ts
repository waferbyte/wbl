import { withAuthoringWrite } from './authoringOperations';
import * as vscode from 'vscode';
import * as path from 'path';
import * as fs from 'fs';
import * as os from 'os';
import * as crypto from 'crypto';
import { ChildProcess } from 'child_process';
import { DiscoveredCompiler, runProcess } from './toolchain';
import { validateWorkspaceCompatibility } from './workspaceCompatibility';
import { externalAcceptanceArguments, importPlanPreview, ImportPlan, parseImportPlan, sameImportProposal } from './importMaintenanceModel';

// Replaced only after reproducible authenticated component qualification.
export const importMaintenanceSHA256 = '8ac4d0a3d4469f671b4cf5ff65ccb0d9596a582fd299078b240c861ffe3111f7';

interface Review {
  plan: ImportPlan;
  tool: string;
  compiler: string;
  selection: string;
  versions: Map<string, number>;
}

export class ImportMaintenanceCommands implements vscode.Disposable {
  private current: Review | undefined;
  private busy = false;
  private readonly children = new Set<ChildProcess>();
  private readonly previews = new Map<string, string>();
  constructor(private readonly output: vscode.OutputChannel,
    private readonly manifest: () => string | undefined,
    private readonly compiler: () => Promise<DiscoveredCompiler | undefined>) {}

  register(context: vscode.ExtensionContext): void {
    context.subscriptions.push(this,
      vscode.workspace.registerTextDocumentContentProvider('wbl-import-plan', { provideTextDocumentContent: uri => this.previews.get(uri.toString()) ?? 'Review expired. Run WBL: Review Import Hash Changes again.' }),
      vscode.commands.registerCommand('waferbyte.reviewImportHashes', () => this.action(() => this.review())),
      vscode.commands.registerCommand('waferbyte.acceptExternalImportHashes', () => this.action(() => this.acceptExternal())),
      vscode.commands.registerCommand('waferbyte.applyReviewedImportHashes', () => this.action(() => withAuthoringWrite('import hash apply', () => this.apply()))),
      vscode.commands.registerCommand('waferbyte.recoverImportHashes', () => this.action(() => withAuthoringWrite('import hash recovery', () => this.recover()))),
      vscode.languages.registerCodeActionsProvider('wbl', { provideCodeActions: (_doc, _range, context) => {
        if (!context.diagnostics.some(d => String(typeof d.code === 'object' ? d.code.value : d.code) === 'E-IMPORT-HASH')) return [];
        const action = new vscode.CodeAction('Review exact import hash changes', vscode.CodeActionKind.QuickFix);
        action.command = { command: 'waferbyte.reviewImportHashes', title: action.title };
        return [action];
      } }, { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }));
  }
  dispose(): void { for (const child of this.children) child.kill(); this.children.clear(); this.current = undefined; this.previews.clear(); }

  private async action(run: () => Promise<unknown>): Promise<unknown> {
    if (this.busy) { void vscode.window.showWarningMessage('An import review/update is already running in this window.'); return { status: 'BUSY' }; }
    if (!vscode.workspace.isTrusted) { void vscode.window.showWarningMessage('Trust your own workspace before running import maintenance.'); return { status: 'UNTRUSTED' }; }
    this.busy = true;
    try { return await run(); }
    catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      this.output.appendLine(`[Import maintenance] ${message}`); this.output.show(true);
      void vscode.window.showErrorMessage(message);
      return { status: 'REJECTED', message };
    } finally { this.busy = false; }
  }
  private selection(): string {
    const c = vscode.workspace.getConfiguration('waferbyte');
    return JSON.stringify([c.get<string>('sdkRoot') ?? '', c.get<string>('compilerPath') ?? '']);
  }
  private paths(plan?: ImportPlan): Set<string> { return new Set([...(plan?.sources.map(s => path.resolve(s.path)) ?? []), ...(plan ? [path.resolve(plan.project)] : [])]); }
  private relevant(doc: vscode.TextDocument, directory: string, selected: Set<string>): boolean {
    if (doc.uri.scheme !== 'file') return false;
    const p = path.resolve(doc.fileName);
    return selected.has(p) || ((p === directory || p.startsWith(directory + path.sep)) && (p.endsWith('.wbl') || path.basename(p) === 'wbl.json'));
  }
  private matchesSnapshot(doc: vscode.TextDocument, expected: string): boolean {
    try {
    const raw = fs.readFileSync(doc.fileName);
    if (crypto.createHash('sha256').update(raw).digest('hex') !== expected) return false;
    const text = raw.toString('utf8');
    // The editor omits an encoding BOM from its text model. Hashing above still
    // covers every raw byte; this comparison never rewrites or normalizes source.
    return doc.getText() === (text.startsWith('\uFEFF') ? text.slice(1) : text);
    } catch { return false; }
  }
  private async awaitCommittedReload(plan: ImportPlan): Promise<void> {
    const expected = new Map(plan.changes.map(c => [path.resolve(c.path), c.afterSHA256]));
    const deadline = Date.now() + 5000;
    for (;;) {
      let pending = false;
      for (const doc of vscode.workspace.textDocuments) {
        if (doc.uri.scheme !== 'file') continue;
        const hash = expected.get(path.resolve(doc.fileName));
        if (!hash) continue;
        if (doc.isDirty) throw new Error('Disk transaction APPLIED_AND_VERIFIED; an editor buffer changed and was preserved. Review its contents deliberately before saving.');
        if (!this.matchesSnapshot(doc, hash)) pending = true;
      }
      if (!pending) return;
      if (Date.now() >= deadline) throw new Error('Disk transaction APPLIED_AND_VERIFIED; a clean editor buffer has not reloaded the committed bytes. Reopen that file deliberately, then restart the language server. No buffer was replaced or saved automatically.');
      await new Promise(resolve => setTimeout(resolve, 50));
    }
  }
  private guard(directory: string, plan?: ImportPlan, versions?: Map<string, number>): Map<string, number> {
    const selected = this.paths(plan); const result = new Map<string, number>();
    for (const d of vscode.workspace.textDocuments) {
      if (!this.relevant(d, directory, selected)) continue;
      if (d.isDirty || d.isUntitled) throw new Error(`Save or discard your changes deliberately before import maintenance: ${d.fileName}. Nothing was saved automatically.`);
      const before = versions?.get(path.resolve(d.fileName));
      if (before !== undefined && before !== d.version) throw new Error(`Source version changed after review: ${d.fileName}. Review a fresh plan; nothing was overwritten.`);
      const expected = plan?.sources.find(s => path.resolve(s.path) === path.resolve(d.fileName))?.sha256 ??
        (plan && path.resolve(plan.project) === path.resolve(d.fileName) ? plan.manifestSHA256 : undefined);
      if (expected && !this.matchesSnapshot(d, expected)) throw new Error(`E-IMPORT-STALE-PLAN: editor/disk snapshot differs from the reviewed source: ${d.fileName}. Reload or review deliberately; nothing was overwritten.`);
      result.set(path.resolve(d.fileName), d.version);
    }
    return result;
  }
  private async resolve(): Promise<{ tool: string; compiler: string }> {
    const config = vscode.workspace.getConfiguration('waferbyte');
    const root = config.get<string>('sdkRoot');
    const explicit = config.get<string>('compilerPath');
    if (!root?.trim() && (!explicit?.trim() || !path.isAbsolute(explicit))) throw new Error('Set an authenticated SDK root or absolute compilerPath before source-writing import commands; no PATH fallback.');
    const compiler = await this.compiler();
    if (!compiler || !path.isAbsolute(compiler.candidate.executable)) throw new Error('Select an authenticated SDK root or absolute compilerPath for source-writing import commands; no PATH fallback.');
    await validateWorkspaceCompatibility(compiler, undefined, root);
    const c = fs.realpathSync(compiler.candidate.executable); const tool = path.join(path.dirname(c), 'wbl-imports');
    if (crypto.createHash('sha256').update(fs.readFileSync(tool)).digest('hex') !== importMaintenanceSHA256) throw new Error('wbl-imports binary does not match this authenticated SDK component tuple. No fallback tool was selected.');
    if (root) {
      const sdk = fs.realpathSync(root); const m = JSON.parse(fs.readFileSync(path.join(sdk, 'SDK_MANIFEST.json'), 'utf8'));
      const component = m.components?.importMaintenance;
      if (component?.path !== 'bin/wbl-imports' || component.version !== '1.0.2' || component.sha256 !== importMaintenanceSHA256 || fs.realpathSync(tool) !== fs.realpathSync(path.join(sdk, component.path))) throw new Error('SDK import-maintenance metadata/path mismatch.');
    }
    const version = await this.invoke(tool, ['--version']);
    if (version.code !== 0 || version.stdout.trim() !== 'wbl-imports 1.0.2\nWaferbyte Language 1.2\nTooling API 1') throw new Error('Unsupported import-maintenance version.');
    return { tool, compiler: c };
  }
  private async invoke(tool: string, args: string[], cwd?: string) {
    return runProcess(tool, args, cwd, child => { this.children.add(child); child.on('close', () => this.children.delete(child)); });
  }
  private async propose(tool: string, manifest: string, acceptance: string[] = []): Promise<ImportPlan> {
    const r = await this.invoke(tool, ['plan', '--project', manifest, '--json', ...acceptance], path.dirname(manifest));
    let report;
    try { report = JSON.parse(r.stdout); } catch { throw new Error(`Import planning failed: ${r.stderr || r.stdout}`); }
    if (r.code !== 0 && report.status !== 'EXTERNAL_REVIEW_REQUIRED') throw new Error(`${report.diagnostic?.code ?? 'Import planning failed'}: ${report.diagnostic?.message ?? r.stderr}`);
    return parseImportPlan(report.plan);
  }
  private async show(plan: ImportPlan): Promise<void> {
    const uri = vscode.Uri.parse(`wbl-import-plan:review-${plan.id}`); this.previews.set(uri.toString(), importPlanPreview(plan));
    while (this.previews.size > 4) this.previews.delete(this.previews.keys().next().value as string);
    const doc = await vscode.workspace.openTextDocument(uri); await vscode.window.showTextDocument(doc, { preview: false });
    this.output.appendLine(`[Import review] ${plan.id}: ${plan.changes.length} files, external blocked=${plan.blocked}`);
  }
  private async review(): Promise<unknown> {
    this.current = undefined; // A failed fresh review cannot authorize an older project.
    const manifest = this.manifest(); if (!manifest) throw new Error('Open a saved project with wbl.json before reviewing import hashes.');
    this.guard(path.dirname(manifest)); const selected = await this.resolve();
    const plan = await this.propose(selected.tool, manifest); const versions = this.guard(plan.directory, plan);
    this.current = { plan, ...selected, selection: this.selection(), versions }; await this.show(plan);
    return { status: plan.blocked ? 'EXTERNAL_REVIEW_REQUIRED' : 'PLAN_READY', id: plan.id, changes: plan.changes.length };
  }
  private reviewed(): Review {
    if (!this.current) throw new Error('Run WBL: Review Import Hash Changes before accepting or applying a plan.');
    if (this.current.selection !== this.selection()) throw new Error('SDK/compiler selection changed after review. Review a fresh plan.');
    this.guard(this.current.plan.directory, this.current.plan, this.current.versions);
    return this.current;
  }
  private async acceptExternal(): Promise<unknown> {
    const review = this.reviewed();
    if (!review.plan.blocked) return { status: 'NO_UNACCEPTED_EXTERNAL_CHANGES' };
    const details = [...new Map(review.plan.externalReviews.map(r => [r.target, r.actual])).entries()].map(([p, h]) => `${p}\nSHA-256 ${h}`).join('\n\n');
    const accepted = await vscode.window.showWarningMessage(`Accept exactly these reviewed external bytes for plan ${review.plan.id}?\n\n${details}\n\nOnly project-owned pins may change. External provider source is never rewritten.`, { modal: true }, 'Accept displayed external hashes');
    if (accepted !== 'Accept displayed external hashes') return { status: 'CANCELLED' };
    this.reviewed(); const selected = await this.resolve(); if (selected.tool !== review.tool || selected.compiler !== review.compiler) throw new Error('Tool selection changed after review.');
    const plan = await this.propose(review.tool, review.plan.project, externalAcceptanceArguments(review.plan));
    if (!sameImportProposal(review.plan, plan) || plan.blocked) throw new Error('Source graph changed while external hashes were reviewed. Review again; nothing was changed.');
    this.current = { ...review, plan }; await this.show(plan);
    return { status: 'EXTERNAL_HASHES_ACCEPTED', id: plan.id, changes: plan.changes.length };
  }
  private async apply(): Promise<unknown> {
    const review = this.reviewed(); if (review.plan.blocked) throw new Error('Changed external hashes are not accepted. Use WBL: Accept Reviewed External Import Hashes, review its exact targets/digests, then apply.');
    const selected = await this.resolve(); if (selected.tool !== review.tool || selected.compiler !== review.compiler) throw new Error('Tool selection changed after review.');
    this.reviewed(); const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'wbl-import-review-')); const file = path.join(temp, 'plan.json');
    let editorConflict = false;
    const selectedPaths = this.paths(review.plan);
    const updates = new Map(review.plan.changes.map(c => [path.resolve(c.path), c.afterSHA256]));
    const observer = vscode.workspace.onDidChangeTextDocument(event => {
      const d = event.document;
      if (!this.relevant(d, review.plan.directory, selectedPaths)) return;
      const expected = updates.get(path.resolve(d.fileName));
      // A clean disk reload of our own hash-only update is expected. A user
      // edit is never saved/discarded by this command and cancels active work.
      if (!d.isDirty && expected && this.matchesSnapshot(d, expected)) return;
      editorConflict = true;
      for (const child of this.children) child.kill();
    });
    try {
      fs.writeFileSync(file, JSON.stringify(review.plan), { mode: 0o600, flag: 'wx' });
      const r = await this.invoke(review.tool, ['apply', '--project', review.plan.project, '--plan', file, '--expect-plan', review.plan.id, '--json', ...externalAcceptanceArguments(review.plan)], review.plan.directory);
      let report; try { report = JSON.parse(r.stdout); } catch { throw new Error(`Import apply failed: ${r.stderr || r.stdout}`); }
      if (r.code !== 0) throw new Error(`${report.diagnostic?.code ?? 'Import update failed'}: ${report.diagnostic?.message ?? r.stderr}. Inspect the reported project transaction and run explicit recovery when required.`);
      if (editorConflict) { this.current = undefined; throw new Error(`An editor buffer changed during import maintenance. Its changes were preserved. Disk transaction status: ${report.result.status}. Review again before saving or updating hashes.`); }
      this.current = undefined; await this.awaitCommittedReload(review.plan);
      await vscode.commands.executeCommand('waferbyte.restartLanguageServer');
      this.output.appendLine(`[Import apply] ${report.result.status}: ${report.result.changedFiles} files; strict post-commit verification passed.`);
      void vscode.window.showInformationMessage(`Import hashes synchronized and verified: ${report.result.changedFiles} files.`);
      return report.result;
    } finally { observer.dispose(); fs.rmSync(temp, { recursive: true, force: true }); }
  }
  private async recover(): Promise<unknown> {
    const preview = vscode.window.activeTextEditor?.document.uri.scheme === 'wbl-import-plan';
    const manifest = (preview ? this.current?.plan.project : undefined) ?? this.manifest() ?? this.current?.plan.project; if (!manifest) throw new Error('Open the project whose import transaction needs recovery.');
    this.guard(path.dirname(manifest)); const selected = await this.resolve();
    const choice = await vscode.window.showWarningMessage(`Recover import update for ${manifest}? Interrupted uncommitted changes are rolled back; a verified committed update only finishes cleanup. Independent edits are preserved and may require manual reconciliation.`, { modal: true }, 'Recover import update');
    if (choice !== 'Recover import update') return { status: 'CANCELLED' };
    this.guard(path.dirname(manifest)); const r = await this.invoke(selected.tool, ['recover', '--project', manifest, '--json'], path.dirname(manifest));
    const report = JSON.parse(r.stdout); if (r.code !== 0) throw new Error(`${report.diagnostic?.code}: ${report.diagnostic?.message}`);
    this.current = undefined; await vscode.commands.executeCommand('waferbyte.restartLanguageServer');
    this.output.appendLine(`[Import recovery] ${report.result.status}`); return report.result;
  }
}
