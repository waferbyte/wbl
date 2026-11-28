import * as vscode from 'vscode';
import * as crypto from 'crypto';
import * as fs from 'fs';
import { authoringOwner, withAuthoringWrite } from './authoringOperations';

interface WirePosition { line: number; character: number }
interface WireRange { start: WirePosition; end: WirePosition }
export interface RadixPlan {
  schema: number; version: number; sha256: string;
  edits: { range: WireRange; before: string; after: string }[];
  issues: { range: WireRange; code: string; message: string }[];
}
const range = (r: WireRange) => new vscode.Range(r.start.line, r.start.character, r.end.line, r.end.character);
const digest = (s: string) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
const hasEntry = (s: string) => /0[xXbB]/.test(s);
const isWbl = (d: vscode.TextDocument) => d.languageId === 'wbl' && d.uri.scheme === 'file';
const visibleEditor = (d: vscode.TextDocument) => vscode.window.activeTextEditor?.document === d ? vscode.window.activeTextEditor : vscode.window.visibleTextEditors.find(e => e.document === d);

export class RadixInput implements vscode.Disposable {
  private readonly diagnostics = vscode.languages.createDiagnosticCollection('wbl-radix-input');
  private readonly timers = new Map<string, ReturnType<typeof setTimeout>>();
  private readonly suppressed = new Map<string, number>();
  private readonly applying = new Set<string>();
  private readonly interest = new Set<string>();
  private readonly pendingLines = new Map<string, Set<number>>();
  private readonly controlled = new Map<string, number>();
  private readonly cache = new Map<string, { version: number; text: string; promise: Promise<RadixPlan> }>();
  private readonly notifications = new Map<string, number>();
  constructor(private readonly output: vscode.OutputChannel, private readonly request: (d: vscode.TextDocument) => Promise<RadixPlan>) {}

  register(context: vscode.ExtensionContext): void {
    for (const d of vscode.workspace.textDocuments) this.noteOpen(d);
    context.subscriptions.push(this,
      vscode.workspace.onDidOpenTextDocument(d => this.noteOpen(d)),
      vscode.commands.registerCommand('waferbyte.normalizeRadixInputs', () => this.command(false)),
      vscode.commands.registerCommand('waferbyte.saveCanonicalWbl', () => this.command(true)),
      vscode.commands.registerCommand('waferbyte.saveAllCanonicalWbl', () => this.saveAll()),
      vscode.workspace.onDidChangeTextDocument(e => {
        const d = e.document; if (!isWbl(d)) return;
        const key = d.uri.toString(); this.cache.delete(key); this.diagnostics.delete(d.uri);
        if (e.reason === vscode.TextDocumentChangeReason.Undo || e.reason === vscode.TextDocumentChangeReason.Redo) {
          this.suppressed.set(key, d.version); this.cancel(key); return;
        }
        if (!e.contentChanges.length || this.applying.has(key)) return;
        this.suppressed.delete(key);
        // Cheap local scheduling probe, not a lexer. Only WBLLS may authorize an edit.
        const lines = this.pendingLines.get(key) ?? new Set<number>();
        for (const c of e.contentChanges) {
          const end = Math.min(d.lineCount - 1, c.range.start.line + c.text.split('\n').length - 1);
          for (let line = Math.min(c.range.start.line, d.lineCount - 1); line <= end; line++) {
            if (hasEntry(d.lineAt(line).text)) lines.add(line); else lines.delete(line);
          }
        }
        this.pendingLines.set(key, lines);
        if (lines.size) { this.interest.add(key); this.schedule(d); }
      }),
      vscode.window.onDidChangeTextEditorSelection(e => {
        if (isWbl(e.textEditor.document)) this.schedule(e.textEditor.document);
      }),
      vscode.workspace.onWillSaveTextDocument(e => {
        if (isWbl(e.document)) e.waitUntil(this.saveEdits(e.document));
      }),
      vscode.workspace.onDidSaveTextDocument(d => { if (isWbl(d)) void this.verifySaved(d); }),
      vscode.workspace.onDidCloseTextDocument(d => {
        const key = d.uri.toString(); this.cancel(key); this.cache.delete(key); this.suppressed.delete(key); this.notifications.delete(key); this.interest.delete(key); this.pendingLines.delete(key); this.controlled.delete(key); this.diagnostics.delete(d.uri);
      })
    );
  }
  dispose(): void { for (const t of this.timers.values()) clearTimeout(t); this.timers.clear(); this.cache.clear(); this.diagnostics.dispose(); }
  private cancel(key: string): void { const timer = this.timers.get(key); if (timer) clearTimeout(timer); this.timers.delete(key); }
  private schedule(d: vscode.TextDocument): void {
    const key = d.uri.toString();
    if (this.applying.has(key) || this.suppressed.get(key) === d.version || !vscode.workspace.isTrusted) return;
    this.cancel(key);
    // Selection-only events without radix text must not scan/analyze the file.
    if (!this.interest.has(key)) return;
    this.timers.set(key, setTimeout(() => {
      this.timers.delete(key);
      if (!this.hasDepartedEntry(d)) return;
      void this.convert(d, false).catch(error => this.output.appendLine(`[radix] ${String(error)}`));
    }, 90));
  }
  private noteOpen(d: vscode.TextDocument): void {
    if (!isWbl(d)) return;
    const lines = new Set<number>();
    for (let line = 0; line < d.lineCount; line++) if (hasEntry(d.lineAt(line).text)) lines.add(line);
    if (lines.size) { this.interest.add(d.uri.toString()); this.pendingLines.set(d.uri.toString(), lines); }
  }
  private hasDepartedEntry(d: vscode.TextDocument): boolean {
    const editor = visibleEditor(d);
    if (!editor) return false;
    for (const line of this.pendingLines.get(d.uri.toString()) ?? []) {
      if (line >= d.lineCount) continue;
      const text = d.lineAt(line).text;
      // Scheduling only. This cannot authorize conversion; the authenticated
      // frontend decides comment/string/import ownership and expression grammar.
      for (const m of text.matchAll(/(?:^|[^A-Za-z0-9_])0[xXbB][A-Za-z0-9_]*/g)) {
        const start = m.index! + (m[0][0] === '0' ? 0 : 1), end = m.index! + m[0].length;
        if (!editor.selections.some(s => s.active.line === line && s.active.character >= start && s.active.character <= end)) return true;
      }
    }
    return false;
  }
  private writable(d: vscode.TextDocument): void {
    if (!vscode.workspace.isTrusted || !isWbl(d) || d.isClosed) throw new Error('Radix authoring requires an open trusted file-backed WBL document.');
    if ((fs.statSync(d.uri.fsPath).mode & 0o222) === 0) throw new Error('Read-only source was not converted or saved.');
  }
  private async plan(d: vscode.TextDocument): Promise<RadixPlan> {
    this.writable(d);
    const key = d.uri.toString(), version = d.version, text = d.getText();
    const old = this.cache.get(key);
    let promise: Promise<RadixPlan>;
    if (old?.version === version && old.text === text) promise = old.promise;
    else {
      promise = this.request(d); this.cache.set(key, { version, text, promise });
      void promise.catch(() => { if (this.cache.get(key)?.promise === promise) this.cache.delete(key); });
    }
    const p = await promise;
    this.writable(d);
    if (p.schema !== 1 || p.version !== version || p.sha256 !== digest(text) || d.version !== version || d.getText() !== text) throw new Error('E-RADIX-STALE: source changed; no stale edits were applied.');
    // Validate the trusted response's edit payload against this exact snapshot.
    let last = -1;
    for (const e of p.edits) {
      const r = range(e.range), start = d.offsetAt(r.start), end = d.offsetAt(r.end);
      if (start < last || end <= start || d.getText(r) !== e.before || !/^(0[xX][0-9a-fA-F]+|0[bB][01]+)$/.test(e.before) || !/^(0|[1-9][0-9]*)$/.test(e.after)) throw new Error('Invalid radix edit payload; source was not modified.');
      last = end;
    }
    if (!p.edits.length && !p.issues.length) this.interest.delete(key);
    this.diagnostics.set(d.uri, p.issues.map(i => {
      const diag = new vscode.Diagnostic(range(i.range), i.message, vscode.DiagnosticSeverity.Error); diag.code = i.code; diag.source = 'WBL radix input'; return diag;
    }));
    return p;
  }
  private completed(d: vscode.TextDocument, e: RadixPlan['edits'][number]): boolean {
    const editor = visibleEditor(d);
    if (!editor) return false;
    const r = range(e.range);
    // A caret at token end still belongs to the token. Departure/delimiter or
    // an explicit conversion/save completes it; an EOF prefix is never guessed.
    return !editor.selections.some(s => r.contains(s.active));
  }
  private async convert(d: vscode.TextDocument, explicit: boolean): Promise<RadixPlan> {
    if (authoringOwner()) throw new Error(`Source authoring busy (${authoringOwner()}); conversion deferred.`);
    return withAuthoringWrite('radix conversion', async () => {
      const p = await this.plan(d);
      if (explicit && p.issues.length) throw new Error(p.issues.map(i => `${i.code}: ${i.message}`).join('\n'));
      const edits = p.edits.filter(e => explicit || this.completed(d, e));
      if (!edits.length) return p;
      const key = d.uri.toString(); this.applying.add(key);
      try {
        const editor = visibleEditor(d);
        if (editor) {
          const ok = await editor.edit(builder => { for (const e of edits) builder.replace(range(e.range), e.after); }, { undoStopBefore: true, undoStopAfter: true });
          if (!ok) throw new Error('Editor rejected the versioned radix conversion.');
        } else {
          // Closed/non-visible documents are handled only through will-save edits,
          // never an unversioned workspace edit that could overwrite newer text.
          throw new Error('Show the WBL document before explicit conversion.');
        }
      } finally { this.applying.delete(key); }
      return p;
    });
  }
  private async saveEdits(d: vscode.TextDocument): Promise<vscode.TextEdit[]> {
    if (this.controlled.get(d.uri.toString()) === d.version || !hasEntry(d.getText())) return [];
    try {
      if (authoringOwner()) throw new Error(`Source update is busy (${authoringOwner()}). Use WBL: Save Canonical Source after it finishes.`);
      const p = await this.plan(d);
      if (p.issues.length) throw new Error(p.issues.map(i => `${i.code}: ${i.message}`).join('\n'));
      if (authoringOwner()) throw new Error('Source update started during save planning; retry with Save Canonical Source.');
      return p.edits.map(e => vscode.TextEdit.replace(range(e.range), e.after));
    } catch (error) { this.warn(d, `Save participant did not normalize source: ${String(error)}. The editor API cannot cancel this save. Use WBL: Save Canonical Source for refusal before persistence.`); return []; }
  }
  private async verifySaved(d: vscode.TextDocument): Promise<void> {
    if (!hasEntry(d.getText())) return;
    try { const p = await this.plan(d); if (p.edits.length || p.issues.length) this.warn(d, 'Saved source still has unconverted or invalid radix input. It is not canonical WBL; compiler verification remains strict. Use WBL: Save Canonical Source.'); }
    catch (error) { this.warn(d, `Canonical-save verification unavailable: ${String(error)}`); }
  }
  private warn(d: vscode.TextDocument, message: string): void {
    this.output.appendLine(`[radix] ${message}`);
    if (this.notifications.get(d.uri.toString()) !== d.version) { this.notifications.set(d.uri.toString(), d.version); void vscode.window.showWarningMessage(message); }
  }
  private async command(save: boolean): Promise<unknown> {
    const d = vscode.window.activeTextEditor?.document;
    try {
      if (!d) throw new Error('Open a WBL source document.');
      this.cancel(d.uri.toString());
      await this.convert(d, true);
      if (save) {
        await withAuthoringWrite('canonical save', async () => {
          const p = await this.plan(d); if (p.edits.length || p.issues.length) throw new Error('Canonical save refused: input changed during normalization.');
          const savedVersion = d.version, savedText = d.getText();
          this.controlled.set(d.uri.toString(), savedVersion);
          try { if (!await d.save()) throw new Error('Editor did not save the canonical source.'); } finally { this.controlled.delete(d.uri.toString()); }
          if (d.isDirty || d.version !== savedVersion || d.getText() !== savedText) throw new Error('Source changed while saving; no canonical persistence claim is made.');
        });
      }
      return { status: save ? 'CANONICAL_SAVED' : 'NORMALIZED', version: d.version };
    } catch (error) { const message = String(error); this.output.appendLine(`[radix] ${message}`); void vscode.window.showErrorMessage(message); return { status: 'REJECTED', message }; }
  }
  private async saveAll(): Promise<unknown> {
    // Preflight every WBL buffer before beginning. Each individual save is
    // controlled, but no multi-file atomicity is claimed by the editor API.
    try {
      const docs = vscode.workspace.textDocuments.filter(d => isWbl(d) && d.isDirty);
      for (const d of docs) { const p = await this.plan(d); if (p.issues.length) throw new Error(`Canonical Save All refused: ${d.fileName}`); }
      for (const d of docs) { await vscode.window.showTextDocument(d, { preview: false, preserveFocus: false }); const r = await this.command(true) as { status: string }; if (r.status !== 'CANONICAL_SAVED') return r; }
      return { status: 'CANONICAL_SAVED_ALL', files: docs.length };
    } catch (error) { const message = String(error); void vscode.window.showErrorMessage(message); return { status: 'REJECTED', message }; }
  }
}
