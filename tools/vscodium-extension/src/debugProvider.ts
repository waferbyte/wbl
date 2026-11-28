import * as path from 'path';
import * as vscode from 'vscode';
import { validateWorkspaceCompatibility, validateDebuggerIdentity } from './workspaceCompatibility';
import { ChildProcess } from 'child_process';
import { isWblSourcePath } from './commandModel';
import { discoverCompiler, DiscoveredCompiler, runProcessCancellable, runProcess } from './toolchain';
import { discoverLanguageServer } from './languageServer';
import { findNearestProjectManifest, pathContains } from './project';
import { discoverOVMF, FirmwarePair } from './firmware';
import {
  attachConfiguration,
  defaultDebugName,
  dirtyDebugMessage,
  inferDebugTarget,
  isSystemTarget,
  launchConfiguration,
  readProjectManifest,
  resolveBuild,
  WblDebugConfiguration,
  WblTarget
} from './debugModel';
import {
  debuggerLaunchArgs,
  discoverDebugger,
  DiscoveredDebugger,
  probeExecutableVersion
} from './debuggerTool';

interface DebugSessionState {
  id: string;
  target: string;
  projectRoot?: string;
  program?: string;
  dirtyWarned: boolean;
}

export class WaferbyteDebugManager implements vscode.Disposable, vscode.DebugConfigurationProvider, vscode.DebugAdapterDescriptorFactory {
  private readonly children = new Set<ChildProcess>();
  private readonly sessions = new Map<string, DebugSessionState>();
  private readonly statusBar: vscode.StatusBarItem;

  constructor(private readonly output: vscode.OutputChannel) {
    this.statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 19);
  }

  register(context: vscode.ExtensionContext): void {
    context.subscriptions.push(
      vscode.debug.registerDebugConfigurationProvider('wbl', this),
      vscode.debug.registerDebugAdapterDescriptorFactory('wbl', this),
      vscode.commands.registerCommand('waferbyte.showDebuggerStatus', () => this.showDebuggerStatus()),
      vscode.commands.registerCommand('waferbyte.debugHosted', () => this.startFriendlyDebug('hosted')),
      vscode.commands.registerCommand('waferbyte.debugUefi', () => this.startFriendlyDebug('qemu-uefi')),
      vscode.commands.registerCommand('waferbyte.debugFreestanding', () => this.startFriendlyDebug('qemu-freestanding')),
      vscode.debug.onDidStartDebugSession(session => this.onDebugStarted(session)),
      vscode.debug.onDidTerminateDebugSession(session => this.onDebugTerminated(session)),
      vscode.workspace.onDidChangeTextDocument(event => this.onDocumentChanged(event.document)),
      vscode.workspace.onDidSaveTextDocument(document => this.onDocumentSaved(document)),
      this.statusBar
    );
  }

  async provideDebugConfigurations(folder: vscode.WorkspaceFolder | undefined): Promise<vscode.DebugConfiguration[]> {
    const project = await this.resolveProject(undefined, folder, false);
    const target = project ? inferDebugTarget(undefined, project.manifest) : 'hosted';
    return [
      { type: 'wbl', request: 'launch', name: defaultDebugName(target), target, buildBeforeDebug: true, stopOnEntry: false },
      { type: 'wbl', request: 'launch', name: defaultDebugName('hosted'), target: 'hosted', buildBeforeDebug: true },
      { type: 'wbl', request: 'launch', name: defaultDebugName('qemu-uefi'), target: 'qemu-uefi', buildBeforeDebug: true },
      { type: 'wbl', request: 'launch', name: defaultDebugName('qemu-freestanding'), target: 'qemu-freestanding', buildBeforeDebug: true }
    ];
  }

  async resolveDebugConfiguration(folder: vscode.WorkspaceFolder | undefined, config: vscode.DebugConfiguration, token?: vscode.CancellationToken): Promise<vscode.DebugConfiguration | undefined> {
    if (!vscode.workspace.isTrusted) {
      void vscode.window.showErrorMessage('Waferbyte debugging is disabled in untrusted workspaces.');
      return undefined;
    }

    const raw = config as WblDebugConfiguration;
    raw.type = 'wbl';
    raw.request = raw.request || 'launch';

    const debuggerTool = await this.resolveDebugger(true);
    if (!debuggerTool) {
      void vscode.window.showErrorMessage('The WBL1.2 policy requires the authenticated experimental wbldbg 0.4.0 with V1 debug ABIs.');
      return undefined;
    }
    raw.__wblDebuggerPath = debuggerTool.candidate.executable;

    try {
      validateDebuggerIdentity(debuggerTool, vscode.workspace.getConfiguration('waferbyte').get<string>('sdkRoot'));
    } catch (error) {
      void vscode.window.showErrorMessage(`Debugger pairing failed: ${error instanceof Error ? error.message : String(error)}`);
      return undefined;
    }

    if (raw.request === 'attach') {
      return this.resolveAttachConfiguration(raw);
    }

    const project = await this.resolveProject(raw, folder, true);
    if (!project) {
      void vscode.window.showErrorMessage('No Waferbyte project found. Open a WBL project or set project in launch.json.');
      return undefined;
    }
    const build = resolveBuild(project, raw);
    const resolved = launchConfiguration(project, raw, build);
    resolved.__wblDebuggerPath = debuggerTool.candidate.executable;
    (resolved as any).__wblProjectRoot = project.projectRoot;

    if (this.hasDirtyWblDocuments(project.projectRoot)) {
      void vscode.window.showWarningMessage(dirtyDebugMessage);
      return undefined;
    }

    const compiler = await this.resolveCompiler(true);
    if (!compiler) {
      void vscode.window.showErrorMessage('Extension 0.4 debugging requires language 1.1/compiler 1.1.x. Use extension 0.3.2 with legacy SDK 1.0.22.');
      return undefined;
    }

    try {
      await validateWorkspaceCompatibility(compiler, undefined, vscode.workspace.getConfiguration('waferbyte').get<string>('sdkRoot'), debuggerTool);
    } catch (error) {
      void vscode.window.showErrorMessage(`Toolchain pairing failed: ${error instanceof Error ? error.message : String(error)}`);
      return undefined;
    }

    if (isSystemTarget(build.target)) {
      if (!(await this.validateExecutable('gdb', resolved.gdbPath, 'gdb not found. Install GNU GDB or set waferbyte.gdbPath.'))) {
        return undefined;
      }
      if (!(await this.validateExecutable('qemu-system-x86_64', resolved.qemuPath, 'qemu-system-x86_64 not found. Install QEMU or set waferbyte.qemuPath.'))) {
        return undefined;
      }
    } else {
      if (!(await this.validateExecutable('gdb', resolved.gdbPath, 'gdb not found. Install GNU GDB or set waferbyte.gdbPath.'))) {
        return undefined;
      }
    }

    if (build.target === 'qemu-uefi') {
      const firmware = this.resolveFirmware(resolved);
      if (!firmware) {
        void vscode.window.showErrorMessage('UEFI firmware CODE/VARS could not be found. Set waferbyte.uefiFirmwareCode and waferbyte.uefiFirmwareVars.');
        return undefined;
      }
      resolved.firmwareCode = firmware.code;
      resolved.firmwareVars = firmware.vars;
    }

    if (resolved.gdbPath === undefined) {
      const setting = vscode.workspace.getConfiguration('waferbyte').get<string>('gdbPath') ?? '';
      if (setting.trim() !== '') {
        resolved.gdbPath = setting;
      }
    }
    if (resolved.qemuPath === undefined) {
      const setting = vscode.workspace.getConfiguration('waferbyte').get<string>('qemuPath') ?? '';
      if (setting.trim() !== '') {
        resolved.qemuPath = setting;
      }
    }

    if (raw.buildBeforeDebug !== false) {
      const ok = await this.buildProject(compiler, build.args, build.cwd, token);
      if (!ok) {
        return undefined;
      }
    } else if (!resolved.program) {
      void vscode.window.showErrorMessage('buildBeforeDebug=false requires an explicit program path.');
      return undefined;
    }

    this.output.appendLine(`[debug] ${resolved.name}: ${resolved.target} ${resolved.program}`);
    return resolved as vscode.DebugConfiguration;
  }

  async createDebugAdapterDescriptor(session: vscode.DebugSession): Promise<vscode.DebugAdapterDescriptor> {
    const config = session.configuration as WblDebugConfiguration;
    const debuggerPath = config.__wblDebuggerPath || (await this.resolveDebugger(true))?.candidate.executable;
    if (!debuggerPath) {
      throw new Error('wbldbg not found or incompatible.');
    }
    return new vscode.DebugAdapterExecutable(debuggerPath, debuggerLaunchArgs(), { cwd: config.cwd });
  }

  dispose(): void {
    for (const child of this.children) {
      if (!child.killed) {
        child.kill();
      }
    }
    this.children.clear();
    this.statusBar.dispose();
  }

  async showDebuggerStatus(): Promise<void> {
    this.output.show(true);
    this.output.appendLine('');
    this.output.appendLine('Waferbyte Debugger Status');
    const debuggerTool = await this.resolveDebugger(true);
    if (debuggerTool) {
      this.output.appendLine(`wbldbg path: ${debuggerTool.candidate.executable}`);
      this.output.appendLine(`wbldbg version: ${debuggerTool.version.debuggerVersion}`);
      this.output.appendLine(`debug-introspection ABI: ${debuggerTool.version.debugIntrospectionAbi}`);
      this.output.appendLine(`system-debug-mapping ABI: ${debuggerTool.version.systemDebugMappingAbi}`);
      this.output.appendLine(`discovery source: ${debuggerTool.candidate.source}`);
    } else {
      this.output.appendLine('wbldbg path: not found');
    }
    const config = vscode.workspace.getConfiguration('waferbyte');
    const gdb = await probeExecutableVersion(config.get<string>('gdbPath') || 'gdb');
    const qemu = await probeExecutableVersion(config.get<string>('qemuPath') || 'qemu-system-x86_64');
    this.output.appendLine(`gdb: ${gdb.found ? `${gdb.path} (${gdb.versionLine})` : `not found (${gdb.error})`}`);
    this.output.appendLine(`qemu-system-x86_64: ${qemu.found ? `${qemu.path} (${qemu.versionLine})` : `not found (${qemu.error})`}`);
    const firmware = this.resolveFirmware({});
    this.output.appendLine(`UEFI firmware CODE: ${firmware?.code ?? '(not found)'}`);
    this.output.appendLine(`UEFI firmware VARS: ${firmware?.vars ?? '(not found)'}`);
    if (this.sessions.size === 0) {
      this.output.appendLine('active debug sessions: none');
    } else {
      for (const session of this.sessions.values()) {
        this.output.appendLine(`active debug session: ${session.target} ${session.program ?? ''}`.trim());
      }
    }
  }

  private async startFriendlyDebug(target: WblTarget): Promise<void> {
    await vscode.debug.startDebugging(
      undefined,
      { type: 'wbl', request: 'launch', name: defaultDebugName(target), target, buildBeforeDebug: true },
      { suppressSaveBeforeStart: true }
    );
  }

  private async resolveAttachConfiguration(config: WblDebugConfiguration): Promise<vscode.DebugConfiguration | undefined> {
    const resolved = attachConfiguration(config);
    resolved.__wblDebuggerPath = config.__wblDebuggerPath;
    const gdbOk = await this.validateExecutable('gdb', resolved.gdbPath, 'gdb not found. Install GNU GDB or set waferbyte.gdbPath.');
    if (!gdbOk) {
      return undefined;
    }
    return resolved as vscode.DebugConfiguration;
  }

  private async resolveProject(config: WblDebugConfiguration | undefined, folder: vscode.WorkspaceFolder | undefined, allowPrompt: boolean) {
    const roots = workspaceRoots();
    const explicit = config?.project;
    if (explicit && explicit.trim() !== '') {
      const explicitPath = path.resolve(folder?.uri.fsPath ?? process.cwd(), explicit);
      const manifest = manifestFromExplicitPath(explicitPath, roots);
      if (manifest) {
        return readProjectManifest(manifest);
      }
      throw new Error(`Waferbyte project manifest not found from ${explicitPath}`);
    }

    const folderRoot = folder?.uri.fsPath;
    const document = activeWblDocument();
    if (document && (!folderRoot || pathContains(folderRoot, document.fileName))) {
      const manifest = findNearestProjectManifest(document.fileName, folderRoot ? [folderRoot] : roots);
      if (manifest) {
        return readProjectManifest(manifest);
      }
    }

    const folderRoots = folderRoot ? [folderRoot] : roots;
    const manifests = folderRoots
      .map(root => findNearestProjectManifest(root, [root]))
      .filter((value): value is string => Boolean(value));
    if (manifests.length === 1) {
      return readProjectManifest(manifests[0]);
    }
    if (manifests.length > 1 && allowPrompt) {
      const picked = await vscode.window.showQuickPick(manifests, { title: 'Select Waferbyte project to debug' });
      if (picked) {
        return readProjectManifest(picked);
      }
    }
    return undefined;
  }

  private hasDirtyWblDocuments(projectRoot: string): boolean {
    return vscode.workspace.textDocuments.some(document => {
      if (!this.isWblDocument(document)) {
        return false;
      }
      if (document.isUntitled) {
        return true;
      }
      return document.uri.scheme === 'file' &&
        pathContains(projectRoot, document.uri.fsPath) &&
        document.isDirty;
    });
  }

  private async resolveCompiler(trace: boolean): Promise<DiscoveredCompiler | undefined> {
    const config = vscode.workspace.getConfiguration('waferbyte');
    return discoverCompiler({
      compilerPath: config.get<string>('compilerPath') ?? '',
      sdkRoot: config.get<string>('sdkRoot') ?? '',
      env: process.env,
      minimumCompilerVersion: '1.0.3'
    }, message => {
      if (trace || config.get<boolean>('debug.trace') === true) {
        this.output.appendLine(`[wblc discovery] ${message}`);
      }
    });
  }

  private async resolveDebugger(trace: boolean): Promise<DiscoveredDebugger | undefined> {
    const config = vscode.workspace.getConfiguration('waferbyte');
    return discoverDebugger({
      debuggerPath: config.get<string>('debuggerPath') ?? '',
      sdkRoot: config.get<string>('sdkRoot') ?? '',
      env: process.env
    }, message => {
      if (trace || config.get<boolean>('debug.trace') === true) {
        this.output.appendLine(`[wbldbg discovery] ${message}`);
      }
    });
  }

  private async buildProject(compiler: DiscoveredCompiler, args: string[], cwd: string, token?: vscode.CancellationToken): Promise<boolean> {
    this.output.show(true);
    this.output.appendLine('');
    this.output.appendLine('== Debug Build ==');
    this.output.appendLine(`$ ${compiler.candidate.executable} ${args.map(displayArg).join(' ')}`);
    this.output.appendLine(`cwd: ${cwd}`);
    const result = await runProcessCancellable(compiler.candidate.executable, args, cwd, child => {
      this.children.add(child);
      child.on('close', () => this.children.delete(child));
    }, undefined, token);
    this.output.append(result.stdout);
    this.output.append(result.stderr);
    this.output.appendLine(`exit: ${result.code}${result.signal ? ` signal: ${result.signal}` : ''}`);
    if (token?.isCancellationRequested) {
      void vscode.window.showWarningMessage('Waferbyte debug build canceled.');
      return false;
    }
    if (result.code !== 0) {
      void vscode.window.showErrorMessage('Waferbyte debug build failed. See the Waferbyte output channel.');
      return false;
    }
    return true;
  }

  private resolveFirmware(config: WblDebugConfiguration): FirmwarePair | undefined {
    const settings = vscode.workspace.getConfiguration('waferbyte');
    try {
      return discoverOVMF({
        code: config.firmwareCode || settings.get<string>('uefiFirmwareCode') || '',
        vars: config.firmwareVars || settings.get<string>('uefiFirmwareVars') || ''
      });
    } catch (error) {
      this.output.appendLine(`[firmware] ${error instanceof Error ? error.message : String(error)}`);
      return undefined;
    }
  }

  private async validateExecutable(name: string, explicit: string | undefined, message: string): Promise<boolean> {
    const settings = vscode.workspace.getConfiguration('waferbyte');
    const executable = explicit || settings.get<string>(name === 'gdb' ? 'gdbPath' : 'qemuPath') || name;
    const probe = await probeExecutableVersion(executable);
    if (!probe.found) {
      void vscode.window.showErrorMessage(message);
      this.output.appendLine(`[debug dependency] ${name}: ${probe.error}`);
      return false;
    }
    return true;
  }

  private onDebugStarted(session: vscode.DebugSession): void {
    if (session.type !== 'wbl') {
      return;
    }
    const config = session.configuration as WblDebugConfiguration & { __wblProjectRoot?: string };
    this.sessions.set(session.id, {
      id: session.id,
      target: String(config.target ?? 'hosted'),
      projectRoot: config.__wblProjectRoot ?? config.cwd,
      program: config.program,
      dirtyWarned: false
    });
    this.updateStatusBar();
  }

  private onDebugTerminated(session: vscode.DebugSession): void {
    if (session.type !== 'wbl') {
      return;
    }
    this.sessions.delete(session.id);
    this.updateStatusBar();
  }

  private onDocumentChanged(document: vscode.TextDocument): void {
    if (!this.isWblFileDocument(document)) {
      return;
    }
    if (this.sessions.size === 0) {
      return;
    }
    this.warnSourceDrift(document);
  }

  private onDocumentSaved(document: vscode.TextDocument): void {
    if (!this.isWblFileDocument(document)) {
      return;
    }
    if (this.sessions.size === 0) {
      return;
    }
    this.warnSourceDrift(document);
  }

  private warnSourceDrift(document: vscode.TextDocument): void {
    for (const state of this.sessions.values()) {
      if (!state.projectRoot || !pathContains(state.projectRoot, document.uri.fsPath)) {
        continue;
      }
      if (!state.dirtyWarned) {
        state.dirtyWarned = true;
        void vscode.window.showWarningMessage('Current WBL source differs from the running debug artifact. Rebuild and restart debugging to use saved changes.');
      }
    }
    this.updateStatusBar();
  }

  private isWblFileDocument(document: vscode.TextDocument): boolean {
    return document.uri.scheme === 'file' && this.isWblDocument(document);
  }

  private isWblDocument(document: vscode.TextDocument): boolean {
    return document.languageId === 'wbl' || (!document.isUntitled && isWblSourcePath(document.fileName));
  }

  private updateStatusBar(): void {
    if (this.sessions.size === 0) {
      this.statusBar.hide();
      return;
    }
    const drift = Array.from(this.sessions.values()).some(session => session.dirtyWarned);
    this.statusBar.text = drift ? 'WBL Debug: source changed' : `WBL Debug: ${this.sessions.size}`;
    this.statusBar.tooltip = drift ? 'A running Waferbyte debug session is using an older build artifact.' : 'Waferbyte debug session active';
    this.statusBar.command = 'waferbyte.showDebuggerStatus';
    this.statusBar.show();
  }
}

function workspaceRoots(): string[] {
  return (vscode.workspace.workspaceFolders ?? [])
    .filter(folder => folder.uri.scheme === 'file')
    .map(folder => folder.uri.fsPath);
}

function activeWblDocument(): vscode.TextDocument | undefined {
  const editor = vscode.window.activeTextEditor;
  if (!editor || editor.document.uri.scheme !== 'file') {
    return undefined;
  }
  if (editor.document.languageId === 'wbl' || isWblSourcePath(editor.document.fileName)) {
    return editor.document;
  }
  return undefined;
}

function manifestFromExplicitPath(candidate: string, roots: string[]): string | undefined {
  try {
    const stat = require('fs').statSync(candidate);
    if (stat.isFile() && path.basename(candidate) === 'wbl.json') {
      return candidate;
    }
    if (stat.isDirectory()) {
      const manifest = path.join(candidate, 'wbl.json');
      return require('fs').existsSync(manifest) ? manifest : findNearestProjectManifest(candidate, roots);
    }
  } catch {
    if (path.basename(candidate) === 'wbl.json') {
      return candidate;
    }
  }
  return undefined;
}

function displayArg(arg: string): string {
  if (/^[A-Za-z0-9_./:=+-]+$/.test(arg)) {
    return arg;
  }
  return JSON.stringify(arg);
}
