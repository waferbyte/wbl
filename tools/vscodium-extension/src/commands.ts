import * as path from 'path';
import * as vscode from 'vscode';
import { ChildProcess } from 'child_process';
import {
  astArgs,
  buildProjectArgs,
  checkCurrentFileArgs,
  compilerVersionArgs,
  dirtyDocumentMessage,
  hashCurrentFileArgs,
  hirArgs,
  irArgs,
  isWblSourcePath,
  tokensArgs,
  verifyImportsArgs
} from './commandModel';
import { findNearestProjectManifest } from './project';
import { discoverCompiler, DiscoveredCompiler, runProcess } from './toolchain';
import type { LanguageServiceSnapshot } from './languageClient';
import { discoverDebugger } from './debuggerTool';
import { discoverLanguageServer } from './languageServer';
import { validateWorkspaceCompatibility } from './workspaceCompatibility';
import { ImportMaintenanceCommands } from './importMaintenance';

export class WaferbyteCommands implements vscode.Disposable {
  private readonly children = new Set<ChildProcess>();
  private readonly activeProjectBuilds = new Set<string>();
  private lastCompiler: DiscoveredCompiler | undefined;

  constructor(
    private readonly output: vscode.OutputChannel,
    private readonly statusBar: vscode.StatusBarItem,
    private readonly languageStatus?: () => LanguageServiceSnapshot | undefined
  ) {}

  register(context: vscode.ExtensionContext): void {
    new ImportMaintenanceCommands(this.output, () => this.currentProjectManifest(), () => this.resolveCompiler(true)).register(context);
    context.subscriptions.push(
      vscode.commands.registerCommand('waferbyte.showToolchainStatus', () => this.showToolchainStatus()),
      vscode.commands.registerCommand('waferbyte.showCompilerVersion', () => this.runSimpleCompilerCommand('Show Compiler Version', compilerVersionArgs())),
      vscode.commands.registerCommand('waferbyte.checkCurrentFile', () => this.withSavedWblDocument('Check Current File', document => this.runCompilerForFile('Check Current File', checkCurrentFileArgs(document.fileName, 'app', this.currentProjectManifest()), document.fileName))),
      vscode.commands.registerCommand('waferbyte.hashCurrentFile', () => this.withSavedWblDocument('Hash Current File', document => this.runCompilerForFile('Hash Current File', hashCurrentFileArgs(document.fileName), document.fileName))),
      vscode.commands.registerCommand('waferbyte.showTokens', () => this.withSavedWblDocument('Show Tokens', document => this.runCompilerForFile('Show Tokens', tokensArgs(document.fileName), document.fileName))),
      vscode.commands.registerCommand('waferbyte.showAst', () => this.withSavedWblDocument('Show AST', document => this.runCompilerForFile('Show AST', astArgs(document.fileName), document.fileName))),
      vscode.commands.registerCommand('waferbyte.showHir', () => this.withSavedWblDocument('Show HIR', document => this.runCompilerForFile('Show HIR', hirArgs(document.fileName), document.fileName))),
      vscode.commands.registerCommand('waferbyte.showIr', () => this.withSavedWblDocument('Show IR', document => this.runCompilerForFile('Show IR', irArgs(document.fileName), document.fileName))),
      vscode.commands.registerCommand('waferbyte.buildProject', () => this.runProjectCommand('Build Project', buildProjectArgs, true)),
      vscode.commands.registerCommand('waferbyte.verifyImports', () => this.runProjectCommand('Verify Imports', verifyImportsArgs, false))
    );
  }

  async refreshStatusBar(): Promise<void> {
    const compiler = await this.resolveCompiler(false);
    if (compiler) {
      const language = this.languageStatus?.();
      const server = language?.state ?? 'stopped';
      this.statusBar.text = server === 'ready' ? `WBL ${compiler.version.languageVersion}: LS ready` : `WBL ${compiler.version.languageVersion}: LS ${server}`;
      this.statusBar.tooltip = `Waferbyte Language ${compiler.version.languageVersion}\nwblc ${compiler.version.compilerVersion}: ${compiler.candidate.executable}\nwblls: ${server}`;
      this.statusBar.command = 'waferbyte.showLanguageServerStatus';
      this.statusBar.show();
      return;
    }
    this.statusBar.text = 'WBL: wblc?';
    this.statusBar.tooltip = 'Waferbyte compiler not found. Click for toolchain status.';
    this.statusBar.command = 'waferbyte.showToolchainStatus';
    this.statusBar.show();
  }

  dispose(): void {
    for (const child of this.children) {
      if (!child.killed) {
        child.kill();
      }
    }
    this.children.clear();
  }

  private async showToolchainStatus(): Promise<void> {
    this.output.clear();
    this.output.show(true);
    const compiler = await this.resolveCompiler(true);
    this.output.appendLine('Waferbyte Toolchain Status');
    this.output.appendLine('');
    if (compiler) {
      this.output.appendLine(`compiler path: ${compiler.candidate.executable}`);
      this.output.appendLine(`discovery source: ${compiler.candidate.source}`);
      this.output.appendLine(`compiler version: wblc ${compiler.version.compilerVersion}`);
      this.output.appendLine(`language version: Waferbyte Language ${compiler.version.languageVersion}`);
    } else {
      this.output.appendLine('compiler path: not found');
    }
    const config = vscode.workspace.getConfiguration('waferbyte');
    const server = await discoverLanguageServer({
      languageServerPath: config.get<string>('languageServerPath') ?? '',
      sdkRoot: config.get<string>('sdkRoot') ?? '',
      env: process.env
    });
    if (server) {
      this.output.appendLine(`language server path: ${server.candidate.executable}`);
      this.output.appendLine(`language server version: wblls ${server.version.serverVersion}`);
      this.output.appendLine(`Tooling API: ${server.version.toolingApiVersion}`);
    } else {
      this.output.appendLine('language server path: not found');
    }
    const debuggerTool = await discoverDebugger({
      debuggerPath: config.get<string>('debuggerPath') ?? '',
      sdkRoot: config.get<string>('sdkRoot') ?? '',
      env: process.env
    });
    if (debuggerTool) {
      this.output.appendLine(`debugger path: ${debuggerTool.candidate.executable}`);
      this.output.appendLine(`debugger version: wbldbg ${debuggerTool.version.debuggerVersion}`);
      this.output.appendLine(`Debug Introspection ABI: ${debuggerTool.version.debugIntrospectionAbi}`);
      this.output.appendLine(`System Debug Mapping ABI: ${debuggerTool.version.systemDebugMappingAbi}`);
    } else {
      this.output.appendLine('debugger path: not found');
    }
    this.output.appendLine(`SDK root: ${config.get<string>('sdkRoot') || '(not set)'}`);
    this.output.appendLine(`WBL_HOME: ${process.env.WBL_HOME ?? '(not set)'}`);
    const manifest = this.currentProjectManifest();
    this.output.appendLine(`project manifest: ${manifest ?? '(not found)'}`);
    const language = this.languageStatus?.();
    this.output.appendLine(`language server: ${language?.state ?? 'unknown'}`);
  }

  private async withSavedWblDocument(label: string, action: (document: vscode.TextDocument) => Promise<void>): Promise<void> {
    const document = this.activeWblDocument();
    if (!document) {
      void vscode.window.showWarningMessage('Open a saved .wbl file before running this Waferbyte command.');
      return;
    }
    if (document.isDirty || document.isUntitled) {
      void vscode.window.showWarningMessage(dirtyDocumentMessage);
      return;
    }
    await action(document);
    this.output.appendLine(`[${label}] complete`);
  }

  private async runSimpleCompilerCommand(label: string, args: string[]): Promise<void> {
    await this.runCompiler(label, args, undefined);
  }

  private async runCompilerForFile(label: string, args: string[], filePath: string): Promise<void> {
    await this.runCompiler(label, args, path.dirname(filePath));
  }

  private async runProjectCommand(label: string, argFactory: (manifestPath: string) => string[], serialize: boolean): Promise<void> {
    const manifest = this.currentProjectManifest();
    if (!manifest) {
      void vscode.window.showWarningMessage('No wbl.json project manifest found for the active Waferbyte file or workspace.');
      return;
    }

    if (serialize && this.activeProjectBuilds.has(manifest)) {
      void vscode.window.showInformationMessage('A Waferbyte project build is already running for this manifest.');
      return;
    }

    try {
      if (serialize) {
        this.activeProjectBuilds.add(manifest);
      }
      await this.runCompiler(label, argFactory(manifest), path.dirname(manifest));
    } finally {
      if (serialize) {
        this.activeProjectBuilds.delete(manifest);
      }
    }
  }

  private async runCompiler(label: string, args: string[], cwd: string | undefined): Promise<void> {
    const compiler = await this.resolveCompiler(true);
    if (!compiler) {
      void vscode.window.showErrorMessage('Waferbyte compiler not found or not compatible with Waferbyte Language 1.2 / wblc 1.2.x; use extension 0.3.2 with legacy SDK 1.0.22.');
      return;
    }

    const config = vscode.workspace.getConfiguration('waferbyte');
    try {
      await validateWorkspaceCompatibility(compiler, undefined, config.get<string>('sdkRoot'));
    } catch (error) {
      const message = `SDK2 compiler command blocked: ${error instanceof Error ? error.message : String(error)}`;
      this.output.appendLine(message);
      void vscode.window.showErrorMessage(message);
      return;
    }

    this.output.show(true);
    this.output.appendLine('');
    this.output.appendLine(`== ${label} ==`);
    this.output.appendLine(`$ ${compiler.candidate.executable} ${args.map(displayArg).join(' ')}`);
    if (cwd) {
      this.output.appendLine(`cwd: ${cwd}`);
    }

    const result = await runProcess(compiler.candidate.executable, args, cwd, child => {
      this.children.add(child);
      child.on('close', () => this.children.delete(child));
    });
    this.output.append(result.stdout);
    this.output.append(result.stderr);
    this.output.appendLine(`exit: ${result.code}${result.signal ? ` signal: ${result.signal}` : ''}`);
    await this.refreshStatusBar();
  }

  private async resolveCompiler(showTrace: boolean): Promise<DiscoveredCompiler | undefined> {
    const config = vscode.workspace.getConfiguration('waferbyte');
    const traceEnabled = config.get<boolean>('trace.compiler') ?? false;
    const compiler = await discoverCompiler(
      {
        compilerPath: config.get<string>('compilerPath') ?? '',
        sdkRoot: config.get<string>('sdkRoot') ?? '',
        env: process.env
      },
      message => {
        if (showTrace || traceEnabled) {
          this.output.appendLine(`[discovery] ${message}`);
        }
      }
    );
    this.lastCompiler = compiler;
    return compiler;
  }

  private activeWblDocument(): vscode.TextDocument | undefined {
    const editor = vscode.window.activeTextEditor;
    if (!editor) {
      return undefined;
    }
    const document = editor.document;
    if (document.uri.scheme !== 'file') {
      return undefined;
    }
    if (document.languageId === 'wbl' || isWblSourcePath(document.fileName)) {
      return document;
    }
    return undefined;
  }

  private currentProjectManifest(): string | undefined {
    const roots = workspaceRoots();
    const document = this.activeWblDocument();
    if (document) {
      return findNearestProjectManifest(document.fileName, roots);
    }
    if (roots.length === 1) {
      return findNearestProjectManifest(roots[0], roots);
    }
    return undefined;
  }
}

function workspaceRoots(): string[] {
  return (vscode.workspace.workspaceFolders ?? [])
    .filter(folder => folder.uri.scheme === 'file')
    .map(folder => folder.uri.fsPath);
}

function displayArg(arg: string): string {
  if (/^[A-Za-z0-9_./:=+-]+$/.test(arg)) {
    return arg;
  }
  return JSON.stringify(arg);
}
