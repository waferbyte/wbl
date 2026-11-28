import * as vscode from 'vscode';
import { validateWorkspaceCompatibility } from './workspaceCompatibility';
import {
  CloseAction,
  ErrorAction,
  LanguageClient,
  LanguageClientOptions,
  RevealOutputChannelOn,
  ServerOptions,
  Trace
} from 'vscode-languageclient/node';
import { discoverCompiler, DiscoveredCompiler } from './toolchain';
import {
  discoverLanguageServer,
  DiscoveredLanguageServer,
  languageServerInitializationOptions,
  languageServerLaunchArgs
} from './languageServer';

export type LanguageServiceState = 'stopped' | 'starting' | 'ready' | 'error' | 'crashed' | 'untrusted';

export interface LanguageServiceSnapshot {
  state: LanguageServiceState;
  message?: string;
  server?: DiscoveredLanguageServer;
  compiler?: DiscoveredCompiler;
}

export class WaferbyteLanguageClientManager implements vscode.Disposable {
  private client: LanguageClient | undefined;
  private snapshot: LanguageServiceSnapshot = { state: 'stopped' };
  private failureNotificationKey = '';
  private lifecycle: Promise<void> = Promise.resolve();
  private stopping = false;

  constructor(
    private readonly output: vscode.OutputChannel,
    private readonly onStatusChanged: () => void
  ) {}

  register(context: vscode.ExtensionContext): void {
    context.subscriptions.push(
      vscode.commands.registerCommand('waferbyte.showLanguageServerStatus', () => this.showStatus()),
      vscode.commands.registerCommand('waferbyte.restartLanguageServer', () => this.restart('user command')),
      vscode.workspace.onDidOpenTextDocument(document => {
        if (isWblDocument(document)) {
          void this.start();
        }
      }),
      vscode.workspace.onDidChangeConfiguration(event => {
        if (event.affectsConfiguration('waferbyte.compilerPath') ||
          event.affectsConfiguration('waferbyte.sdkRoot') ||
          event.affectsConfiguration('waferbyte.languageServerPath') ||
          event.affectsConfiguration('waferbyte.languageServer.trace')) {
          void this.restart('configuration changed');
        }
      })
    );

    if (!vscode.workspace.isTrusted) {
      this.setSnapshot({ state: 'untrusted', message: 'Workspace is not trusted; Waferbyte language server was not launched.' });
      context.subscriptions.push(vscode.workspace.onDidGrantWorkspaceTrust(() => this.start()));
      return;
    }

    void this.startForCurrentWorkspace();
  }

  status(): LanguageServiceSnapshot {
    return this.snapshot;
  }

  async radixPlan(document: vscode.TextDocument): Promise<import('./radixInput').RadixPlan> {
    if (!vscode.workspace.isTrusted) throw new Error('Trust your workspace before using radix authoring.');
    if (!this.client || this.snapshot.state !== 'ready') throw new Error('Authenticated WBLLS is not ready; source was not converted.');
    return this.client.sendRequest('wbl/radixPlan', { uri: document.uri.toString(), version: document.version, text: document.getText() });
  }

  async restart(reason: string): Promise<void> {
    this.output.appendLine(`[language-server] restarting: ${reason}`);
    await this.enqueue(async () => {
      await this.stopNow();
      await this.startNow();
    });
  }

  async start(): Promise<void> {
    await this.enqueue(() => this.startNow());
  }

  private async startNow(): Promise<void> {
    if (this.client || this.snapshot.state === 'starting') {
      return;
    }
    if (!vscode.workspace.isTrusted) {
      this.setSnapshot({ state: 'untrusted', message: 'Workspace is not trusted; Waferbyte language server was not launched.' });
      return;
    }

    this.setSnapshot({ state: 'starting' });
    const config = vscode.workspace.getConfiguration('waferbyte');
    const traceSetting = config.get<string>('languageServer.trace') ?? 'off';
    const traceCompiler = config.get<boolean>('trace.compiler') ?? false;
    const compiler = await discoverCompiler(
      {
        compilerPath: config.get<string>('compilerPath') ?? '',
        sdkRoot: config.get<string>('sdkRoot') ?? '',
        env: process.env,
        minimumCompilerVersion: '1.0.1'
      },
      message => {
        if (traceCompiler || traceSetting !== 'off') {
          this.output.appendLine(`[wblc discovery] ${message}`);
        }
      }
    );
    if (!compiler) {
      this.failOnce(
        'compiler',
        'Extension 0.7 requires language 1.2/compiler >=1.2.0,<1.3.0. For legacy SDK 1.0.22 use extension 0.3.2; explicit paths never fall back.'
      );
      return;
    }

    const server = await discoverLanguageServer(
      {
        languageServerPath: config.get<string>('languageServerPath') ?? '',
        sdkRoot: config.get<string>('sdkRoot') ?? '',
        env: process.env
      },
      message => {
        if (traceSetting !== 'off') {
          this.output.appendLine(`[wblls discovery] ${message}`);
        }
      }
    );
    if (!server) {
      this.failOnce(
        'server',
        'Extension 0.9 requires WBLLS >=0.6.0,<0.7.0, language 1.2 and Tooling API 1. For legacy SDK 1.0.22 use extension 0.3.2.'
      );
      return;
    }

    try {
      await validateWorkspaceCompatibility(compiler, server, config.get<string>('sdkRoot'));
    } catch (error) {
      this.failOnce('pairing', `Toolchain pairing failed: ${error instanceof Error ? error.message : String(error)}`);
      return;
    }

    const serverOptions: ServerOptions = {
      command: server.candidate.executable,
      args: languageServerLaunchArgs(),
      options: { shell: false }
    };
    const clientOptions: LanguageClientOptions = {
      documentSelector: [{ language: 'wbl', scheme: 'file' }],
      initializationOptions: languageServerInitializationOptions(compiler.candidate.executable, traceSetting === 'verbose'),
      outputChannel: this.output,
      revealOutputChannelOn: RevealOutputChannelOn.Never,
      synchronize: {
        fileEvents: vscode.workspace.createFileSystemWatcher('**/{*.wbl,wbl.json,wbl.lock}')
      },
      errorHandler: {
        error: error => {
          this.output.appendLine(`[language-server] error: ${error.message}`);
          return { action: ErrorAction.Continue };
        },
        closed: () => {
          if (this.stopping) {
            return { action: CloseAction.DoNotRestart };
          }
          this.client = undefined;
          this.setSnapshot({ state: 'crashed', message: 'wblls exited unexpectedly.', server, compiler });
          this.notifyFailure('crash', 'Waferbyte Language Server exited unexpectedly. Use Waferbyte: Restart Language Server to restart it.');
          return { action: CloseAction.DoNotRestart };
        }
      }
    };

    const client = new LanguageClient('waferbyteLanguageServer', 'Waferbyte Language Server', serverOptions, clientOptions);
    client.setTrace(traceFromSetting(traceSetting));
    this.client = client;
    this.setSnapshot({ state: 'starting', server, compiler });
    try {
      await client.start();
      this.setSnapshot({ state: 'ready', server, compiler });
      this.output.appendLine(`[language-server] started ${server.candidate.executable} with compiler ${compiler.candidate.executable}`);
    } catch (error) {
      this.client = undefined;
      const message = error instanceof Error ? error.message : String(error);
      this.failOnce('start:' + message, `Waferbyte Language Server failed to start: ${message}`, server, compiler);
    }
  }

  async stop(): Promise<void> {
    await this.enqueue(() => this.stopNow());
  }

  private async stopNow(): Promise<void> {
    const client = this.client;
    this.client = undefined;
    if (!client) {
      this.setSnapshot({ state: 'stopped' });
      return;
    }
    this.stopping = true;
    try {
      await client.stop();
    } catch (error) {
      if (!isBenignLanguageClientStopError(error)) {
        const message = error instanceof Error ? error.message : String(error);
        this.output.appendLine(`[language-server] stop error: ${message}`);
      }
    } finally {
      this.stopping = false;
      this.setSnapshot({ state: 'stopped' });
    }
  }

  async showStatus(): Promise<void> {
    this.output.show(true);
    this.output.appendLine('');
    this.output.appendLine('Waferbyte Language Server Status');
    this.output.appendLine(`state: ${this.snapshot.state}`);
    if (this.snapshot.message) {
      this.output.appendLine(`message: ${this.snapshot.message}`);
    }
    if (this.snapshot.server) {
      this.output.appendLine(`wblls path: ${this.snapshot.server.candidate.executable}`);
      this.output.appendLine(`wblls version: ${this.snapshot.server.version.serverVersion}`);
      this.output.appendLine(`wblls source: ${this.snapshot.server.candidate.source}`);
    } else {
      this.output.appendLine('wblls path: not resolved');
    }
    if (this.snapshot.compiler) {
      this.output.appendLine(`wblc path: ${this.snapshot.compiler.candidate.executable}`);
      this.output.appendLine(`wblc version: ${this.snapshot.compiler.version.compilerVersion}`);
      this.output.appendLine(`wblc source: ${this.snapshot.compiler.candidate.source}`);
    } else {
      this.output.appendLine('wblc path: not resolved for language server');
    }
    const folders = vscode.workspace.workspaceFolders ?? [];
    this.output.appendLine(`workspace folders: ${folders.length === 0 ? '(none)' : folders.map(folder => folder.uri.fsPath).join(', ')}`);
  }

  dispose(): void {
    void this.stop();
  }

  private enqueue(operation: () => Promise<void>): Promise<void> {
    const next = this.lifecycle.then(operation, operation);
    this.lifecycle = next.catch(() => undefined);
    return next;
  }

  private async startForCurrentWorkspace(): Promise<void> {
    if (vscode.workspace.textDocuments.some(isWblDocument)) {
      await this.start();
      return;
    }

    if (!vscode.workspace.workspaceFolders || vscode.workspace.workspaceFolders.length === 0) {
      return;
    }

    const matches = await vscode.workspace.findFiles('**/{*.wbl,wbl.json}', '**/{.git,node_modules}/**', 1);
    if (matches.length > 0) {
      await this.start();
    }
  }

  private failOnce(key: string, message: string, server?: DiscoveredLanguageServer, compiler?: DiscoveredCompiler): void {
    this.setSnapshot({ state: 'error', message, server, compiler });
    this.notifyFailure(key, message);
  }

  private notifyFailure(key: string, message: string): void {
    if (this.failureNotificationKey === key) {
      return;
    }
    this.failureNotificationKey = key;
    void vscode.window.showErrorMessage(message, 'Show Language Server Status', 'Show Toolchain Status').then(selection => {
      if (selection === 'Show Language Server Status') {
        void vscode.commands.executeCommand('waferbyte.showLanguageServerStatus');
      } else if (selection === 'Show Toolchain Status') {
        void vscode.commands.executeCommand('waferbyte.showToolchainStatus');
      }
    });
  }

  private setSnapshot(snapshot: LanguageServiceSnapshot): void {
    this.snapshot = snapshot;
    this.onStatusChanged();
  }
}

function isWblDocument(document: vscode.TextDocument): boolean {
  return document.uri.scheme === 'file' && document.languageId === 'wbl';
}

function traceFromSetting(setting: string): Trace {
  switch (setting) {
    case 'messages':
      return Trace.Messages;
    case 'verbose':
      return Trace.Verbose;
    default:
      return Trace.Off;
  }
}

export function isBenignLanguageClientStopError(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  return message.includes("Client is not running and can't be stopped");
}
