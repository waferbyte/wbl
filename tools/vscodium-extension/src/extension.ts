import { RadixInput } from './radixInput';
import * as vscode from 'vscode';
import { WaferbyteCommands } from './commands';
import { WaferbyteDebugManager } from './debugProvider';
import { WaferbyteLanguageClientManager } from './languageClient';

let commands: WaferbyteCommands | undefined;
let languageClient: WaferbyteLanguageClientManager | undefined;
let debugManager: WaferbyteDebugManager | undefined;

export function activate(context: vscode.ExtensionContext): void {
  const output = vscode.window.createOutputChannel('Waferbyte');
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 20);
  debugManager = new WaferbyteDebugManager(output);

  languageClient = new WaferbyteLanguageClientManager(output, () => {
    void commands?.refreshStatusBar();
  });
  commands = new WaferbyteCommands(output, statusBar, () => languageClient?.status());
  commands.register(context);
  debugManager.register(context);
  languageClient.register(context);
  new RadixInput(output, d => languageClient!.radixPlan(d)).register(context);

  context.subscriptions.push(output, statusBar, commands, languageClient, debugManager);

  void commands.refreshStatusBar();
}

export async function deactivate(): Promise<void> {
  await languageClient?.stop();
  languageClient = undefined;
  debugManager?.dispose();
  debugManager = undefined;
  commands?.dispose();
  commands = undefined;
}
