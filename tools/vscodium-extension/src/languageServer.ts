import * as fs from 'fs';
import * as path from 'path';
import { runProcess, parseSemver, compareSemver } from './toolchain';

export interface LanguageServerSettings {
  languageServerPath?: string;
  sdkRoot?: string;
  env?: NodeJS.ProcessEnv;
}

export interface LanguageServerCandidate {
  executable: string;
  source: 'setting:languageServerPath' | 'setting:sdkRoot' | 'env:WBL_HOME' | 'PATH';
}

export interface LanguageServerVersion {
  raw: string;
  serverVersion: string;
  languageVersion: string;
  toolingApiVersion: string;
  compatible: boolean;
}

export interface DiscoveredLanguageServer {
  candidate: LanguageServerCandidate;
  version: LanguageServerVersion;
}

export interface LanguageServerInitializationOptions {
  schema: 'wbl-language-server-init-v1';
  compilerPath: string;
  trace?: boolean;
}

export function candidateLanguageServers(settings: LanguageServerSettings): LanguageServerCandidate[] {
  const env = settings.env ?? process.env;
  const candidates: LanguageServerCandidate[] = [];

  if (settings.languageServerPath && settings.languageServerPath.trim() !== '') {
    candidates.push({ executable: settings.languageServerPath, source: 'setting:languageServerPath' });
    return candidates;
  }

  if (settings.sdkRoot && settings.sdkRoot.trim() !== '') {
    candidates.push({ executable: path.join(settings.sdkRoot, 'bin', executableName()), source: 'setting:sdkRoot' });
    return candidates;
  }

  if (env.WBL_HOME && env.WBL_HOME.trim() !== '') {
    candidates.push({ executable: path.join(env.WBL_HOME, 'bin', executableName()), source: 'env:WBL_HOME' });
    return candidates;
  }

  candidates.push({ executable: executableName(), source: 'PATH' });
  return candidates;
}

export function parseLanguageServerVersionOutput(output: string): LanguageServerVersion | undefined {
  const serverMatch = output.match(/(?:^|\n)wblls\s+(\d+\.\d+\.\d+)(?:\n|$)/);
  const languageMatch = output.match(/(?:^|\n)Waferbyte Language\s+(\d+\.\d+)(?:\n|$)/);
  const apiMatch = output.match(/(?:^|\n)Tooling API\s+(\d+)(?:\n|$)/);
  if (!serverMatch || !languageMatch || !apiMatch) {
    return undefined;
  }

  const serverVersion = serverMatch[1];
  const languageVersion = languageMatch[1];
  const toolingApiVersion = apiMatch[1];
  return {
    raw: output,
    serverVersion,
    languageVersion,
    toolingApiVersion,
    compatible: isCompatibleLanguageServerVersion(serverVersion, languageVersion, toolingApiVersion)
  };
}

export function isCompatibleLanguageServerVersion(serverVersion: string, languageVersion: string, toolingApiVersion: string): boolean {
  const parsed = parseSemver(serverVersion);
  const minimum = parseSemver('0.6.0');
  const maximum = parseSemver('0.7.0');
  if (!parsed || !minimum || !maximum) {
    return false;
  }
  return languageVersion === '1.2' &&
    toolingApiVersion === '1' &&
    compareSemver(parsed, minimum) >= 0 &&
    compareSemver(parsed, maximum) < 0;
}

export async function discoverLanguageServer(settings: LanguageServerSettings, trace?: (message: string) => void): Promise<DiscoveredLanguageServer | undefined> {
  for (const candidate of candidateLanguageServers(settings)) {
    if (candidate.source !== 'PATH' && !isExecutableFile(candidate.executable)) {
      trace?.(`Skipping ${candidate.source}: ${candidate.executable} is not executable.`);
      continue;
    }

    trace?.(`Trying ${candidate.source}: ${candidate.executable}`);
    let result;
    try {
      result = await runProcess(candidate.executable, ['--version'], undefined, undefined, settings.env);
    } catch (error) {
      trace?.(`Rejected ${candidate.executable}: ${error instanceof Error ? error.message : String(error)}.`);
      continue;
    }
    if (result.code !== 0) {
      trace?.(`Rejected ${candidate.executable}: exit ${result.code}.`);
      continue;
    }
    const version = parseLanguageServerVersionOutput(`${result.stdout}${result.stderr}`);
    if (!version) {
      trace?.(`Rejected ${candidate.executable}: version output is not wblls output.`);
      continue;
    }
    if (!version.compatible) {
      trace?.(`Rejected ${candidate.executable}: wblls ${version.serverVersion}, language ${version.languageVersion}, Tooling API ${version.toolingApiVersion} are incompatible.`);
      continue;
    }
    return { candidate, version };
  }
  return undefined;
}

export function languageServerLaunchArgs(): string[] {
  return ['--stdio'];
}

export function languageServerInitializationOptions(compilerPath: string, trace = false): LanguageServerInitializationOptions {
  return {
    schema: 'wbl-language-server-init-v1',
    compilerPath,
    trace
  };
}

function executableName(): string {
  return process.platform === 'win32' ? 'wblls.exe' : 'wblls';
}

function isExecutableFile(filePath: string): boolean {
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile()) {
      return false;
    }
    fs.accessSync(filePath, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}
