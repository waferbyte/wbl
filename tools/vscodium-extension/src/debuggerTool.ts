import * as fs from 'fs';
import * as path from 'path';
import { compareSemver, parseSemver, runProcess } from './toolchain';

export interface DebuggerSettings {
  debuggerPath?: string;
  sdkRoot?: string;
  env?: NodeJS.ProcessEnv;
}

export interface DebuggerCandidate {
  executable: string;
  source: 'setting:debuggerPath' | 'setting:sdkRoot' | 'env:WBL_HOME' | 'PATH' | 'test';
}

export interface DebuggerVersion {
  raw: string;
  debuggerVersion: string;
  languageVersion: string;
  hostedDebugAdapterVersion: string;
  debugIntrospectionAbi: string;
  systemDebugMappingAbi: string;
  qemuDebugTargetVersion: string;
  compatible: boolean;
}

export interface DiscoveredDebugger {
  candidate: DebuggerCandidate;
  version: DebuggerVersion;
}

export interface ToolVersionProbe {
  path: string;
  found: boolean;
  versionLine?: string;
  error?: string;
}

export function candidateDebuggers(settings: DebuggerSettings): DebuggerCandidate[] {
  const env = settings.env ?? process.env;
  const candidates: DebuggerCandidate[] = [];

  if (env.WBL_TEST_WBLDBG && env.WBL_TEST_WBLDBG.trim() !== '') {
    candidates.push({ executable: env.WBL_TEST_WBLDBG, source: 'test' });
    return candidates;
  }
  if (settings.debuggerPath && settings.debuggerPath.trim() !== '') {
    candidates.push({ executable: settings.debuggerPath, source: 'setting:debuggerPath' });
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

export function parseDebuggerVersionOutput(output: string): DebuggerVersion | undefined {
  const debuggerMatch = output.match(/(?:^|\n)wbldbg\s+(\d+\.\d+\.\d+)(?:\n|$)/);
  const languageMatch = output.match(/(?:^|\n)Waferbyte Language\s+(\d+\.\d+)(?:\n|$)/);
  const hostedMatch = output.match(/(?:^|\n)hosted-debug-adapter\s+(\d+)(?:\n|$)/);
  const introspectionMatch = output.match(/(?:^|\n)Debug Introspection ABI\s+(\d+)(?:\n|$)/);
  const mappingMatch = output.match(/(?:^|\n)System Debug Mapping ABI\s+(\d+)(?:\n|$)/);
  const qemuMatch = output.match(/(?:^|\n)qemu-debug-target\s+(\d+)(?:\n|$)/);
  if (!debuggerMatch || !languageMatch || !hostedMatch || !introspectionMatch || !mappingMatch || !qemuMatch) {
    return undefined;
  }
  const debuggerVersion = debuggerMatch[1];
  const languageVersion = languageMatch[1];
  const hostedDebugAdapterVersion = hostedMatch[1];
  const debugIntrospectionAbi = introspectionMatch[1];
  const systemDebugMappingAbi = mappingMatch[1];
  const qemuDebugTargetVersion = qemuMatch[1];
  return {
    raw: output,
    debuggerVersion,
    languageVersion,
    hostedDebugAdapterVersion,
    debugIntrospectionAbi,
    systemDebugMappingAbi,
    qemuDebugTargetVersion,
    compatible: isCompatibleDebuggerVersion(debuggerVersion, languageVersion, hostedDebugAdapterVersion, debugIntrospectionAbi, systemDebugMappingAbi, qemuDebugTargetVersion)
  };
}

export function isCompatibleDebuggerVersion(debuggerVersion: string, languageVersion: string, hostedDebugAdapterVersion: string, debugIntrospectionAbi: string, systemDebugMappingAbi: string, qemuDebugTargetVersion: string): boolean {
  const version = parseSemver(debuggerVersion);
  // Explicit WBL1.2/WBLDBG0.4.0 V1 pairing; retain truthful ABI metadata.
  const minimum = parseSemver('0.4.0');
  const maximum = parseSemver('0.4.1');
  if (!version || !minimum || !maximum) {
    return false;
  }
  return compareSemver(version, minimum) >= 0 &&
    compareSemver(version, maximum) < 0 &&
    languageVersion === '1.0' &&
    hostedDebugAdapterVersion === '1' &&
    debugIntrospectionAbi === '1' &&
    systemDebugMappingAbi === '1' &&
    qemuDebugTargetVersion === '1';
}

export async function discoverDebugger(settings: DebuggerSettings, trace?: (message: string) => void): Promise<DiscoveredDebugger | undefined> {
  for (const candidate of candidateDebuggers(settings)) {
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
    const version = parseDebuggerVersionOutput(`${result.stdout}${result.stderr}`);
    if (!version) {
      trace?.(`Rejected ${candidate.executable}: version output is not wbldbg output.`);
      continue;
    }
    if (!version.compatible) {
      trace?.(`Rejected ${candidate.executable}: wbldbg ${version.debuggerVersion}, language ${version.languageVersion}, introspection ABI ${version.debugIntrospectionAbi}, system-debug ABI ${version.systemDebugMappingAbi}, qemu target ${version.qemuDebugTargetVersion} are incompatible.`);
      continue;
    }
    return { candidate, version };
  }
  return undefined;
}

export async function probeExecutableVersion(executable: string, args: string[] = ['--version']): Promise<ToolVersionProbe> {
  try {
    const result = await runProcess(executable, args);
    if (result.code !== 0) {
      return { path: executable, found: false, error: `exit ${result.code}` };
    }
    const text = `${result.stdout}${result.stderr}`.trim();
    return { path: executable, found: true, versionLine: text.split(/\r?\n/)[0] ?? '' };
  } catch (error) {
    return { path: executable, found: false, error: error instanceof Error ? error.message : String(error) };
  }
}

export function debuggerLaunchArgs(): string[] {
  return ['--stdio'];
}

function executableName(): string {
  return process.platform === 'win32' ? 'wbldbg.exe' : 'wbldbg';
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
