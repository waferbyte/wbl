import * as fs from 'fs';
import * as path from 'path';
import { spawn } from 'child_process';

export interface ToolchainSettings {
  compilerPath?: string;
  sdkRoot?: string;
  env?: NodeJS.ProcessEnv;
  minimumCompilerVersion?: string;
}

export interface CompilerCandidate {
  executable: string;
  source: 'setting:compilerPath' | 'setting:sdkRoot' | 'env:WBL_HOME' | 'PATH';
}

export interface VersionInfo {
  raw: string;
  compilerVersion: string;
  languageVersion: string;
  compatible: boolean;
}

export interface DiscoveredCompiler {
  candidate: CompilerCandidate;
  version: VersionInfo;
}

export interface ProcessResult {
  code: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
}

export interface CancellationLike {
  isCancellationRequested: boolean;
  onCancellationRequested(callback: () => void): { dispose(): void };
}

export function candidateCompilers(settings: ToolchainSettings): CompilerCandidate[] {
  const env = settings.env ?? process.env;
  const candidates: CompilerCandidate[] = [];

  if (settings.compilerPath && settings.compilerPath.trim() !== '') {
    candidates.push({ executable: settings.compilerPath, source: 'setting:compilerPath' });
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

export async function discoverCompiler(settings: ToolchainSettings, trace?: (message: string) => void): Promise<DiscoveredCompiler | undefined> {
  const minimum = settings.minimumCompilerVersion ?? '1.0.0';
  for (const candidate of candidateCompilers(settings)) {
    if (candidate.source !== 'PATH' && !isExecutableFile(candidate.executable)) {
      trace?.(`Skipping ${candidate.source}: ${candidate.executable} is not executable.`);
      continue;
    }

    trace?.(`Trying ${candidate.source}: ${candidate.executable}`);
    let result: ProcessResult;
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

    const version = parseVersionOutput(`${result.stdout}${result.stderr}`, minimum);
    if (!version) {
      trace?.(`Rejected ${candidate.executable}: version output is not Waferbyte compiler output.`);
      continue;
    }
    if (!version.compatible) {
      trace?.(`Rejected ${candidate.executable}: extension 0.5 requires language 1.2/compiler >=1.2.0,<1.3.0; use extension 0.3.2 for legacy SDK 1.0.22.`);
      continue;
    }

    return { candidate, version };
  }
  return undefined;
}

export function parseVersionOutput(output: string, minimumCompilerVersion = '1.0.0'): VersionInfo | undefined {
  const compilerMatch = output.match(/(?:^|\n)wblc\s+(\d+\.\d+\.\d+)(?:\n|$)/);
  const languageMatch = output.match(/(?:^|\n)Waferbyte Language\s+(\d+\.\d+)(?:\n|$)/);
  if (!compilerMatch || !languageMatch) {
    return undefined;
  }

  const compilerVersion = compilerMatch[1];
  const languageVersion = languageMatch[1];
  return {
    raw: output,
    compilerVersion,
    languageVersion,
    compatible: isCompatibleCompilerVersion(compilerVersion, languageVersion, minimumCompilerVersion)
  };
}

export function isCompatibleCompilerVersion(compilerVersion: string, languageVersion: string, minimumCompilerVersion = '1.0.0'): boolean {
  if (languageVersion !== '1.2') {
    return false;
  }
  const compiler = parseSemver(compilerVersion);
  const minimum = parseSemver(minimumCompilerVersion);
  if (!compiler || !minimum) {
    return false;
  }
  if (compiler.major !== 1 || compiler.minor !== 2) {
    return false;
  }
  return compareSemver(compiler, minimum) >= 0;
}

export interface Semver {
  major: number;
  minor: number;
  patch: number;
}

export function parseSemver(version: string): Semver | undefined {
  const match = version.match(/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/);
  if (!match) {
    return undefined;
  }
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3])
  };
}

export function compareSemver(left: Semver, right: Semver): number {
  for (const key of ['major', 'minor', 'patch'] as const) {
    if (left[key] !== right[key]) {
      return left[key] - right[key];
    }
  }
  return 0;
}

export function runProcess(command: string, args: string[], cwd?: string, onSpawn?: (child: ReturnType<typeof spawn>) => void, env?: NodeJS.ProcessEnv): Promise<ProcessResult> {
  return runProcessCancellable(command, args, cwd, onSpawn, env);
}

export function runProcessCancellable(command: string, args: string[], cwd?: string, onSpawn?: (child: ReturnType<typeof spawn>) => void, env?: NodeJS.ProcessEnv, cancellation?: CancellationLike): Promise<ProcessResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd, env: env ? { ...process.env, ...env } : undefined, shell: false, windowsHide: true });
    onSpawn?.(child);
    let cancellationRegistration: { dispose(): void } | undefined;

    if (cancellation) {
      const kill = () => {
        if (!child.killed) {
          child.kill();
        }
      };
      if (cancellation.isCancellationRequested) {
        kill();
      } else {
        cancellationRegistration = cancellation.onCancellationRequested(kill);
      }
    }

    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];

    child.stdout.on('data', (chunk: Buffer) => stdout.push(chunk));
    child.stderr.on('data', (chunk: Buffer) => stderr.push(chunk));
    child.on('error', error => {
      cancellationRegistration?.dispose();
      reject(error);
    });
    child.on('close', (code, signal) => {
      cancellationRegistration?.dispose();
      resolve({
        code,
        signal,
        stdout: Buffer.concat(stdout).toString('utf8'),
        stderr: Buffer.concat(stderr).toString('utf8')
      });
    });
  });
}

function executableName(): string {
  return process.platform === 'win32' ? 'wblc.exe' : 'wblc';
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
