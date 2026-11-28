import * as fs from 'fs';
import * as path from 'path';

export type WblTarget = 'hosted' | 'qemu-uefi' | 'qemu-freestanding';

export interface WblProjectManifest {
  schema?: string;
  name?: string;
  root?: string;
  module?: string;
  target?: string;
  profile?: string;
  output?: string;
}

export interface WblDebugConfiguration {
  type?: string;
  request?: 'launch' | 'attach';
  name?: string;
  target?: WblTarget | string;
  project?: string;
  projectRoot?: string;
  program?: string;
  cwd?: string;
  sourceMap?: string;
  buildBeforeDebug?: boolean;
  stopOnEntry?: boolean;
  args?: string[];
  gdbPath?: string;
  qemuPath?: string;
  firmwareCode?: string;
  firmwareVars?: string;
  memory?: string | number;
  processId?: number;
  host?: string;
  port?: number;
  debugKernel?: string;
  debugServer?: number;
  __wblDebuggerPath?: string;
}

export interface ResolvedProject {
  manifestPath: string;
  projectRoot: string;
  manifest: WblProjectManifest;
}

export interface ResolvedBuild {
  args: string[];
  cwd: string;
  program: string;
  sourceMap: string;
  target: WblTarget;
}

export const dirtyDebugMessage = 'Save modified WBL files before starting a Waferbyte debug build.';

export function readProjectManifest(manifestPath: string): ResolvedProject {
  const absolute = path.resolve(manifestPath);
  const raw = fs.readFileSync(absolute, 'utf8');
  const manifest = JSON.parse(raw) as WblProjectManifest;
  return {
    manifestPath: absolute,
    projectRoot: path.dirname(absolute),
    manifest
  };
}

export function targetFromProjectTarget(projectTarget: string | undefined): WblTarget | undefined {
  switch (projectTarget) {
  case 'x86_64-linux-hosted':
  case 'hosted':
  case 'linux-hosted':
    return 'hosted';
  case 'x86_64-uefi':
  case 'qemu-uefi':
    return 'qemu-uefi';
  case 'x86_64-freestanding':
  case 'qemu-freestanding':
    return 'qemu-freestanding';
  default:
    return undefined;
  }
}

export function projectTargetForDebugTarget(target: WblTarget): string {
  switch (target) {
  case 'hosted':
    return 'x86_64-linux-hosted';
  case 'qemu-uefi':
    return 'x86_64-uefi';
  case 'qemu-freestanding':
    return 'x86_64-freestanding';
  }
}

export function inferDebugTarget(configTarget: string | undefined, manifest: WblProjectManifest): WblTarget {
  const explicit = targetFromProjectTarget(configTarget);
  if (explicit) {
    return explicit;
  }
  const inferred = targetFromProjectTarget(manifest.target);
  if (inferred) {
    return inferred;
  }
  throw new Error(`Unsupported or missing Waferbyte target ${JSON.stringify(manifest.target)}.`);
}

export function shouldBuildBeforeDebug(config: WblDebugConfiguration): boolean {
  return config.buildBeforeDebug !== false;
}

export function resolveProgramPath(project: ResolvedProject, config: WblDebugConfiguration): string {
  if (config.program && config.program.trim() !== '') {
    return path.resolve(project.projectRoot, config.program);
  }
  if (!project.manifest.output || project.manifest.output.trim() === '') {
    throw new Error('wbl.json does not declare an output path; set program in launch.json.');
  }
  return path.resolve(project.projectRoot, project.manifest.output);
}

export function sourceMapPathForProgram(program: string, explicitSourceMap?: string, projectRoot?: string): string {
  if (explicitSourceMap && explicitSourceMap.trim() !== '') {
    return path.resolve(projectRoot ?? process.cwd(), explicitSourceMap);
  }
  return `${program}.wblmap`;
}

export function buildArgsForDebug(project: ResolvedProject, target: WblTarget, outputProgram: string): string[] {
  const args = ['build', '--project', project.manifestPath, '--profile', 'debug', '--out', outputProgram];
  if (target === 'qemu-uefi' || target === 'qemu-freestanding') {
    args.push('--debug-rendezvous', 'qemu');
  }
  return args;
}

export function resolveBuild(project: ResolvedProject, config: WblDebugConfiguration): ResolvedBuild {
  const target = inferDebugTarget(config.target, project.manifest);
  const program = resolveProgramPath(project, config);
  return {
    target,
    program,
    sourceMap: sourceMapPathForProgram(program, config.sourceMap, project.projectRoot),
    cwd: config.cwd ? path.resolve(project.projectRoot, config.cwd) : project.projectRoot,
    args: buildArgsForDebug(project, target, program)
  };
}

export function normalizeMemory(value: string | number | undefined): string | undefined {
  if (value === undefined || value === '') {
    return undefined;
  }
  if (typeof value === 'number') {
    if (!Number.isInteger(value) || value <= 0 || value > 1048576) {
      throw new Error('QEMU memory must be a positive MiB integer.');
    }
    return `${value}M`;
  }
  const trimmed = value.trim();
  if (/^\d+$/.test(trimmed)) {
    return `${trimmed}M`;
  }
  if (/^\d+[mMgG]$/.test(trimmed)) {
    return trimmed;
  }
  throw new Error('QEMU memory must be an integer MiB value or a simple M/G size such as 128M.');
}

export function debuggerTargetLabel(target: WblTarget): string {
  switch (target) {
  case 'hosted':
    return 'Hosted';
  case 'qemu-uefi':
    return 'UEFI / QEMU';
  case 'qemu-freestanding':
    return 'Freestanding / QEMU';
  }
}

export function defaultDebugName(target: WblTarget): string {
  return `Waferbyte: Debug ${debuggerTargetLabel(target)}`;
}

export function launchConfiguration(project: ResolvedProject, config: WblDebugConfiguration, build: ResolvedBuild): WblDebugConfiguration {
  const launch: WblDebugConfiguration = {
    ...config,
    type: 'wbl',
    request: 'launch',
    name: config.name || defaultDebugName(build.target),
    target: build.target,
    program: build.program,
    cwd: build.cwd,
    project: project.manifestPath,
    projectRoot: project.projectRoot,
    sourceMap: build.sourceMap,
    stopOnEntry: config.stopOnEntry === true,
    args: Array.isArray(config.args) ? config.args.slice() : []
  };
  const memory = normalizeMemory(config.memory);
  if (memory) {
    launch.memory = memory;
  }
  return launch;
}

export function attachConfiguration(config: WblDebugConfiguration): WblDebugConfiguration {
  const target = targetFromProjectTarget(config.target) ?? 'hosted';
  const attach: WblDebugConfiguration = {
    ...config,
    type: 'wbl',
    request: 'attach',
    name: config.name || `Waferbyte: Attach ${debuggerTargetLabel(target)}`,
    target
  };
  if (!attach.projectRoot && config.project) {
    attach.projectRoot = path.basename(config.project) === 'wbl.json' ? path.dirname(path.resolve(config.project)) : path.resolve(config.project);
  }
  if (target.startsWith('qemu-')) {
    attach.host = config.host || '127.0.0.1';
  }
  return attach;
}

export function isSystemTarget(target: WblTarget): boolean {
  return target === 'qemu-uefi' || target === 'qemu-freestanding';
}

export function sidecarSourceMapExists(program: string, sourceMap?: string): boolean {
  return fs.existsSync(sourceMap || `${program}.wblmap`);
}
