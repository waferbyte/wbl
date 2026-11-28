import * as fs from 'fs';
import * as path from 'path';

export interface FirmwareSettings {
  code?: string;
  vars?: string;
  candidates?: FirmwarePair[];
}

export interface FirmwarePair {
  code: string;
  vars: string;
  source: 'settings' | 'discovered';
}

export function discoverOVMF(settings: FirmwareSettings = {}): FirmwarePair | undefined {
  if ((settings.code && settings.code.trim() !== '') || (settings.vars && settings.vars.trim() !== '')) {
    const pair = {
      code: settings.code ?? '',
      vars: settings.vars ?? '',
      source: 'settings' as const
    };
    validateFirmwarePair(pair);
    return pair;
  }

  for (const pair of settings.candidates ?? defaultFirmwareCandidates()) {
    try {
      validateFirmwarePair(pair);
      return pair;
    } catch {
      // Keep discovery bounded and quiet; status commands report the final result.
    }
  }
  return undefined;
}

export function validateFirmwarePair(pair: FirmwarePair): void {
  if (!pair.code || !pair.vars) {
    throw new Error('UEFI firmware CODE and VARS paths are both required.');
  }
  const code = path.resolve(pair.code);
  const vars = path.resolve(pair.vars);
  if (code === vars) {
    throw new Error('UEFI firmware CODE and VARS must be distinct files.');
  }
  assertReadableFile(code, 'UEFI firmware CODE');
  assertReadableFile(vars, 'UEFI firmware VARS');
}

export function defaultFirmwareCandidates(): FirmwarePair[] {
  const pairs: Array<[string, string]> = [
    ['/usr/share/OVMF/OVMF_CODE.fd', '/usr/share/OVMF/OVMF_VARS.fd'],
    ['/usr/share/OVMF/OVMF_CODE_4M.fd', '/usr/share/OVMF/OVMF_VARS_4M.fd'],
    ['/usr/share/edk2/ovmf/OVMF_CODE.fd', '/usr/share/edk2/ovmf/OVMF_VARS.fd'],
    ['/usr/share/edk2-ovmf/x64/OVMF_CODE.fd', '/usr/share/edk2-ovmf/x64/OVMF_VARS.fd'],
    ['/usr/share/qemu/OVMF_CODE.fd', '/usr/share/qemu/OVMF_VARS.fd']
  ];
  return pairs.map(([code, vars]) => ({ code, vars, source: 'discovered' }));
}

function assertReadableFile(filePath: string, label: string): void {
  let stat: fs.Stats;
  try {
    stat = fs.statSync(filePath);
  } catch {
    throw new Error(`${label} file does not exist: ${filePath}`);
  }
  if (!stat.isFile()) {
    throw new Error(`${label} path is not a file: ${filePath}`);
  }
  try {
    fs.accessSync(filePath, fs.constants.R_OK);
  } catch {
    throw new Error(`${label} file is not readable: ${filePath}`);
  }
}
