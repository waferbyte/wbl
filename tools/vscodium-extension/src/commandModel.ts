import * as path from 'path';

export const dirtyDocumentMessage = 'Save the WBL file before running this compiler command. Live unsaved-buffer analysis is provided by wblls.';

export function isWblSourcePath(filePath: string): boolean {
  return path.extname(filePath).toLowerCase() === '.wbl';
}

export function compilerVersionArgs(): string[] {
  return ['--version'];
}

export function checkCurrentFileArgs(filePath: string, moduleAlias = 'app', manifestPath?: string): string[] {
  // imports verify performs the compiler's full semantic analysis with project
  // source/library resolution. Standalone check has no project-source provider.
  return manifestPath ? ['imports', 'verify', '--project', manifestPath] : ['check', '--module', moduleAlias, filePath];
}

export function hashCurrentFileArgs(filePath: string): string[] {
  return ['hash', filePath];
}

export function buildProjectArgs(manifestPath: string): string[] {
  return ['build', '--project', manifestPath];
}

export function verifyImportsArgs(manifestPath: string): string[] {
  return ['imports', 'verify', '--project', manifestPath];
}

export function tokensArgs(filePath: string): string[] {
  return ['tokens', filePath];
}

export function astArgs(filePath: string): string[] {
  return ['ast', filePath];
}

export function hirArgs(filePath: string, moduleAlias = 'app'): string[] {
  return ['hir', '--module', moduleAlias, filePath];
}

export function irArgs(filePath: string, moduleAlias = 'app'): string[] {
  return ['ir', '--module', moduleAlias, filePath];
}
