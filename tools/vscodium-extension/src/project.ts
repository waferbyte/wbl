import * as fs from 'fs';
import * as path from 'path';

export function findNearestProjectManifest(startPath: string, workspaceRoots: string[] = []): string | undefined {
  const absoluteStart = path.resolve(startPath);
  const startDirectory = directoryForSearchStart(absoluteStart);
  const stopRoot = workspaceRootForPath(startDirectory, workspaceRoots);
  let current = startDirectory;

  for (;;) {
    const manifest = path.join(current, 'wbl.json');
    if (fs.existsSync(manifest) && fs.statSync(manifest).isFile()) {
      return manifest;
    }

    if (stopRoot && samePath(current, stopRoot)) {
      return undefined;
    }

    const parent = path.dirname(current);
    if (samePath(parent, current)) {
      return undefined;
    }
    current = parent;
  }
}

export function workspaceRootForPath(filePath: string, workspaceRoots: string[]): string | undefined {
  const normalized = path.resolve(filePath);
  const roots = workspaceRoots
    .map(root => path.resolve(root))
    .filter(root => pathContains(root, normalized))
    .sort((a, b) => b.length - a.length);
  return roots[0];
}

export function pathContains(root: string, candidate: string): boolean {
  const relative = path.relative(path.resolve(root), path.resolve(candidate));
  return relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative));
}

function directoryForSearchStart(startPath: string): string {
  try {
    const stat = fs.statSync(startPath);
    return stat.isDirectory() ? startPath : path.dirname(startPath);
  } catch {
    return path.extname(startPath) ? path.dirname(startPath) : startPath;
  }
}

function samePath(left: string, right: string): boolean {
  return path.resolve(left) === path.resolve(right);
}
