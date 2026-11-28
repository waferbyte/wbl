#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const yauzl = require('yauzl');
const yazl = require('yazl');

const root = path.resolve(__dirname, '..');
const pkg = require(path.join(root, 'package.json'));
const localVsce = path.join(root, 'node_modules', '.bin', process.platform === 'win32' ? 'vsce.cmd' : 'vsce');
const outDir = path.join(root, 'build', 'vsix');
const outPath = path.join(outDir, `${pkg.name}-${pkg.version}.vsix`);
const rawPath = path.join(outDir, `.${pkg.name}-${pkg.version}.raw.vsix`);

let completed = require.main !== module;
if (require.main === module) {
  if (!fs.existsSync(localVsce)) {
    console.error('VSIX packaging requires the locked local @vscode/vsce dependency.');
    process.exit(1);
  }
  // A stalled dependency must not silently turn an unsettled Promise into exit0.
  process.once('beforeExit', () => {
    if (!completed) {
      console.error('VSIX normalization did not complete; no successful package was produced.');
      process.exitCode = 1;
    }
  });
  main().then(() => {completed = true;}).catch(error => {
    completed = true;
    console.error(error && error.stack ? error.stack : error);
    process.exitCode = 1;
  });
}
module.exports = {readZipEntries, normalizeZip};

async function main() {
  fs.mkdirSync(outDir, { recursive: true });

  const result = spawnSync(localVsce, ['package', '--no-dependencies', '--out', rawPath], {
    cwd: root,
    encoding: 'utf8',
    shell: false
  });

  process.stdout.write(result.stdout || '');
  process.stderr.write(result.stderr || '');
  if (result.status !== 0) {
    process.exit(result.status === null ? 1 : result.status);
  }

  await normalizeZip(rawPath, outPath);
  fs.rmSync(rawPath, { force: true });
  console.log(`Normalized deterministic VSIX: ${outPath}`);
}

function readZipEntries(filePath) {
  return new Promise((resolve, reject) => {
    yauzl.open(filePath, { lazyEntries: true }, (openErr, zip) => {
      if (openErr) {
        reject(openErr);
        return;
      }
      const entries = [];
      zip.on('entry', entry => {
        if (/\/$/.test(entry.fileName)) {
          zip.readEntry();
          return;
        }
        zip.openReadStream(entry, (streamErr, stream) => {
          if (streamErr) {
            reject(streamErr);
            return;
          }
          const chunks = [];
          stream.on('data', chunk => chunks.push(chunk));
          stream.on('error', reject);
          stream.on('end', () => {
            entries.push({ name: entry.fileName, data: Buffer.concat(chunks) });
            zip.readEntry();
          });
        });
      });
      zip.on('end', () => resolve(entries));
      zip.on('error', reject);
      zip.readEntry();
    });
  });
}

async function normalizeZip(source, destination) {
  // ZIP DOS dates use local time while UTC extra fields use epoch time.
  // Pin both encodings in this build process, independent of the user's TZ.
  process.env.TZ = 'UTC';
  const entries = await readZipEntries(source);
  entries.sort((left, right) => left.name.localeCompare(right.name));
  const zip = new yazl.ZipFile();
  const fixed = new Date('2000-01-01T00:00:00Z');
  for (const entry of entries) {
    zip.addBuffer(entry.data, entry.name, { mtime: fixed, mode: 0o100644 });
  }
  zip.end();
  await new Promise((resolve, reject) => {
    const out = fs.createWriteStream(destination);
    zip.outputStream.pipe(out);
    zip.outputStream.on('error', reject);
    out.on('error', reject);
    out.on('close', resolve);
  });
}
