#!/usr/bin/env node
'use strict';

const esbuild = require('esbuild');
const path = require('path');
const fs = require('fs');

const root = path.resolve(__dirname, '..');

const result = esbuild.buildSync({
  entryPoints: [path.join(root, 'src/extension.ts')],
  bundle: true,
  platform: 'node',
  format: 'cjs',
  external: ['vscode'],
  outfile: path.join(root, 'out/extension.js'),
  sourcemap: false,
  metafile: true,
  logLevel: 'silent'
});
// Retain the actual bundle input graph for distribution/license qualification.
// The metadata stays outside the VSIX through the existing out/** exclusion.
fs.writeFileSync(path.join(root, 'out/extension.meta.json'), JSON.stringify(result.metafile, null, 2) + '\n');
