import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { DiscoveredCompiler, runProcess } from './toolchain';
import { DiscoveredLanguageServer } from './languageServer';
import { DiscoveredDebugger } from './debuggerTool';

// Exact immutable frontend authority for this RC component tuple.
const expectedToolingSource = {
  "compilerCommit": "69aa436bf402d43c02bad40bd5055a10bd096830",
  "compilerTree": "c748437d318c7e6d1b4ce03abefde55c54f3be69",
  "archiveSHA256": "9b395d1d4efb21e96bb625f036dd8deeb31a2346fea829d5c8ba1ae8423f0a0d",
  "moduleManifestSHA256": "b534bf28305cab87f331d734b1ad4b37e33b5b76589c8303d1b3cdbfd470ea16",
  "lexerSHA256": "40440c509c8be0667f876e7b035b9f0507197fd3f80e5c058080d3d76d8b67e4",
  "parserSHA256": "8bd1f91e7050a2bea2e94020f57d5ff31a4ad754aad0d51f304fcf52527c6051",
  "toolingAPI": "1"
};
const expectedBinaries: Record<string, string> = {
  "wblc": "122f9436a3467aa6ff815f3813a6eea357f5714ee750e244d7493d779cf474a6",
  "wblls": "07c1f4fdfe55c99d6478c85e6f8bfde1b5348dbeacc85171229549bc20cebe6e",
  "wbldbg": "c8ed0b9688fe7796b4003956acff6abc6a5227a58056566914c82472859c863e",
  "wbl-imports": "8ac4d0a3d4469f671b4cf5ff65ccb0d9596a582fd299078b240c861ffe3111f7"
};

export function validateDebuggerIdentity(debuggerTool: DiscoveredDebugger, sdkRoot?: string): void {
  const hash = crypto.createHash('sha256').update(fs.readFileSync(debuggerTool.candidate.executable)).digest('hex');
  if (hash !== 'c8ed0b9688fe7796b4003956acff6abc6a5227a58056566914c82472859c863e') {
    throw new Error('Selected debugger is not the authenticated RC WBLDBG 0.4.0 V1 candidate binary.');
  }
  if (sdkRoot?.trim()) {
    const root = fs.realpathSync(sdkRoot);
    const manifest = JSON.parse(fs.readFileSync(path.join(root, 'SDK_MANIFEST.json'), 'utf8'));
    if (manifest.sdkVersion !== '2.0.0' || manifest.components?.wbldbg?.sha256 !== hash ||
        fs.realpathSync(path.join(root, 'bin/wbldbg')) !== fs.realpathSync(debuggerTool.candidate.executable)) {
      throw new Error('Debugger selection does not match the configured RC SDK2.0.0 identity.');
    }
  }
}

// The 0.9 candidate deliberately supports the successor lane only. Legacy
// installations remain usable with the unchanged 0.3.2 extension and 0.1.5 LS.
export async function validateWorkspaceCompatibility(compiler: DiscoveredCompiler, server?: DiscoveredLanguageServer, sdkRoot?: string, debuggerTool?: DiscoveredDebugger): Promise<void> {
  if (compiler.version.languageVersion !== '1.2' || (server && server.version.languageVersion !== compiler.version.languageVersion)) {
    throw new Error('Mixed language lanes: select SDK 2.0.0/compiler 1.2.0/WBLLS 0.6.0; use extension 0.3.2 for SDK 1.0.22.');
  }
  if (compiler.version.compilerVersion !== '1.2.0' ||
      (server && (server.version.serverVersion !== '0.6.0' || server.version.toolingApiVersion !== '1'))) {
    throw new Error('Experimental SDK2 requires compiler1.2.0/WBLLS0.6.0/Tooling API1; no component fallback.');
  }
  for (const [name, executable] of [['wblc', compiler.candidate.executable], ['wblls', server?.candidate.executable]]) {
    if (executable) {
      const hash = crypto.createHash('sha256').update(fs.readFileSync(executable)).digest('hex');
      if (hash !== expectedBinaries[name!]) {
        throw new Error(`Selected ${name} is not the authenticated RC SDK2 component binary.`);
      }
    }
  }
  const result = await runProcess(compiler.candidate.executable, ['tooling-info', '--json']);
  if (result.code !== 0) {
    throw new Error('Selected compiler tooling-info failed; no fallback compiler was selected.');
  }
  const info = JSON.parse(result.stdout);
  if (info.schema !== 'wbl-tooling-info-v1' || info.languageVersion !== '1.2' ||
      info.compilerVersion !== compiler.version.compilerVersion || String(info.toolingApiVersion) !== '1') {
    throw new Error('Selected compiler version/Tooling API metadata disagree; require language 1.2 and Tooling API 1.');
  }
  if (debuggerTool) {
    validateDebuggerIdentity(debuggerTool, sdkRoot);
  }
  if (!sdkRoot?.trim()) {
    return; // Exact authenticated explicit paths are supported; no SDK package identity claimed.
  }
  const root = fs.realpathSync(sdkRoot);
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'SDK_MANIFEST.json'), 'utf8'));
  if (manifest.schema !== 'waferbyte-sdk-manifest-v1' || manifest.sdkVersion !== '2.0.0' ||
      manifest.components?.language?.version !== '1.2' || String(manifest.abis?.toolingApi) !== '1' ||
      String(manifest.abis?.debugIntrospectionAbi) !== '1' || String(manifest.abis?.systemDebugMappingAbi) !== '1') {
    throw new Error('SDK manifest does not describe the SDK 2.0.0 RC component candidate/language 1.2/V1 ABI lane; use extension 0.4.0 with SDK 1.1.0.');
  }
  const source = manifest.toolingSource;
  if (!source || !/^[0-9a-f]{40}$/.test(source.compilerCommit) || source.compilerCommit !== manifest.compilerSourceCommit ||
      !/^[0-9a-f]{40}$/.test(source.compilerTree) || !/^[0-9a-f]{64}$/.test(source.parserSHA256) ||
      !/^[0-9a-f]{64}$/.test(source.archiveSHA256) || String(source.toolingAPI) !== '1') {
    throw new Error('SDK shared Tooling API source pin is missing or mismatched; rebuild from the immutable language release.');
  }
  for (const [key, expected] of Object.entries(expectedToolingSource)) {
    if (String(source[key]) !== String(expected)) {
      throw new Error(`SDK compiler source identity ${key} does not match the authenticated strict-PAER candidate frontend.`);
    }
  }
  for (const [name, version] of [['wblc', '1.2.0'], ['wblls', '0.6.0'], ['wbldbg', '0.4.0'], ['vscodiumExtension', '0.9.0'], ['importMaintenance', '1.0.2']]) {
    if (manifest.components?.[name]?.version !== version) {
      throw new Error(`SDK component ${name} does not match the RC SDK 2.0.0 compatibility policy.`);
    }
  }
  const libraryIndex = manifest.resources?.libraryIndex;
  if (libraryIndex?.path !== 'library/LIBRARY_INDEX.json' ||
      libraryIndex.sha256 !== 'd3891e2c8f607396ab5f806b33410cd39e44a8753633e883d8dcd6a6e6bc84de') {
    throw new Error('SDK library index metadata does not match the authenticated SDK 2.0.0 contracts.');
  }
  const libraryRoot = fs.realpathSync(path.join(root, 'library'));
  const indexPath = fs.realpathSync(path.join(root, libraryIndex.path));
  const indexBytes = fs.readFileSync(indexPath);
  if (crypto.createHash('sha256').update(indexBytes).digest('hex') !== libraryIndex.sha256) {
    throw new Error('SDK library index bytes do not match the authenticated SDK 2.0.0 contracts.');
  }
  const index = JSON.parse(indexBytes.toString('utf8'));
  if (index.schema !== 'wbl-library-index-v1' || index.languageVersion !== '1.1' || !Array.isArray(index.libraries)) {
    throw new Error('SDK library index schema/language metadata are invalid.');
  }
  for (const library of index.libraries) {
    const file = fs.realpathSync(path.resolve(libraryRoot, library.path));
    if (!file.startsWith(libraryRoot + path.sep) ||
        crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex') !== library.sha256) {
      throw new Error(`SDK library ${library.name} source does not match its authenticated identity.`);
    }
  }
  for (const name of ['wblc', 'wblls', 'wbldbg', 'wbl-imports']) {
    const component = manifest.components[name === 'wbl-imports' ? 'importMaintenance' : name];
    if (component.path !== `bin/${name}` || !/^[0-9a-f]{64}$/.test(component.sha256)) {
      throw new Error(`SDK component ${name} has invalid path/hash metadata.`);
    }
    const file = fs.realpathSync(path.join(root, component.path));
    const selected = name === 'wblc' ? compiler.candidate.executable : name === 'wblls' ? server?.candidate.executable : name === 'wbldbg' ? debuggerTool?.candidate.executable : undefined;
    if (selected && fs.realpathSync(selected) !== file) {
      throw new Error(`Selected ${name} is outside the configured SDK; select a coherent SDK root or explicit tool paths.`);
    }
    const hash = crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
    if (hash !== component.sha256 || hash !== expectedBinaries[name]) {
      throw new Error(`SDK ${name} binary does not match its authenticated component identity.`);
    }
  }
}
