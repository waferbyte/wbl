export const languageServerConfigurationKeys = [
  'waferbyte.compilerPath',
  'waferbyte.sdkRoot',
  'waferbyte.languageServerPath',
  'waferbyte.languageServer.trace'
];

export function languageServerRestartReason(changedKeys: string[]): string | undefined {
  for (const key of languageServerConfigurationKeys) {
    if (changedKeys.includes(key)) {
      return key;
    }
  }
  return undefined;
}
