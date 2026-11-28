# SDK-05 Extension Dependency License Record

Runtime dependency:

| Package | Version | License |
| --- | --- | --- |
| `vscode-languageclient` | `8.1.0` | MIT |
| `vscode-languageserver-protocol` | `3.17.3` | MIT |
| `vscode-jsonrpc` | `8.1.0` | MIT |
| `vscode-languageserver-types` | `3.17.3` | MIT |
| `semver` | `7.8.5` | ISC |
| `minimatch` | `5.1.9` | ISC |

Development/package dependencies:

| Package | Version | License |
| --- | --- | --- |
| `esbuild` | `0.28.2` | MIT |
| `@vscode/vsce` | `4.1.1` | MIT |
| `yauzl` | `3.3.1` | MIT |
| `yazl` | `2.5.1` | MIT |

The packaged extension bundles runtime JavaScript with `esbuild`, excludes `node_modules`, and does not bundle `wblc`, `wblls`, compiler source, release archives, or SDK package artifacts.

The direct yauzl build dependency remains 3.3.1 for Node26 compatibility.
VSCE4.1.1 has its separate yauzl3.4.0 dependency. Its minimatch dependency is
parent-scoped to11.0.1 for GHSA-g3hv-75wg-m249; the runtime minimatch5.1.9 is
unchanged. esbuild0.28.2 and VSCE4.1.1 replace the vulnerable historical build
tools. The complete locked tree, actual bundled input graph and VSIX inventory
must be audited; devDependency labeling alone does not establish absence from
distributed code. No historical artifact or redistribution approval is changed.
