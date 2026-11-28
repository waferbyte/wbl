# Waferbyte Language and SDK

WBL 1.2 and SDK 2.0.0 final01 are qualified on Ubuntu 22.04.5 Linux x86-64. The compiler targets hosted Linux, UEFI and freestanding x86-64. Compiler 1.2.0, WBLLS 0.6.0, WBLDBG 0.4.0, the editor extension 0.9.0 and wbl-imports 1.0.2 use Tooling API 1 and native descriptor ABI 1.

Shree Nigam Sahasrara Private Limited publishes this release under the supplied component licences. Download the signed SDK and matching source from the [WBL 1.2 / SDK 2.0.0 final01](https://github.com/waferbyte/wbl/releases/tag/wbl-1.2-sdk-2.0.0-final01) release.

## Verify, install and run

Compare the full primary fingerprint `337EE58859C68FF3BBAA871F1AF448D251524E3F` on the [Waferbyte website](https://waferbyte.com/docs/wbl-1.2/installation/#publisher-verification) and the [official Waferbyte GitHub record](https://gist.github.com/waferbyte/83d4c4b0ea0dfe0cd2df9d6c353b3cdd). Both provide the public certificate. Follow the [verification and installation commands](https://waferbyte.com/docs/wbl-1.2/installation/#publisher-verification), then [create a project and print your first greeting](https://waferbyte.com/learn/quickstart/#first-program). The signed manifest identifies `WBL-SDK-2.0.0-stable-1`, sequence 1. The publisher signs release metadata and artifacts with OpenPGP. The Git tag identifies the source assembly.

The hosted profile needs Bash, Python 3.10 or later and an owned filesystem. Obtain GnuPG from independently trusted Ubuntu packages for acquisition. Go, GCC, Node.js, GDB, QEMU and a graphical editor are optional for ordinary hosted work. Other host architectures and operating systems remain outside this qualification.

## Rebuild and redistribute

The four release attachments contain the exact matching source for the binaries and installer. Each is byte-identical to its copy in the SDK’s `sources/` directory. The signed release covers `RELEASE_LICENSE_INVENTORY.json`, which records the source digests and file inventories. GitHub also generates tag snapshots of this assembled repository. Use the four named source packages to reconstruct the released components. Their extracted source is organized under `language/`, `tools/`, `publisher-verification/` and `packaging/`. Follow [source build instructions](docs/SOURCE_BUILDS.md), component locks and [the source inventory](manifests/CORRESPONDING_SOURCE.json).

The compiler implementation, developer tools, extension and SDK scripts use MPL-2.0. The native runtime, public libraries and executable examples use Apache-2.0. The specification and documentation use CC-BY-4.0. Authors choose the licence for their own application source. Keep applicable runtime, third-party notices and corresponding source with redistributions. See [licensing](LICENSING.md), [third-party notices](THIRD_PARTY_NOTICES.md) and [application and source notices](notices/CORRESPONDING_SOURCE_AND_APPLICATIONS.md). Frozen SDK documents describe the earlier packaging checkpoint. The signed manifest and the current verification instructions identify this signing edition.

For ordinary correspondence or a confidential security report, email [siliconlegis@gmail.com](mailto:siliconlegis@gmail.com). The publisher monitors this mailbox. Access is limited to the owner and authorized handlers. Support is best effort, with no response-time guarantee. Use [GitHub Issues](https://github.com/waferbyte/wbl/issues) for ordinary bugs that can be reported publicly. See [ordinary issues](CONTRIBUTING.md), [security reports](SECURITY.md) and [qualified limitations](docs/LIMITATIONS.md).
