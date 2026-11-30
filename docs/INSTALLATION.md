# Installation, coexistence and safe removal

Qualified host: Ubuntu 22.04.5 Linux x86-64, Python 3.10+ and normal Bash/libc utilities. Independently trusted GnuPG is required for public publisher authentication before downloaded code executes. Minimal hosted development needs no Go, Node, editor, C toolchain or emulator. Optional capabilities use the separate prerequisite profiles documented in PREREQUISITES.md.

Follow the [signed SDK installation and first-program walkthrough](../README.md#install-wbl-and-run-your-first-program). It downloads the twelve required files, authenticates the release and selects one installation. The four source archives are also available from the public release.

The SDK installs in an ordinary user directory. Ubuntu package installation is the only step that needs administrative rights. Library discovery follows the selected compiler's adjacent library/. Explicit WBL_HOME overrides must identify a coherent SDK; avoid mixing versions. Choose paths containing supported Unicode/spaces with quoted arguments. Keep user projects outside the SDK root.

Upgrade by installing beside the old SDK and deliberately selecting its bin directory/editor SDK root. No in-place overwrite or automatic old-version deletion is supported. Query the manifest SHA-256 from the trusted installed authority for verification/removal:

```sh
python3 -B "$SDK/tools/sdk-manager.py" verify "$SDK" \
  --expect-manifest "$AUTHENTICATED_SDK_MANIFEST_SHA256"
python3 -B sdk-manager.py uninstall "$SDK" \
  --expect-manifest "$AUTHENTICATED_SDK_MANIFEST_SHA256"
```

Uninstall refuses modified or unrelated files. It never deletes external projects. Interrupted installation/removal leaves identified staging/quarantine for explicit inspection; never guess-delete user files. Existing destinations/symlink ancestors are refused. Use an owned local filesystem with the qualified renameat2/fsync semantics.

```sh
python3 -B "$SDK/tools/sdk-manager.py" doctor \
  --sdk-root "$SDK" --profile minimal --json
```
