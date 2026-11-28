# Installation, coexistence and safe removal

Qualified host: Ubuntu 22.04.5 Linux x86-64, Python 3.10+ and normal Bash/libc utilities. Independently trusted GnuPG is required for public publisher authentication before downloaded code executes. Minimal hosted development needs no Go, Node, editor, C toolchain or emulator. Optional capabilities use the separate prerequisite profiles documented in PREREQUISITES.md.

Obtain the final01 archive, manager, verifier and canonical release manifest through the authorized handover. For public acquisition follow FINAL_VERIFICATION.md and the separately delivered verification instructions first. For owner-authorized private development use the exact final archive hash from the local authority record. Unsigned SHA256SUMS is not publisher authentication.

After authentication, set ARCHIVE and AUTHENTICATED_ARCHIVE_SHA256 from the verified release record, and choose an owned new SDK directory whose parent already exists:

```sh
python3 -B sdk-manager.py install --archive "$ARCHIVE" \
  --sha256 "$AUTHENTICATED_ARCHIVE_SHA256" --destination "$SDK"
python3 -B "$SDK/tools/verify-sdk.py" "$SDK"
export PATH="$SDK/bin:$PATH"
wblc --version
wblc init hello
cd hello
wbl-imports check --project wbl.json
wblc build --project wbl.json
./build/app
```

No administrator access, shell-startup modification or global installation occurs. Library discovery follows the selected compiler's adjacent library/. Explicit WBL_HOME overrides must identify a coherent SDK; avoid mixing versions. Choose paths containing supported Unicode/spaces with quoted arguments. Keep user projects outside the SDK root.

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
