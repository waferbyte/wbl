# SDK example

WBL 1.2 project; requires wblc 1.2.0 and its authenticated SDK resources. Use the signed SDK 2.0.0 final01 release.

Build from this directory:

```sh
wblc imports verify --project wbl.json
wblc build --project wbl.json
```

The build produces `build/app.o`, a native embedding object. Link it with a caller that supplies aligned context storage. Query `wbl_execution_context_size` and `wbl_execution_context_alignment` for this program; initialize the entire context to zero. Never reuse historical context sizes. Follow the native ABI 1 caller-provisioned journal and checked-stack/emergency-headroom requirements.

Target: `x86_64-freestanding`. Entry: `app.Start` (`set`) in `src/main.wbl`; its success completion supplies the process/target status. `wbl.json` uses the existing wbl-project-v1 schema. Source paths, target and output are separate. Build output and cache are disposable; retain source, manifest and generated wbl.lock. No machine-specific paths are required.

Open this folder in the qualified editor extension. Its existing Build Project, Verify Imports, and default WBL debugger configuration discover wbl.json. Firmware/freestanding debugging uses the qualified target environment. Literal-input normalization and import-hash maintenance are explicit editor commands; ordinary Save does not apply hash updates.

Exact import hashes authenticate raw source bytes. For project-owned dependency changes, run `wbl-imports check --project wbl.json`, then `wbl-imports plan --project wbl.json --out reviewed.json --json`. Review the plan and apply it with `wbl-imports apply --project wbl.json --plan reviewed.json --expect-plan PLAN_ID`; check again and rebuild. External updates require separate explicit consent; never modify SDK library sources. Use `wbl-imports recover --project wbl.json` for an interrupted hash transaction.

Initialization is create-only. Do not rename the destination during creation. After an interrupted creation, use `wblc init --recover DIRECTORY`. Conflicts are preserved; recovery refuses changed files. A private .wbl-init without a valid journal requires inspection rather than automatic deletion.
