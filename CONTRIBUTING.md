# Contribute to WBL

A small correction to a confusing instruction, a runnable example or a minimal bug report is a good first contribution. Read open issues and search for an existing report. Describe one change and how another person can check it.

## Edit and check a hosted example

1. Install and select the signed SDK using the [first-program walkthrough](README.md#install-wbl-and-run-your-first-program). In GitHub, fork this repository to your own account.
2. Clone your fork with the HTTPS URL from its **Code** menu. Open the cloned directory in the same terminal where you selected the SDK.
3. Create a branch with `git switch -c clarify-hosted-example`.
4. Open `examples/x86_64-linux-hosted-basic/src/main.wbl`. The basic starter exits successfully without printing. To try a visible result, replace it with the complete greeting source in the walkthrough.
5. Enter the example with `cd examples/x86_64-linux-hosted-basic`. Run these commands together. The shell runs the program only after a successful import check and build.

```bash
wbl-imports check --project wbl.json &&
  wblc build --project wbl.json &&
  ./build/app
```

For the greeting, expect the application to print `hello world` and exit successfully. Document the expected result alongside a proposed example. Use `git status --short` to inspect changes. Keep build output and machine-local paths out of your patch.

6. Stage only the intended source and documentation. Run `git diff --cached --check` and read `git diff --cached`. Commit with a descriptive message, push your branch to your fork and open a pull request against `waferbyte/wbl` on `main`. Include the commands and results you observed.

## Source changes and release reconstruction

The public tree includes compiler implementation under `language/compiler-v3/`, libraries under `library/` and developer tools under `tools/`. Read the relevant module and component locks before proposing a change. Explain the behavior before and after and include a focused reproduction. For documentation-only edits, check referenced paths, commands, relative links and rendered Markdown.

[Source build instructions](docs/SOURCE_BUILDS.md) describe the pinned environment and how to reproduce unchanged release inputs. Matching an archive hash checks reproduction. For a modified component, build the affected component with its documented dependencies and exercise the changed behavior. Identify any checks you could not run. Maintainers review the diff and reproduction, request revisions where needed and handle separate qualification before a future release. Some release qualification harnesses are outside the public source.

## Report a problem

Include your OS and architecture, SDK and compiler versions, target, exact commands, smallest shareable source, expected result, actual stdout, stderr and exit status. For confusing documentation include the page, step and the point where you got stuck. Remove personal data and credentials. Report suspected vulnerabilities through [SECURITY.md](SECURITY.md).

Keep component licences, attribution and third-party notices with changes and redistributions. See [LICENSING.md](LICENSING.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Response times are best effort.

For an editor extension change, use the pinned Node and npm versions in [SOURCE_BUILDS.md](docs/SOURCE_BUILDS.md). In `tools/vscodium-extension/`, install locked dependencies with `npm ci --ignore-scripts --no-audit --no-fund`, then check the edited TypeScript and bundle with `npm run compile`. The public bundle includes packaging inputs. Full qualification also uses maintainer-held tests.
