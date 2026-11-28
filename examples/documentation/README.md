# Maintained complete documentation programs

Every .wbl file here is a complete hosted program with entry app.Start/set and
expected exit0. All are compiler-verified in debug, checked and release profiles
using the installed SDK. They cover quoted UTF-8 lengths, direct literal/expression
arguments, strict non-return SET restoration, physical links, live Variable Views
and authenticated installed-library imports. They print no text.

With the selected SDK bin directory on PATH, create a project outside the SDK and
copy a chosen example into its generated entry source:

```sh
wblc init example-demo
cp "$SDK/examples/documentation/utf8.wbl" example-demo/src/main.wbl
cd example-demo
wblc build --project wbl.json
./build/app
```

Use each .wbl filename in turn. This project workflow supplies installed-library
discovery; direct-source CLI imports have their separate source-path contract.
Keep installed SDK examples read-only and build in your own project copy.
