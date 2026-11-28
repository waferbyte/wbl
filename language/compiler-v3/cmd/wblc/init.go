package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"waferbyte/wbl/compiler-v3/project"
)

const initUsage = `usage: wblc init [--name NAME] [--target TARGET] [--template basic|modules] [--source src/main.wbl] [--json] DIRECTORY
       wblc init --recover [--json] DIRECTORY
Create a new or empty directory project. Flags precede DIRECTORY. No files are overwritten.
Targets: x86_64-linux-hosted (default), x86_64-uefi, x86_64-freestanding.
Templates: basic (default, no imports), modules (authenticated project-owned dependencies).
Entry: app.Start/set. Parent directory must exist. No interactive input or network access.
Interrupted publication: --recover completes unchanged journaled files; conflicts are preserved.
`

func runInit(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(errOut)
	o := project.InitOptions{}
	fs.StringVar(&o.Name, "name", "", "project name (default: directory name)")
	fs.StringVar(&o.Target, "target", "", "qualified target")
	fs.StringVar(&o.Template, "template", "", "basic or modules")
	fs.StringVar(&o.Source, "source", "", "relative entry source (default: src/main.wbl)")
	recoverFlag := fs.Bool("recover", false, "recover interrupted creation")
	asJSON := fs.Bool("json", false, "machine-readable result or diagnostic")
	fs.Usage = func() { fmt.Fprint(errOut, initUsage) }
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return project.ExitConfig
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return project.ExitConfig
	}
	if *recoverFlag && (o != project.InitOptions{}) {
		fmt.Fprintln(errOut, "E-INIT-OPTIONS: recovery uses the recorded options")
		return project.ExitConfig
	}
	var result project.InitResult
	var err error
	if *recoverFlag {
		result, err = project.RecoverInitialization(fs.Arg(0))
	} else {
		result, err = project.Initialize(fs.Arg(0), o)
	}
	if err != nil {
		if *asJSON {
			json.NewEncoder(errOut).Encode(map[string]string{"code": codeFromError(err), "message": stripCode(err)})
		} else {
			fmt.Fprintln(errOut, err)
		}
		return project.ExitConfig
	}
	if *asJSON {
		if err = json.NewEncoder(out).Encode(result); err != nil {
			return project.ExitInternal
		}
	} else {
		fmt.Fprintf(out, "Created %s (%s, %s)\nBuild from that directory: wblc build --project wbl.json\n", result.Directory, result.Options.Target, result.Options.Template)
	}
	return 0
}
