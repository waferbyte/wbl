package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"waferbyte/sdk/developer-tools/wbldbg/dap"
)

const languageVersion = "1.0"
const adapterAPI = "hosted-debug-adapter 1"

func main() {
	var (
		stdio   bool
		version bool
		gdbPath string
		logFile string
		trace   bool
	)
	flags := flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	flags.BoolVar(&stdio, "stdio", false, "run the Debug Adapter Protocol server over stdio")
	flags.BoolVar(&version, "version", false, "print version information")
	flags.StringVar(&gdbPath, "gdb", "", "path to GNU gdb executable")
	flags.StringVar(&logFile, "log-file", "", "write adapter trace logs to this file")
	flags.BoolVar(&trace, "trace", false, "enable adapter/GDB trace logging to stderr or --log-file")
	flags.Usage = func() {
		fmt.Fprintf(flags.Output(), "usage: wbldbg [--stdio] [--gdb <path>] [--log-file <path>] [--trace]\n       wbldbg --version\n\nTargets: hosted, qemu-uefi, qemu-freestanding\n\n")
		flags.PrintDefaults()
	}
	if err := flags.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	if version {
		printVersion()
		return
	}
	if !stdio {
		// Default to stdio for editor/test convenience, but keep --stdio documented.
		stdio = true
	}
	if stdio {
		server := dap.NewServer(os.Stdin, os.Stdout, os.Stderr, dap.Options{GDBPath: gdbPath, Trace: trace, LogFile: logFile})
		if err := server.Serve(context.Background()); err != nil {
			fmt.Fprintf(os.Stderr, "wbldbg: %v\n", err)
			os.Exit(1)
		}
	}
}

func printVersion() {
	fmt.Printf("wbldbg %s\n", dap.Version)
	fmt.Printf("Waferbyte Language %s\n", languageVersion)
	fmt.Println(adapterAPI)
	fmt.Println("Debug Introspection ABI 1")
	fmt.Println("System Debug Mapping ABI 1")
	fmt.Println("qemu-debug-target 1")
}
