package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"waferbyte/sdk/developer-tools/wblls/server"
)

func main() {
	var compiler string
	var logFile string
	var trace bool
	var showVersion bool
	var showHelp bool
	var stdio bool
	flags := flag.NewFlagSet("wblls", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&compiler, "compiler", "", "path to a compatible wblc executable")
	flags.StringVar(&logFile, "log-file", "", "write logs to this file instead of stderr")
	flags.BoolVar(&trace, "trace", false, "enable trace logging to stderr or --log-file")
	flags.BoolVar(&stdio, "stdio", false, "run Language Server Protocol over stdio")
	flags.BoolVar(&showVersion, "version", false, "print version and exit")
	flags.BoolVar(&showHelp, "help", false, "print help and exit")
	if err := flags.Parse(os.Args[1:]); err != nil {
		usage(os.Stderr)
		os.Exit(2)
	}
	if showHelp {
		usage(os.Stdout)
		return
	}
	if showVersion {
		fmt.Println("wblls " + server.Version)
		fmt.Println("Waferbyte Language 1.2")
		fmt.Println("Tooling API 1")
		return
	}
	if !stdio && flags.NArg() > 0 {
		usage(os.Stderr)
		os.Exit(2)
	}
	logw := io.Writer(os.Stderr)
	var logCloser io.Closer
	if logFile != "" {
		f, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			fmt.Fprintf(os.Stderr, "wblls: open log file: %v\n", err)
			os.Exit(2)
		}
		logw = f
		logCloser = f
	}
	if logCloser != nil {
		defer logCloser.Close()
	}
	s := server.New(server.Options{CompilerPath: compiler, Trace: trace, Log: logw})
	if err := s.Run(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(logw, "wblls: %v\n", err)
		os.Exit(1)
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: wblls [--stdio] [--compiler <path>] [--log-file <path>] [--trace]")
	fmt.Fprintln(w, "       wblls --version")
	fmt.Fprintln(w, "       wblls --help")
}
