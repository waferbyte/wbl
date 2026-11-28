package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"waferbyte/sdk/developer-tools/importmaint"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	os.Exit(importmaint.Run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}
