package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	runner := flag.Bool("runner", false, "receive the temporary test handoff in a GitHub-hosted Linux job")
	flag.Parse()
	if !*runner {
		flag.Usage()
		return
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, limit := context.WithTimeout(ctx, 42*time.Minute)
	defer limit()
	return runLinux(ctx, os.Stdin)
}
