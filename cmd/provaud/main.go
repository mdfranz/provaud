// Command provaud audits LLM provider accounts. It only reads.
package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/mdfranz/provaud/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := cli.Run(ctx, os.Args[1:], cli.Env{Getenv: os.Getenv, Stdout: os.Stdout, Stderr: os.Stderr})
	stop()
	os.Exit(code)
}
