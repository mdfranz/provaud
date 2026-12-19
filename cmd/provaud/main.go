// Command provaud audits LLM provider accounts. It only reads.
package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/mdfranz/provaud/internal/cli"
	"github.com/mdfranz/provaud/internal/tui"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	var code int
	if len(os.Args) > 1 && os.Args[1] == "tui" {
		// The terminal UI is a sibling front end of cli; neither imports the other.
		code = tui.Main(ctx, os.Args[2:], tui.Env{Getenv: os.Getenv, Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr})
	} else {
		code = cli.Run(ctx, os.Args[1:], cli.Env{Getenv: os.Getenv, Stdout: os.Stdout, Stderr: os.Stderr})
	}
	stop()
	os.Exit(code)
}
