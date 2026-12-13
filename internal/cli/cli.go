// Package cli parses arguments and formats results.
package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/mdfranz/provaud/internal/app"
	"github.com/mdfranz/provaud/internal/config"
	"github.com/mdfranz/provaud/internal/logging"
)

const usage = "usage: provaud audit openrouter"

// Env is the process environment, injectable for tests.
type Env struct {
	Getenv         func(string) string
	Stdout, Stderr io.Writer
	// App overrides collection dependencies in tests.
	App app.Options
}

// Run executes a command and returns the process exit code.
func Run(ctx context.Context, args []string, env Env) int {
	if len(args) != 2 || args[0] != "audit" || args[1] != "openrouter" {
		_, _ = fmt.Fprintln(env.Stderr, usage)
		return 2
	}
	if err := auditOpenRouter(ctx, env); err != nil {
		_, _ = fmt.Fprintln(env.Stderr, "provaud:", err)
		return 1
	}
	return 0
}

func auditOpenRouter(ctx context.Context, env Env) (err error) {
	path, err := logging.Path(env.Getenv)
	if err != nil {
		return err
	}
	log, closer, err := logging.Open(path, env.Getenv("PROVAUD_LOG_LEVEL"))
	if err != nil {
		return err
	}
	defer func() { _ = closer.Close() }() // records are written unbuffered
	log = log.With("run_id", logging.NewRunID())
	log.Info("run started")
	defer func() {
		if err != nil {
			log.Error("run finished", "outcome", "error", "error", err.Error())
			return
		}
		log.Info("run finished", "outcome", "ok")
	}()

	o := env.App
	o.Getenv, o.Log = env.Getenv, log
	inv, err := app.CollectOpenRouter(ctx, config.OpenRouter(), o)
	if err != nil {
		return err
	}
	// Interim summary; findings and formats arrive with the audit checks.
	workspaces := fmt.Sprint(len(inv.Workspaces))
	if inv.Coverage.Partial {
		workspaces = "not listable"
	}
	if _, err := fmt.Fprintf(env.Stdout, "target: %s\nworkspaces: %s\nkeys: %d\n", inv.Target, workspaces, len(inv.Keys)); err != nil {
		return err
	}
	if inv.Coverage.Partial {
		_, err = fmt.Fprintln(env.Stdout, "PARTIAL COVERAGE:", inv.Coverage.Reason)
	}
	return err
}
