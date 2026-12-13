// Package app orchestrates collection. It returns data and never prints.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/mdfranz/provaud/internal/config"
	"github.com/mdfranz/provaud/internal/logging"
	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/provider/openrouter"
)

// Options carries dependencies. Zero values select production defaults.
type Options struct {
	Getenv     func(string) string
	Log        *slog.Logger
	OpenRouter openrouter.Options
}

// Inventory is everything collected from one OpenRouter target.
type Inventory struct {
	Target     string                 `json:"target"`
	Coverage   model.Coverage         `json:"coverage"`
	Workspaces []openrouter.Workspace `json:"workspaces"`
	Keys       []openrouter.Key       `json:"keys"`
}

// CollectOpenRouter lists workspaces and their keys. It returns either a
// complete inventory for the coverage it reports, or an error.
func CollectOpenRouter(ctx context.Context, t config.Target, o Options) (Inventory, error) {
	key, err := t.Credential("management", o.Getenv)
	if err != nil {
		return Inventory{}, err
	}
	log := o.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	ro := o.OpenRouter
	ro.Transport = logging.Transport{Base: ro.Transport, Log: log.With("target", t.Name, "provider", t.Provider)}
	c := openrouter.New(key, ro)

	inv := Inventory{Target: t.Name, Workspaces: []openrouter.Workspace{}, Keys: []openrouter.Key{}}
	ws, err := c.Workspaces(ctx)
	var apiErr *openrouter.APIError
	switch {
	case errors.As(err, &apiErr) && apiErr.Status == http.StatusForbidden:
		inv.Coverage = model.Coverage{
			Partial: true,
			Reason:  "cannot list workspaces; only this credential's own or default workspace is covered (" + apiErr.Message + ")",
		}
		keys, err := c.Keys(ctx, "")
		if err != nil {
			return Inventory{}, err
		}
		inv.Keys = append(inv.Keys, keys...)
	case err != nil:
		return Inventory{}, err
	case len(ws) == 0:
		return Inventory{}, errors.New("openrouter: no workspaces returned")
	default:
		inv.Workspaces = ws
		for _, w := range ws {
			keys, err := c.Keys(ctx, w.ID)
			if err != nil {
				return Inventory{}, fmt.Errorf("workspace keys: %w", err)
			}
			inv.Keys = append(inv.Keys, keys...)
		}
	}
	return inv, nil
}
