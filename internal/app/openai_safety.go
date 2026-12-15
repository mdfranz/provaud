package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/mdfranz/provaud/internal/config"
	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/provider"
	"github.com/mdfranz/provaud/internal/provider/openai"
)

// LookupSafetyCases asks each target whether its organization owns the safety
// case id. Each target is independent: one failure does not stop the rest.
func LookupSafetyCases(ctx context.Context, targets []config.Target, id string, o Options) []model.CaseLookup {
	out := make([]model.CaseLookup, 0, len(targets))
	for _, t := range targets {
		out = append(out, lookupSafetyCase(ctx, t, id, o))
	}
	return out
}

func lookupSafetyCase(ctx context.Context, t config.Target, id string, o Options) model.CaseLookup {
	res := model.CaseLookup{Target: t.Name, Provider: t.Provider}
	fail := func(err error) model.CaseLookup {
		res.Result, res.Error = model.CaseError, err.Error()
		return res
	}
	if o.TargetOptions != nil {
		o = o.TargetOptions(t, o)
	}
	if t.Provider != "openai" {
		return fail(fmt.Errorf("target %s: provider %s has no safety case API", t.Name, t.Provider))
	}
	key, err := t.Credential("safety", o.Getenv)
	if err != nil {
		return fail(err)
	}
	log := o.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	oo := o.OpenAI
	oo.Transport, _ = wrapTransport(oo.Transport, log, t, o)
	c, err := openai.NewSafety(key, oo)
	if err != nil {
		return fail(err)
	}
	sc, err := c.SafetyCase(ctx, id)
	var apiErr *provider.APIError
	switch {
	case errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound:
		res.Result = model.CaseNotFound
		return res
	case errors.As(err, &apiErr) && apiErr.Status == http.StatusForbidden:
		return fail(fmt.Errorf("%w (the safety key needs Safety: Read)", err))
	case err != nil:
		return fail(err)
	}
	res.Result = model.CaseOwned
	res.Case = &model.SafetyCase{ID: sc.ID, SafetyIdentifier: sc.EntityIdentifier}
	if sc.CreatedAt > 0 {
		res.Case.CreatedAt = time.Unix(sc.CreatedAt, 0).UTC()
	}
	if sc.Notice != nil {
		res.Case.Notice = sc.Notice.Type
	}
	if sc.Reason != nil {
		res.Case.Reason = *sc.Reason
	}
	return res
}
