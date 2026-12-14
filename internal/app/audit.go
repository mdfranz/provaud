package app

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/mdfranz/provaud/internal/config"
	"github.com/mdfranz/provaud/internal/model"
)

func checkExpectedOrg(t config.Target, actual string) error {
	if t.ExpectOrgID == "" {
		return nil
	}
	if actual == "" {
		return fmt.Errorf("target %s: expect_org_id is set, but provider %s does not report an organization ID", t.Name, t.Provider)
	}
	if actual != t.ExpectOrgID {
		return fmt.Errorf("target %s: credential reached org %q, expected %q", t.Name, actual, t.ExpectOrgID)
	}
	return nil
}

// AuditTarget audits a single target, dispatching by its provider.
func AuditTarget(ctx context.Context, t config.Target, th model.Thresholds, o Options) (model.Report, error) {
	if o.TargetOptions != nil {
		o = o.TargetOptions(t, o)
	}
	switch t.Provider {
	case "openrouter":
		return AuditOpenRouter(ctx, t, th, o)
	case "anthropic":
		return AuditAnthropic(ctx, t, th, o)
	case "openai":
		return AuditOpenAI(ctx, t, th, o)
	default:
		return model.Report{}, fmt.Errorf("target %s: unsupported provider %q", t.Name, t.Provider)
	}
}

// AuditTargets audits each target independently. One target's failure is
// recorded in its TargetResult without stopping subsequent targets.
func AuditTargets(ctx context.Context, targets []config.Target, th model.Thresholds, o Options) model.MultiReport {
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	log := o.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	results := make([]model.TargetResult, 0, len(targets))
	for _, t := range targets {
		report, err := AuditTarget(ctx, t, th, o)
		if err != nil {
			log.Error("target audit failed", "target", t.Name, "provider", t.Provider, "error", err.Error())
			results = append(results, model.TargetResult{
				Target:   t.Name,
				Provider: t.Provider,
				Error:    err.Error(),
			})
			continue
		}
		results = append(results, model.TargetResult{
			Target:   t.Name,
			Provider: t.Provider,
			Report:   &report,
		})
	}
	return model.MultiReport{
		GeneratedAt: now().UTC(),
		Targets:     results,
	}
}
