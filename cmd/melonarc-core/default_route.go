package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/melon-tgj/melonarc/internal/api"
	"github.com/melon-tgj/melonarc/internal/config"
	"github.com/melon-tgj/melonarc/internal/inbound"
)

func (r *reloader) previewDefaultRoute(_ context.Context, req api.DefaultRoutePreviewRequest) (api.DefaultRoutePreviewView, error) {
	if r.path == "" {
		return api.DefaultRoutePreviewView{}, api.Conflict("config_not_file_backed",
			"this daemon was started without a configuration file, so the default route cannot be previewed")
	}
	target, err := config.NormalizeFinalTarget(req.Target)
	if err != nil {
		return api.DefaultRoutePreviewView{}, api.BadRequest("invalid_default_route_target", err.Error())
	}
	data, err := os.ReadFile(r.path)
	if err != nil {
		return api.DefaultRoutePreviewView{}, api.Unprocessable("config_not_readable", err.Error())
	}
	preview, err := config.PreviewFinalTarget(data)
	if err != nil {
		return api.DefaultRoutePreviewView{}, api.Unprocessable("default_route_not_editable", err.Error())
	}
	if conflict := defaultRoutePreviewConflict(preview); conflict != nil {
		return api.DefaultRoutePreviewView{}, conflict
	}
	cfg, err := config.Parse(data)
	if err != nil {
		return api.DefaultRoutePreviewView{}, api.Unprocessable("config_not_valid", err.Error())
	}
	if !knownDefaultRouteTarget(cfg, target) {
		return api.DefaultRoutePreviewView{}, api.NotFound("unknown_default_route_target",
			fmt.Sprintf("target %q is not a policy group, outbound or built-in action", target))
	}
	if _, _, err := config.EditFinalTarget(data, config.FinalTargetPatch{Target: target}); err != nil {
		return api.DefaultRoutePreviewView{}, api.Unprocessable("default_route_not_editable", err.Error())
	}
	return api.DefaultRoutePreviewView{
		Version:        preview.Version,
		CurrentTarget:  preview.CurrentTarget,
		Target:         target,
		FrontRuleCount: preview.FrontRuleCount,
	}, nil
}

func (r *reloader) applyDefaultRoute(ctx context.Context, req api.DefaultRouteApplyRequest) (api.DefaultRouteApplyView, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.path == "" {
		return api.DefaultRouteApplyView{}, api.Conflict("config_not_file_backed",
			"this daemon was started without a configuration file, so the default route cannot be changed")
	}
	target, err := config.NormalizeFinalTarget(req.Target)
	if err != nil {
		return api.DefaultRouteApplyView{}, api.BadRequest("invalid_default_route_target", err.Error())
	}
	currentTarget, err := config.NormalizeFinalTarget(req.CurrentTarget)
	if err != nil {
		return api.DefaultRouteApplyView{}, api.BadRequest("invalid_default_route_target", err.Error())
	}
	original, err := os.ReadFile(r.path)
	if err != nil {
		return api.DefaultRouteApplyView{}, api.Unprocessable("config_not_readable", err.Error())
	}
	preview, err := config.PreviewFinalTarget(original)
	if err != nil {
		return api.DefaultRouteApplyView{}, api.Unprocessable("default_route_not_editable", err.Error())
	}
	if conflict := defaultRoutePreviewConflict(preview); conflict != nil {
		return api.DefaultRouteApplyView{}, conflict
	}
	if preview.Version != strings.TrimSpace(req.Version) || preview.CurrentTarget != currentTarget {
		return api.DefaultRouteApplyView{}, api.Conflict("config_changed",
			"the configuration changed since it was previewed; read it again and preview the default route again")
	}
	originalCfg, err := config.Parse(original)
	if err != nil {
		return api.DefaultRouteApplyView{}, api.Unprocessable("config_not_valid", err.Error())
	}
	if !knownDefaultRouteTarget(originalCfg, target) {
		return api.DefaultRouteApplyView{}, api.NotFound("unknown_default_route_target",
			fmt.Sprintf("target %q is not a policy group, outbound or built-in action", target))
	}
	if preview.CurrentTarget == target {
		return api.DefaultRouteApplyView{
			Target:  target,
			Applied: false,
			Summary: r.state.routingSummaryView(r.state.snapshot().program),
		}, nil
	}

	updated, changed, err := config.EditFinalTarget(original, config.FinalTargetPatch{Target: target})
	if err != nil {
		return api.DefaultRouteApplyView{}, api.Unprocessable("default_route_not_editable", err.Error())
	}
	if !changed {
		return api.DefaultRouteApplyView{
			Target:  target,
			Applied: false,
			Summary: r.state.routingSummaryView(r.state.snapshot().program),
		}, nil
	}
	abs, err := filepath.Abs(r.path)
	if err != nil {
		return api.DefaultRouteApplyView{}, api.Unprocessable("default_route_not_editable", err.Error())
	}
	cfg, err := config.Parse(updated)
	if err != nil {
		return api.DefaultRouteApplyView{}, api.Unprocessable("default_route_not_editable", err.Error())
	}
	if err := cfg.Validate(); err != nil {
		return api.DefaultRouteApplyView{}, api.Unprocessable("default_route_not_editable", err.Error())
	}
	cfg.Path, cfg.BaseDir = abs, filepath.Dir(abs)
	if r.subs != nil {
		if err := r.subs.Import(ctx, cfg); err != nil {
			return api.DefaultRouteApplyView{}, api.Unprocessable("default_route_apply_failed",
				fmt.Sprintf("%v\nthe previous configuration is still in force", err))
		}
	}
	program, err := compileRules(cfg, r.datasets, r.logger)
	if err != nil {
		return api.DefaultRouteApplyView{}, api.Unprocessable("default_route_apply_failed",
			fmt.Sprintf("%v\nthe previous configuration is still in force", err))
	}
	resolver, err := buildResolver(cfg)
	if err != nil {
		return api.DefaultRouteApplyView{}, api.Unprocessable("default_route_apply_failed",
			fmt.Sprintf("%v\nthe previous configuration is still in force", err))
	}
	dialers, err := buildDialers(cfg, resolver, r.logger)
	if err != nil {
		return api.DefaultRouteApplyView{}, api.Unprocessable("default_route_apply_failed",
			fmt.Sprintf("%v\nthe previous configuration is still in force", err))
	}
	warnUnusableProtocols(cfg, r.logger)
	registry, err := buildRegistry(cfg, dialers)
	if err != nil {
		return api.DefaultRouteApplyView{}, api.Unprocessable("default_route_apply_failed",
			fmt.Sprintf("%v\nthe previous configuration is still in force", err))
	}
	committed := false
	defer func() {
		if !committed {
			registry.Close()
		}
	}()
	router, err := inbound.NewPolicyRouter(registry, dialers)
	if err != nil {
		return api.DefaultRouteApplyView{}, api.Unprocessable("default_route_apply_failed",
			fmt.Sprintf("%v\nthe previous configuration is still in force", err))
	}
	next := stateSnapshot{
		cfg: cfg, program: program, registry: registry,
		resolver: resolver, dialers: dialers,
	}
	startGroups(r.ctx, registry, r.logger)

	r.state.commitMu.Lock()
	err = config.CheckFileVersion(abs, original)
	if err == nil {
		err = config.ReplaceFile(abs, original, updated)
	}
	if err != nil {
		r.state.commitMu.Unlock()
		if errors.Is(err, config.ErrConfigChanged) {
			return api.DefaultRouteApplyView{}, api.Conflict("config_changed",
				"the configuration changed since it was previewed; read it again and preview the default route again")
		}
		return api.DefaultRouteApplyView{}, api.Unprocessable("config_not_written", err.Error())
	}
	if r.beforeCommit != nil {
		r.beforeCommit()
	}
	if err := config.CheckFileVersion(abs, updated); err != nil {
		r.state.commitMu.Unlock()
		if errors.Is(err, config.ErrConfigChanged) {
			return api.DefaultRouteApplyView{}, api.Conflict("config_changed",
				"the configuration changed since it was previewed; read it again and preview the default route again")
		}
		return api.DefaultRouteApplyView{}, api.Unprocessable("config_not_written", err.Error())
	}
	var replaced stateSnapshot
	var dropped []string
	if r.defaultRouteCommitErr != nil {
		err = r.defaultRouteCommitErr
	} else {
		replaced, dropped, err = r.commitLocked(next, router)
	}
	r.state.commitMu.Unlock()
	if err != nil {
		if r.beforeRollback != nil {
			r.beforeRollback()
		}
		if rollbackErr := rollbackDefaultRoute(abs, original, updated); rollbackErr != nil {
			return api.DefaultRouteApplyView{}, api.Unprocessable("default_route_apply_failed",
				fmt.Sprintf("%v; the file was changed and could not be restored automatically: %v", err, rollbackErr))
		}
		return api.DefaultRouteApplyView{}, api.Unprocessable("default_route_apply_failed",
			fmt.Sprintf("%v\nthe previous configuration is still in force", err))
	}
	committed = true
	if replaced.registry != nil {
		replaced.registry.Close()
	}
	if replaced.dialers != nil && replaced.dialers != dialers {
		replaced.dialers.Disown()
	}
	r.level.Set(logLevel(cfg.General.LogLevel))
	r.logger.Info("default route changed", "current", currentTarget, "target", target, "path", cfg.Path)
	for _, detail := range dropped {
		r.logger.Warn("a pinned policy member did not survive the default route change", "detail", detail)
	}
	r.state.recordReload(abs, true, fmt.Sprintf("default route %s -> %s", currentTarget, target))
	return api.DefaultRouteApplyView{
		Target:  target,
		Applied: true,
		Summary: r.state.routingSummaryView(program),
	}, nil
}

func defaultRoutePreviewConflict(preview config.FinalTargetPreview) error {
	switch {
	case !preview.HasFinal:
		return api.Conflict("default_route_missing_final",
			"the configuration has no FINAL rule; add one before choosing a default route")
	case preview.FinalRuleCount != 1:
		return api.Conflict("default_route_ambiguous_final",
			"the configuration has more than one FINAL rule; edit the file so there is exactly one")
	case !preview.FinalIsLast:
		return api.Conflict("default_route_final_not_last",
			"the FINAL rule is not the last rule; edit the file so FINAL is last")
	}
	return nil
}

func knownDefaultRouteTarget(cfg *config.Config, target string) bool {
	if strings.EqualFold(target, config.TargetDirect) || strings.EqualFold(target, config.TargetReject) {
		return true
	}
	for _, proxy := range cfg.Proxies {
		if proxy.Name == target {
			return true
		}
	}
	for _, group := range cfg.Groups {
		if group.Name == target {
			return true
		}
	}
	for _, sub := range cfg.Subscriptions {
		if sub.Name == target {
			return true
		}
	}
	return false
}

func rollbackDefaultRoute(path string, original, updated []byte) error {
	current, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read the configuration for rollback: %w", err)
	}
	if !bytes.Equal(current, updated) {
		return errors.New("the configuration changed again; automatic rollback was skipped")
	}
	return config.ReplaceFile(path, updated, original)
}
