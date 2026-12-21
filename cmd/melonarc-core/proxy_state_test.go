package main

import (
	"context"
	"fmt"
	"testing"

	"github.com/melon-tgj/melonarc/internal/api"
	"github.com/melon-tgj/melonarc/internal/config"
	"github.com/melon-tgj/melonarc/internal/rules"
	"github.com/melon-tgj/melonarc/internal/sysproxy"
)

// fixedProxyStatus is a controller stand-in with a fixed runtime answer. It
// lets the state computation be tested without a desktop proxy to write to.
type fixedProxyStatus struct{ status sysproxy.Status }

func (f fixedProxyStatus) Status() sysproxy.Status { return f.status }

// TestSystemProxyStatePrecedence pins the order in which the four states are
// chosen. A retained, unrecoverable takeover is the one a user must not miss,
// so it wins over a pending restart and an applied takeover; a pending restart
// wins over a takeover that is still in force; applied wins over the config
// value, because it describes what actually happened this run.
func TestSystemProxyStatePrecedence(t *testing.T) {
	tests := []struct {
		name       string
		configured bool
		pending    []string
		status     sysproxy.Status
		want       string
	}{
		{
			name:   "off by default",
			status: sysproxy.Status{},
			want:   api.SystemProxyOff,
		},
		{
			name:       "configured but not applied",
			configured: true,
			status:     sysproxy.Status{},
			want:       api.SystemProxyConfigured,
		},
		{
			name:       "applied this run",
			configured: true,
			status:     sysproxy.Status{Applied: true},
			want:       api.SystemProxyApplied,
		},
		{
			name:       "pending restart beats applied",
			configured: true,
			pending:    []string{"http-listen", "system-proxy"},
			status:     sysproxy.Status{Applied: true},
			want:       api.SystemProxyPendingRestart,
		},
		{
			name:       "unrelated pending restart does not win",
			configured: true,
			pending:    []string{"http-listen"},
			status:     sysproxy.Status{Applied: true},
			want:       api.SystemProxyApplied,
		},
		{
			name:       "recovery failure wins over everything",
			configured: true,
			pending:    []string{"system-proxy"},
			status:     sysproxy.Status{Applied: true, RecoveryFailed: true, Detail: "record kept"},
			want:       api.SystemProxyRecoveryFailed,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			state := &daemonState{proxyStatus: fixedProxyStatus{status: tc.status}}
			got := state.systemProxyStateView(tc.configured, tc.pending)
			if got.State != tc.want {
				t.Errorf("state = %q, want %q (%+v)", got.State, tc.want, got)
			}
			if got.Configured != tc.configured {
				t.Errorf("configured = %t, want %t", got.Configured, tc.configured)
			}
			if got.Applied != tc.status.Applied {
				t.Errorf("applied = %t, want %t", got.Applied, tc.status.Applied)
			}
			if got.RecoveryFailed != tc.status.RecoveryFailed || got.Detail != tc.status.Detail {
				t.Errorf("recovery = (%t, %q), want (%t, %q)",
					got.RecoveryFailed, got.Detail, tc.status.RecoveryFailed, tc.status.Detail)
			}
		})
	}
}

// TestConfigWithoutProxyStatusIsOff keeps a daemon built without a controller
// (a test, or a platform where none was made) honest: it reports nothing
// applied rather than guessing from the configured value.
func TestConfigWithoutProxyStatusIsOff(t *testing.T) {
	cfg, err := config.Parse([]byte("[General]\nhttp-listen = 127.0.0.1:7890\n[Rule]\nFINAL,DIRECT\n"))
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	state := &daemonState{cfg: cfg}
	view := state.Config(context.Background())
	if view.SystemProxyState.State != api.SystemProxyOff || view.SystemProxyState.Applied {
		t.Fatalf("state = %+v", view.SystemProxyState)
	}
}

func TestConfigCarriesRoutingSummary(t *testing.T) {
	cfg, err := config.Parse([]byte("[General]\nlog-level = info\n[Proxy]\nproxy = ss,1.1.1.1,443,aes-128-gcm,pass\n[Rule]\nFINAL,proxy\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	program, err := compileRules(cfg, nil, testLogger())
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	state := &daemonState{cfg: cfg, program: program}
	view := state.Config(context.Background())
	if view.RoutingSummary == nil || !view.RoutingSummary.HasFinal || view.RoutingSummary.DefaultTarget != "proxy" {
		t.Fatalf("routing_summary = %+v", view.RoutingSummary)
	}

	noFinal, err := config.Parse([]byte("[General]\nlog-level = info\n[Rule]\nDOMAIN,example.com,DIRECT\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := noFinal.Validate(); err == nil {
		t.Fatal("config without FINAL should not validate")
	}
}

func TestConfigWithoutFINALReportsNoDefault(t *testing.T) {
	program, err := rules.Compile(rules.Options{Rules: []*rules.Rule{{
		Kind: rules.KindDomain, Payload: "example.com", Target: "DIRECT", Source: "config", Line: 1,
	}}})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	state := &daemonState{program: program, cfg: &config.Config{}}
	view := state.Config(context.Background())
	if view.RoutingSummary == nil || view.RoutingSummary.HasFinal || view.RoutingSummary.DefaultTarget != "" {
		t.Fatalf("routing_summary = %+v", view.RoutingSummary)
	}
}

func TestConfigRoutingSummaryIndependentFromRulePagination(t *testing.T) {
	const totalRules = 206
	rs := make([]*rules.Rule, 0, totalRules)
	for i := 0; i < totalRules-1; i++ {
		rs = append(rs, &rules.Rule{Kind: rules.KindDomain, Payload: fmt.Sprintf("d%d.example.com", i), Target: "DIRECT", Source: "config", Line: i + 1})
	}
	rs = append(rs, &rules.Rule{Kind: rules.KindFinal, Target: "proxy", Source: "config", Line: totalRules})
	program, err := rules.Compile(rules.Options{Rules: rs})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	state := &daemonState{program: program, cfg: &config.Config{}}
	view := state.Config(context.Background())
	if view.RoutingSummary == nil || !view.RoutingSummary.HasFinal || view.RoutingSummary.DefaultTarget != "proxy" {
		t.Fatalf("routing_summary = %+v", view.RoutingSummary)
	}
	page := state.Rules(context.Background(), 0, 200)
	if page.Total != 206 || page.Offset != 0 || page.Limit != 200 || len(page.Rules) != 200 {
		t.Fatalf("page total=%d offset=%d limit=%d len=%d", page.Total, page.Offset, page.Limit, len(page.Rules))
	}
	if page.Version != 0 {
		t.Fatalf("version = %d, want 0 before any install", page.Version)
	}
	last := state.Rules(context.Background(), 200, 200)
	if last.Total != 206 || last.Offset != 200 || last.Limit != 200 || len(last.Rules) != 6 {
		t.Fatalf("last page total=%d offset=%d limit=%d len=%d", last.Total, last.Offset, last.Limit, len(last.Rules))
	}
	if len(last.Rules) == 0 || last.Rules[len(last.Rules)-1].Type != "FINAL" || last.Rules[len(last.Rules)-1].Index != 205 {
		t.Fatalf("last rule = %+v", last.Rules)
	}
	// Two pages together are exactly the 206 global indices, with no overlap:
	// the page is a slice of the compiled snapshot, not a renumbered copy.
	seen := make(map[int]bool, 206)
	for _, group := range [][]api.RuleView{page.Rules, last.Rules} {
		for _, r := range group {
			if seen[r.Index] {
				t.Fatalf("index %d appears on both pages", r.Index)
			}
			seen[r.Index] = true
		}
	}
	if len(seen) != totalRules {
		t.Fatalf("saw %d distinct indices, want %d", len(seen), totalRules)
	}
	for i := 0; i < totalRules; i++ {
		if !seen[i] {
			t.Fatalf("missing global index %d", i)
		}
	}
	if page.Rules[199].Index != 199 || last.Rules[0].Index != 200 {
		t.Fatalf("page boundary = %d/%d", page.Rules[199].Index, last.Rules[0].Index)
	}
	one := state.Rules(context.Background(), 205, 1)
	if one.Offset != 205 || len(one.Rules) != 1 || one.Rules[0].Index != 205 || one.Rules[0].Type != "FINAL" {
		t.Fatalf("one = %+v", one)
	}
	if one.Version != page.Version {
		t.Fatalf("version changed within one snapshot: %d vs %d", one.Version, page.Version)
	}
	past := state.Rules(context.Background(), 999, 200)
	if past.Total != 206 || past.Offset != 999 || past.Rules == nil || len(past.Rules) != 0 {
		t.Fatalf("past end = %+v", past)
	}
	if past.Version != page.Version {
		t.Fatalf("empty page version = %d, want %d", past.Version, page.Version)
	}
}

func TestRulesVersionChangesOnReloadInstall(t *testing.T) {
	build := func(target string) *rules.Program {
		t.Helper()
		p, err := rules.Compile(rules.Options{Rules: []*rules.Rule{
			{Kind: rules.KindDomain, Payload: "a.example.com", Target: "DIRECT", Source: "config", Line: 1},
			{Kind: rules.KindFinal, Target: target, Source: "config", Line: 2},
		}})
		if err != nil {
			t.Fatalf("compile: %v", err)
		}
		return p
	}
	p1 := build("proxy-a")
	p2 := build("proxy-b")
	state := &daemonState{program: p1, cfg: &config.Config{}}
	before := state.Rules(context.Background(), 0, 0)
	if before.Version != 0 {
		t.Fatalf("initial version = %d", before.Version)
	}
	state.install(stateSnapshot{program: p2, cfg: &config.Config{}})
	after := state.Rules(context.Background(), 0, 0)
	if after.Version != 1 {
		t.Fatalf("version after install = %d, want 1", after.Version)
	}
	if len(after.Rules) != 2 || after.Rules[1].Target != "proxy-b" {
		t.Fatalf("rules after install = %+v", after.Rules)
	}
	// Same program pointer means no snapshot change.
	state.install(stateSnapshot{program: p2, cfg: &config.Config{}})
	same := state.Rules(context.Background(), 0, 0)
	if same.Version != 1 {
		t.Fatalf("version after same install = %d, want 1", same.Version)
	}
	// Walk pages across a reload: page 0 comes from one snapshot, page 1 from
	// the next. The version difference is what lets a client discard the first
	// page instead of showing a mixture of two rule sets.
	first := state.Rules(context.Background(), 0, 1)
	state.install(stateSnapshot{program: build("proxy-c"), cfg: &config.Config{}})
	second := state.Rules(context.Background(), 1, 1)
	if first.Version != 1 || second.Version != 2 {
		t.Fatalf("versions across reload = %d/%d, want 1/2", first.Version, second.Version)
	}
	if len(second.Rules) != 1 || second.Rules[0].Index != 1 || second.Rules[0].Target != "proxy-c" {
		t.Fatalf("page after reload = %+v", second.Rules)
	}
}
