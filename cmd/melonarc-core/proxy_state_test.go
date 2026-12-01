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
	rs := make([]*rules.Rule, 0, 206)
	for i := 0; i < 205; i++ {
		rs = append(rs, &rules.Rule{Kind: rules.KindDomain, Payload: fmt.Sprintf("d%d.example.com", i), Target: "DIRECT", Source: "config", Line: i + 1})
	}
	rs = append(rs, &rules.Rule{Kind: rules.KindFinal, Target: "proxy", Source: "config", Line: 206})
	program, err := rules.Compile(rules.Options{Rules: rs})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	state := &daemonState{program: program, cfg: &config.Config{}}
	view := state.Config(context.Background())
	if view.RoutingSummary == nil || !view.RoutingSummary.HasFinal || view.RoutingSummary.DefaultTarget != "proxy" {
		t.Fatalf("routing_summary = %+v", view.RoutingSummary)
	}
	page := state.Rules(context.Background(), 200)
	if page.Total != 206 || page.Limit != 200 || len(page.Rules) != 200 {
		t.Fatalf("page total=%d limit=%d len=%d", page.Total, page.Limit, len(page.Rules))
	}
}
