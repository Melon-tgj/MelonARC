package config

import (
	"errors"
	"strings"
	"testing"
)

// The update fixture is reused: it has two declarations, comments, a trailing
// note and other sections, so a removal can be checked for touching exactly
// one line.

func TestRemoveSubscriptionDeletesOneLineAndKeepsTheRest(t *testing.T) {
	data := []byte(subscriptionUpdateFixture)
	updated, err := RemoveSubscription(data, "daily")
	if err != nil {
		t.Fatalf("remove: %v", err)
	}
	want := strings.Replace(string(data), "daily = https://example.com/daily interval=21600 # trailing note\n", "", 1)
	if string(updated) != want {
		t.Fatalf("the removal changed more than one line:\n%s", updated)
	}
	for _, keep := range []string{
		"# a comment that must survive", "# keep this note",
		"weekly = https://example.com/weekly", "FINAL,direct",
	} {
		if !strings.Contains(string(updated), keep) {
			t.Errorf("the removal lost %q:\n%s", keep, updated)
		}
	}
	cfg, err := Parse(updated)
	if err != nil {
		t.Fatalf("parse the edited text: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate the edited text: %v", err)
	}
	if len(cfg.Subscriptions) != 1 || cfg.Subscriptions[0].Name != "weekly" {
		t.Fatalf("subscriptions = %+v, want only weekly", cfg.Subscriptions)
	}
}

func TestRemoveSubscriptionReportsUnknownName(t *testing.T) {
	for name, tc := range map[string]struct {
		data string
		name string
	}{
		"unknown name": {subscriptionUpdateFixture, "ghost"},
		"no section":   {"[General]\nlog-level = error\n", "ghost"},
		"name in another section": {
			"[General]\nlog-level = error\n\n[Rule]\nFINAL,direct\n", "log-level",
		},
	} {
		t.Run(name, func(t *testing.T) {
			updated, err := RemoveSubscription([]byte(tc.data), tc.name)
			var missing *SubscriptionMissing
			if !errors.As(err, &missing) || updated != nil {
				t.Fatalf("err = %v, updated = %s, want a SubscriptionMissing without bytes", err, updated)
			}
			if missing.Name != tc.name {
				t.Fatalf("missing = %+v, want %q", missing, tc.name)
			}
		})
	}
}

// TestRemoveSubscriptionRejectsAReferencedDeclaration covers the config layer's
// own guard: removing the line would leave a rule pointing at a vanished group,
// and the edit refuses the text instead of handing a broken candidate to the
// caller. The daemon reports these references before it even prepares the text.
func TestRemoveSubscriptionRejectsAReferencedDeclaration(t *testing.T) {
	data := []byte(`[General]
[Subscription]
airport = https://example.com/list

[Rule]
FINAL,airport
`)
	updated, err := RemoveSubscription(data, "airport")
	if err == nil || updated != nil {
		t.Fatalf("err = %v, updated = %s, want a refusal", err, updated)
	}
	if !strings.Contains(err.Error(), "unknown policy or outbound") {
		t.Fatalf("the refusal did not name the dangling rule: %v", err)
	}
}
