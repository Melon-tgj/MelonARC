package config

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

// A configuration with two declarations, comments and other sections. The
// update edit must touch exactly one line and keep everything else in place.
const subscriptionUpdateFixture = `[General]
# a comment that must survive
log-level = error

[Subscription]
# keep this note
daily = https://example.com/daily interval=21600 # trailing note
weekly = https://example.com/weekly

[Rule]
FINAL,direct
`

func TestEditExistingSubscriptionReplacesOneLineAndKeepsTheRest(t *testing.T) {
	data := []byte(subscriptionUpdateFixture)
	patch := SubscriptionPatch{
		Name: "daily", URL: "https://example.com/new", Interval: 12 * time.Hour,
	}
	updated, changed, err := EditExistingSubscription(data, patch)
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if !changed {
		t.Fatal("a different declaration must report changed")
	}
	if !strings.Contains(string(updated), "daily = https://example.com/new interval=43200 # trailing note") {
		t.Fatalf("the declaration line lost its key, comment or new values:\n%s", updated)
	}
	for _, keep := range []string{
		"# a comment that must survive", "# keep this note",
		"weekly = https://example.com/weekly", "FINAL,direct",
	} {
		if !strings.Contains(string(updated), keep) {
			t.Errorf("the update lost %q:\n%s", keep, updated)
		}
	}
	before := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	after := strings.Split(strings.TrimSuffix(string(updated), "\n"), "\n")
	if len(before) != len(after) {
		t.Fatalf("line count = %d, want %d:\n%s", len(after), len(before), updated)
	}
	for i := range before {
		if before[i] == after[i] {
			continue
		}
		if i != 6 {
			t.Errorf("line %d changed: %q -> %q", i+1, before[i], after[i])
		}
	}

	cfg, err := Parse(updated)
	if err != nil {
		t.Fatalf("parse the edited text: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate the edited text: %v", err)
	}
	var found bool
	for _, sub := range cfg.Subscriptions {
		if sub.Name != "daily" {
			continue
		}
		found = true
		if sub.URL != patch.URL || sub.Interval != patch.Interval {
			t.Errorf("parsed declaration = %+v, want %s / %s", sub, patch.URL, patch.Interval)
		}
	}
	if !found || len(cfg.Subscriptions) != 2 {
		t.Fatalf("subscriptions = %+v, want both declarations", cfg.Subscriptions)
	}
}

func TestEditExistingSubscriptionIsIdempotent(t *testing.T) {
	data := []byte(subscriptionUpdateFixture)
	patch := SubscriptionPatch{
		Name: "daily", URL: "https://example.com/daily", Interval: 6 * time.Hour,
	}
	updated, changed, err := EditExistingSubscription(data, patch)
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if changed || !bytes.Equal(updated, data) {
		t.Fatalf("an unchanged declaration reported changed=%t or different bytes:\n%s", changed, updated)
	}
	// Omitting the interval selects the same default as the line's interval.
	updated, changed, err = EditExistingSubscription(data, SubscriptionPatch{
		Name: "daily", URL: "https://example.com/daily",
	})
	if err != nil || changed {
		t.Fatalf("the default interval should not change the line: changed=%t err=%v", changed, err)
	}
}

func TestEditExistingSubscriptionReportsUnknownName(t *testing.T) {
	for name, tc := range map[string]struct {
		data  string
		patch SubscriptionPatch
	}{
		"unknown name": {subscriptionUpdateFixture, SubscriptionPatch{Name: "ghost", URL: "https://example.com/x"}},
		"no section":   {"[General]\nlog-level = error\n", SubscriptionPatch{Name: "ghost", URL: "https://example.com/x"}},
		"name in another section": {
			"[General]\nlog-level = error\n\n[Rule]\nDOMAIN,example.com,direct\n",
			SubscriptionPatch{Name: "log-level", URL: "https://example.com/x"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, changed, err := EditExistingSubscription([]byte(tc.data), tc.patch)
			var missing *SubscriptionMissing
			if !errors.As(err, &missing) {
				t.Fatalf("err = %v, want a SubscriptionMissing", err)
			}
			if missing.Name != tc.patch.Name || changed {
				t.Fatalf("missing = %+v, changed = %t", missing, changed)
			}
		})
	}
}

func TestEditExistingSubscriptionRejectsUnsafeValues(t *testing.T) {
	data := []byte(subscriptionUpdateFixture)
	for name, patch := range map[string]SubscriptionPatch{
		"empty url":      {Name: "daily"},
		"bad scheme":     {Name: "daily", URL: "ftp://example.com/x"},
		"no host":        {Name: "daily", URL: "https:///x"},
		"space in url":   {Name: "daily", URL: "https://example.com/a b"},
		"newline in url": {Name: "daily", URL: "https://example.com/a\nb"},
		"short interval": {Name: "daily", URL: "https://example.com/new", Interval: time.Second},
		"empty name":     {URL: "https://example.com/new"},
		"bad name":       {Name: "bad=name", URL: "https://example.com/new"},
	} {
		t.Run(name, func(t *testing.T) {
			_, changed, err := EditExistingSubscription(data, patch)
			if err == nil || changed {
				t.Fatalf("err = %v, changed = %t, want a refusal without a change", err, changed)
			}
		})
	}
}

func TestEditExistingSubscriptionKeepsTheKeyAndIndent(t *testing.T) {
	data := []byte("[Subscription]\n  Daily = https://example.com/daily interval=21600\n\n[Rule]\nFINAL,direct\n")
	updated, changed, err := EditExistingSubscription(data, SubscriptionPatch{
		Name: "daily", URL: "https://example.com/new", Interval: 6 * time.Hour,
	})
	if err != nil || !changed {
		t.Fatalf("update: changed=%t err=%v", changed, err)
	}
	if want := "  Daily = https://example.com/new interval=21600"; !strings.Contains(string(updated), want) {
		t.Fatalf("the key or indent changed: %s", updated)
	}
}

func TestEditSubscriptionCreateSemanticsStayUnchanged(t *testing.T) {
	data := []byte(subscriptionUpdateFixture)
	_, changed, err := EditSubscription(data, SubscriptionPatch{
		Name: "daily", URL: "https://example.com/new",
	})
	var conflict *SubscriptionConflict
	if !errors.As(err, &conflict) || changed {
		t.Fatalf("a create with a different declaration must still conflict: err=%v changed=%t", err, changed)
	}
	_, changed, err = EditSubscription(data, SubscriptionPatch{
		Name: "daily", URL: "https://example.com/daily", Interval: 6 * time.Hour,
	})
	if err != nil || changed {
		t.Fatalf("an idempotent create must still be a no-op: err=%v changed=%t", err, changed)
	}
}
