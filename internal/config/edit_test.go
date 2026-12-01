package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUpdateGeneralFileKeepsOtherLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "melonarc.conf")
	original := `[General]
# a comment that must survive
log-level = info ; keep this note
system-proxy = off

[Rule]
FINAL,direct
`
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	level := "warn"
	on := true
	if err := UpdateGeneralFile(path, GeneralPatch{LogLevel: &level, SystemProxy: &on}); err != nil {
		t.Fatalf("update: %v", err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	for _, want := range []string{
		"# a comment that must survive",
		"log-level = warn ; keep this note",
		"system-proxy = on",
		"FINAL,direct",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("edited file lost %q:\n%s", want, text)
		}
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.General.LogLevel != "warn" || !cfg.General.SystemProxy {
		t.Fatalf("loaded general = %+v", cfg.General)
	}
}

func TestUpdateGeneralFileInsertsMissingKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "melonarc.conf")
	if err := os.WriteFile(path, []byte("[General]\n\n[Rule]\nFINAL,direct\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	on := true
	if err := UpdateGeneralFile(path, GeneralPatch{SystemProxy: &on}); err != nil {
		t.Fatalf("update: %v", err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	if strings.Index(text, "system-proxy = on") > strings.Index(text, "[Rule]") {
		t.Fatalf("the key was inserted outside [General]:\n%s", text)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !cfg.General.SystemProxy {
		t.Fatal("the inserted key was not applied")
	}
}

func TestUpdateGeneralFileRejectsAnInvalidPatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "melonarc.conf")
	original := "[General]\nlog-level = info\n\n[Rule]\nFINAL,direct\n"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	level := "shout"
	if err := UpdateGeneralFile(path, GeneralPatch{LogLevel: &level}); err == nil {
		t.Fatal("an invalid level was accepted")
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != original {
		t.Fatalf("a rejected patch changed the file:\n%s", body)
	}
}

func TestEditSubscriptionAddsAndRoundTrips(t *testing.T) {
	original := `[General]
log-level = info

[Proxy]
node = ss, 127.0.0.1, 8388, encrypt-method=aes-256-gcm, password=p=a=s=s

[Rule]
FINAL,node
`
	patch := SubscriptionPatch{
		Name:     "daily",
		URL:      "https://example.com/sub?token=abc",
		Interval: 12 * time.Hour,
	}
	updated, changed, err := EditSubscription([]byte(original), patch)
	if err != nil {
		t.Fatalf("edit: %v", err)
	}
	if !changed {
		t.Fatal("the first edit reported no change")
	}
	for _, want := range []string{
		"log-level = info",
		"[Subscription]",
		"daily = https://example.com/sub?token=abc interval=43200",
		"FINAL,node",
	} {
		if !strings.Contains(string(updated), want) {
			t.Fatalf("edited configuration lost %q:\n%s", want, updated)
		}
	}
	cfg, err := Parse(updated)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(cfg.Subscriptions) != 1 || cfg.Subscriptions[0].Name != "daily" ||
		cfg.Subscriptions[0].Interval != 12*time.Hour {
		t.Fatalf("parsed subscriptions = %+v", cfg.Subscriptions)
	}
	again, changed, err := EditSubscription(updated, patch)
	if err != nil {
		t.Fatalf("second edit: %v", err)
	}
	if changed || string(again) != string(updated) {
		t.Fatalf("a retried create was not idempotent:\n%s", again)
	}
}

func TestEditSubscriptionRejectsDifferentDeclaration(t *testing.T) {
	original := "[Subscription]\ndaily = https://example.com/a interval=21600\n"
	_, _, err := EditSubscription([]byte(original), SubscriptionPatch{
		Name: "daily", URL: "https://example.com/a", Interval: 12 * time.Hour,
	})
	var conflict *SubscriptionConflict
	if !errors.As(err, &conflict) {
		t.Fatalf("expected a subscription conflict, got %v", err)
	}
}

func TestEditSubscriptionRejectsUnsafeValues(t *testing.T) {
	original := "[Rule]\nFINAL,direct\n"
	for name, patch := range map[string]SubscriptionPatch{
		"newline in url": {Name: "a", URL: "https://example.com/a\nFINAL,direct"},
		"invalid name":   {Name: "has space", URL: "https://example.com/a"},
		"short interval": {Name: "a", URL: "https://example.com/a", Interval: time.Second},
	} {
		updated, changed, err := EditSubscription([]byte(original), patch)
		if err == nil {
			t.Fatalf("%s: accepted an unsafe patch", name)
		}
		if changed || updated != nil {
			t.Fatalf("%s: returned an edit for a rejected patch", name)
		}
	}
}

func TestReplaceFileRejectsConcurrentChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "melonarc.conf")
	original := []byte("[General]\nlog-level = info\n\n[Rule]\nFINAL,direct\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	edited := []byte("[General]\nlog-level = info\n\n[Subscription]\na = https://example.com/a interval=21600\n\n[Rule]\nFINAL,direct\n")
	if err := os.WriteFile(path, []byte("[General]\nlog-level = info\n\n[Rule]\nFINAL,REJECT\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceFile(path, original, edited); !errors.Is(err, ErrConfigChanged) {
		t.Fatalf("expected ErrConfigChanged, got %v", err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "a = https://example.com/a") {
		t.Fatalf("a stale commit overwrote the file:\n%s", body)
	}
}

func TestValidNameMatchesSubscriptionContract(t *testing.T) {
	valid := []string{
		"daily",
		"Daily-1",
		"under_score",
		"team/feed",
		"a.b/c_d-e",
		"A1",
		"_ok",
		strings.Repeat("a", 128),
	}
	for _, name := range valid {
		if err := validName(name); err != nil {
			t.Fatalf("validName(%q) rejected: %v", name, err)
		}
	}
	invalid := []string{
		"",
		"中文订阅",
		"internal space",
		"-bad",
		".bad",
		"/bad",
		strings.Repeat("a", 129),
	}
	for _, name := range invalid {
		if err := validName(name); err == nil {
			t.Fatalf("validName(%q) accepted", name)
		}
	}
}

func TestEditSubscriptionNameValidationCases(t *testing.T) {
	original := "[Rule]\nFINAL,direct\n"
	cases := []struct {
		name     string
		patch    SubscriptionPatch
		wantErr  bool
		changed  bool
		conflict bool
	}{
		{name: "chinese", patch: SubscriptionPatch{Name: "中文订阅", URL: "https://example.com/a"}, wantErr: true},
		{name: "internal space", patch: SubscriptionPatch{Name: "internal space", URL: "https://example.com/a"}, wantErr: true},
		{name: "underscore start", patch: SubscriptionPatch{Name: "_ok", URL: "https://example.com/a"}, wantErr: false, changed: true},
		{name: "invalid first", patch: SubscriptionPatch{Name: "-bad", URL: "https://example.com/a"}, wantErr: true},
		{name: "legal slash", patch: SubscriptionPatch{Name: "team/feed", URL: "https://example.com/a"}, wantErr: false, changed: true},
		{name: "128 bytes", patch: SubscriptionPatch{Name: strings.Repeat("a", 128), URL: "https://example.com/a"}, wantErr: false, changed: true},
		{name: "129 bytes", patch: SubscriptionPatch{Name: strings.Repeat("a", 129), URL: "https://example.com/a"}, wantErr: true},
	}
	for _, tc := range cases {
		updated, changed, err := EditSubscription([]byte(original), tc.patch)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("%s: expected error", tc.name)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if changed != tc.changed {
			t.Fatalf("%s: changed=%v want %v", tc.name, changed, tc.changed)
		}
		if !strings.Contains(string(updated), tc.patch.Name+" = ") {
			t.Fatalf("%s: missing name in output:\n%s", tc.name, updated)
		}
	}
}

func TestEditSubscriptionConflictAndIdempotentCases(t *testing.T) {
	patch := SubscriptionPatch{Name: "daily", URL: "https://example.com/a", Interval: 12 * time.Hour}
	original, changed, err := EditSubscription([]byte("[Rule]\nFINAL,direct\n"), patch)
	if err != nil || !changed {
		t.Fatalf("first: changed=%v err=%v", changed, err)
	}
	again, changed, err := EditSubscription(original, patch)
	if err != nil || changed {
		t.Fatalf("idempotent: changed=%v err=%v", changed, err)
	}
	if string(again) != string(original) {
		t.Fatal("idempotent edit rewrote content")
	}
	_, _, err = EditSubscription(original, SubscriptionPatch{Name: "daily", URL: "https://example.com/b", Interval: 12 * time.Hour})
	var conflict *SubscriptionConflict
	if !errors.As(err, &conflict) {
		t.Fatalf("expected conflict, got %v", err)
	}
}
