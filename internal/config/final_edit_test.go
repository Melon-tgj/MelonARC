package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPreviewFinalTargetReportsVersionAndFrontRules(t *testing.T) {
	data := []byte(`[General]
log-level = info

# front rules
[Rule]
DOMAIN,example.com,proxy ; keep
IP-CIDR,10.0.0.0/8,DIRECT
FINAL,direct ; tail comment
`)
	preview, err := PreviewFinalTarget(data)
	if err != nil {
		t.Fatal(err)
	}
	if preview.Version != ConfigVersion(data) || !preview.HasFinal || !preview.FinalIsLast {
		t.Fatalf("preview = %+v", preview)
	}
	if preview.CurrentTarget != "DIRECT" || preview.FrontRuleCount != 2 || preview.FinalRuleCount != 1 {
		t.Fatalf("preview = %+v", preview)
	}
	if preview.FinalLine != 8 {
		t.Fatalf("final line = %d", preview.FinalLine)
	}
}

func TestEditFinalTargetOnlyChangesFINALAndPreservesComments(t *testing.T) {
	original := `[General]
log-level = info ; keep this note

[Proxy]
proxy = ss, 127.0.0.1, 8388, encrypt-method=aes-256-gcm, password=secret

[Rule]
# keep comment
DOMAIN,example.com,proxy ; front
IP-CIDR,10.0.0.0/8,DIRECT
FINAL,direct ; tail comment
`
	updated, changed, err := EditFinalTarget([]byte(original), FinalTargetPatch{Target: "proxy"})
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("expected change")
	}
	text := string(updated)
	for _, want := range []string{
		"log-level = info ; keep this note",
		"# keep comment",
		"DOMAIN,example.com,proxy ; front",
		"IP-CIDR,10.0.0.0/8,DIRECT",
		"FINAL,proxy ; tail comment",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("lost %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "FINAL,direct") {
		t.Fatalf("old FINAL remained:\n%s", text)
	}
}

func TestEditFinalTargetRejectsNoFinal(t *testing.T) {
	_, _, err := EditFinalTarget([]byte("[Rule]\nDOMAIN,example.com,DIRECT\n"), FinalTargetPatch{Target: "proxy"})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestEditFinalTargetRejectsMultipleFinals(t *testing.T) {
	original := "[Rule]\nFINAL,direct\nFINAL,proxy\n"
	updated, changed, err := EditFinalTarget([]byte(original), FinalTargetPatch{Target: "proxy"})
	if err == nil {
		t.Fatal("expected error")
	}
	if changed || updated != nil {
		t.Fatalf("changed=%v updated=%q", changed, updated)
	}
}

func TestEditFinalTargetRejectsFinalNotLast(t *testing.T) {
	original := "[Rule]\nFINAL,direct\nDOMAIN,example.com,proxy\n"
	_, _, err := EditFinalTarget([]byte(original), FinalTargetPatch{Target: "proxy"})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestEditFinalTargetIsIdempotent(t *testing.T) {
	original := []byte("[Rule]\nDOMAIN,example.com,proxy\nFINAL,direct\n")
	updated, changed, err := EditFinalTarget(original, FinalTargetPatch{Target: "direct"})
	if err != nil {
		t.Fatal(err)
	}
	if changed || string(updated) != string(original) {
		t.Fatalf("changed=%v updated=%q", changed, updated)
	}
}

func TestEditFinalTargetNormalizesBuiltinCase(t *testing.T) {
	original := []byte("[Rule]\nFINAL,proxy\n")
	updated, changed, err := EditFinalTarget(original, FinalTargetPatch{Target: "direct"})
	if err != nil {
		t.Fatal(err)
	}
	if !changed || !strings.Contains(string(updated), "FINAL,DIRECT") {
		t.Fatalf("changed=%v updated=%q", changed, updated)
	}
}

func TestReplaceFileRejectsConcurrentChangeForFinalTarget(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "melonarc.conf")
	original := []byte("[Proxy]\nproxy = ss, 127.0.0.1, 8388, encrypt-method=aes-256-gcm, password=secret\n\n[Rule]\nFINAL,direct\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	edited, _, err := EditFinalTarget(original, FinalTargetPatch{Target: "proxy"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("[Proxy]\nproxy = ss, 127.0.0.1, 8388, encrypt-method=aes-256-gcm, password=secret\n\n[Rule]\nFINAL,REJECT\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = ReplaceFile(path, original, edited)
	if !errors.Is(err, ErrConfigChanged) {
		t.Fatalf("err=%v", err)
	}
	body, _ := os.ReadFile(path)
	if !strings.Contains(string(body), "FINAL,REJECT") || strings.Contains(string(body), "FINAL,proxy") {
		t.Fatalf("file overwritten: %q", body)
	}
}
