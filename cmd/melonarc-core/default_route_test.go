package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/melon-tgj/melonarc/internal/api"
)

type defaultRouteError struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func postDefaultRoute[T any](t *testing.T, core *testCore, path string, body any) (T, int, string) {
	t.Helper()
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal %s: %v", path, err)
	}
	req, err := http.NewRequest(http.MethodPost, core.api.URL()+path, bytes.NewReader(encoded))
	if err != nil {
		t.Fatalf("build %s: %v", path, err)
	}
	req.Header.Set("Authorization", "Bearer "+core.api.Token())
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var out T
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decode %s: %v (%s)", path, err, raw)
		}
	}
	return out, resp.StatusCode, string(raw)
}

func decodeDefaultRouteError(t *testing.T, raw string) defaultRouteError {
	t.Helper()
	var out defaultRouteError
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("decode error %q: %v", raw, err)
	}
	return out
}

func defaultRouteTestConfig(httpPort int, alpha, beta [2]string) string {
	lines := []string{
		"[General]",
		"log-level = error",
		fmt.Sprintf("http-listen = 127.0.0.1:%d", httpPort),
		"socks5-listen = off",
		"data-dir = ./data",
		"",
		"[Proxy]",
		fmt.Sprintf("alpha = socks5, %s", alpha[1]),
		fmt.Sprintf("beta = socks5, %s", beta[1]),
		"",
		"[Proxy Group]",
		"manual = select, alpha, beta",
		"backup = select, beta, alpha",
		"",
		"[Rule]",
		"FINAL,manual",
		"",
	}
	return strings.Join(lines, "\n")
}

func startDefaultRouteCore(t *testing.T) (*testCore, string) {
	t.Helper()
	alpha := proxyEntry("alpha", startLabelledProxy(t, "alpha"))
	beta := proxyEntry("beta", startLabelledProxy(t, "beta"))
	dir := t.TempDir()
	path := filepath.Join(dir, "melonarc.ini")
	raw := defaultRouteTestConfig(freePort(t), alpha, beta)
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write configuration: %v", err)
	}
	return assembleCore(t, path), raw
}

func TestDefaultRouteApplyRetargetsFinalAndKeepsSelections(t *testing.T) {
	core, _ := startDefaultRouteCore(t)

	preview, code, body := postDefaultRoute[api.DefaultRoutePreviewView](t, core, "/v1/default-route/preview",
		api.DefaultRoutePreviewRequest{Target: "backup"})
	if code != http.StatusOK {
		t.Fatalf("preview = %d (%s)", code, body)
	}
	if preview.Version == "" || preview.CurrentTarget != "manual" || preview.Target != "backup" || preview.FrontRuleCount != 0 {
		t.Fatalf("preview = %+v", preview)
	}

	if code, out, err := core.runCLI(t, "select", "backup", "alpha"); code != 0 {
		t.Fatalf("select exited %d: %s%s", code, out, err)
	}

	apply, code, body := postDefaultRoute[api.DefaultRouteApplyView](t, core, "/v1/default-route/apply",
		api.DefaultRouteApplyRequest{Version: preview.Version, CurrentTarget: preview.CurrentTarget, Target: preview.Target})
	if code != http.StatusOK {
		t.Fatalf("apply = %d (%s)", code, body)
	}
	if !apply.Applied || apply.Target != "backup" || apply.Summary == nil || apply.Summary.DefaultTarget != "backup" {
		t.Fatalf("apply = %+v", apply)
	}

	text, err := os.ReadFile(core.cfgPath)
	if err != nil {
		t.Fatalf("read the applied configuration: %v", err)
	}
	if !strings.Contains(string(text), "FINAL,backup") || strings.Contains(string(text), "FINAL,manual") {
		t.Fatalf("applied configuration:\n%s", text)
	}
	configView := apiGet[api.ConfigView](t, core.api, "/v1/config")
	if configView.RoutingSummary == nil || !configView.RoutingSummary.HasFinal || configView.RoutingSummary.DefaultTarget != "backup" {
		t.Fatalf("routing_summary = %+v", configView.RoutingSummary)
	}
	if got := tunnelThrough(t, core.proxyAddr, "example.test:443"); got != "alpha" {
		t.Fatalf("after apply the connection was carried by %q, want the carried pin alpha", got)
	}

	repeatPreview, code, body := postDefaultRoute[api.DefaultRoutePreviewView](t, core, "/v1/default-route/preview",
		api.DefaultRoutePreviewRequest{Target: "backup"})
	if code != http.StatusOK {
		t.Fatalf("repeat preview = %d (%s)", code, body)
	}
	repeat, code, body := postDefaultRoute[api.DefaultRouteApplyView](t, core, "/v1/default-route/apply",
		api.DefaultRouteApplyRequest{Version: repeatPreview.Version, CurrentTarget: repeatPreview.CurrentTarget, Target: repeatPreview.Target})
	if code != http.StatusOK {
		t.Fatalf("repeat apply = %d (%s)", code, body)
	}
	if repeat.Applied || repeat.Target != "backup" || repeat.Summary == nil || repeat.Summary.DefaultTarget != "backup" {
		t.Fatalf("repeat apply = %+v", repeat)
	}
}

func TestDefaultRouteApplyRejectsChangedConfiguration(t *testing.T) {
	core, original := startDefaultRouteCore(t)

	preview, code, body := postDefaultRoute[api.DefaultRoutePreviewView](t, core, "/v1/default-route/preview",
		api.DefaultRoutePreviewRequest{Target: "backup"})
	if code != http.StatusOK {
		t.Fatalf("preview = %d (%s)", code, body)
	}
	changed := strings.Replace(original, "FINAL,manual", "FINAL,manual ; hand edit", 1)
	core.writeConfig(t, changed)

	_, code, body = postDefaultRoute[api.DefaultRouteApplyView](t, core, "/v1/default-route/apply",
		api.DefaultRouteApplyRequest{Version: preview.Version, CurrentTarget: preview.CurrentTarget, Target: preview.Target})
	if code != http.StatusConflict {
		t.Fatalf("apply = %d (%s)", code, body)
	}
	failure := decodeDefaultRouteError(t, body)
	if failure.Error.Code != "config_changed" || !strings.Contains(failure.Error.Message, "read it again") {
		t.Fatalf("error = %+v", failure.Error)
	}
	text, err := os.ReadFile(core.cfgPath)
	if err != nil {
		t.Fatalf("read configuration: %v", err)
	}
	if string(text) != changed {
		t.Fatalf("the hand edit was overwritten:\n%s", text)
	}
	if got := tunnelThrough(t, core.proxyAddr, "example.test:443"); got != "alpha" {
		t.Fatalf("the old route stopped working: %q", got)
	}
}

func TestDefaultRouteApplyRollsBackWhenInstallFails(t *testing.T) {
	core, original := startDefaultRouteCore(t)

	preview, code, body := postDefaultRoute[api.DefaultRoutePreviewView](t, core, "/v1/default-route/preview",
		api.DefaultRoutePreviewRequest{Target: "backup"})
	if code != http.StatusOK {
		t.Fatalf("preview = %d (%s)", code, body)
	}
	core.reloader.defaultRouteCommitErr = errors.New("install failed")

	_, code, body = postDefaultRoute[api.DefaultRouteApplyView](t, core, "/v1/default-route/apply",
		api.DefaultRouteApplyRequest{Version: preview.Version, CurrentTarget: preview.CurrentTarget, Target: preview.Target})
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("apply = %d (%s)", code, body)
	}
	failure := decodeDefaultRouteError(t, body)
	if failure.Error.Code != "default_route_apply_failed" || !strings.Contains(failure.Error.Message, "install failed") ||
		!strings.Contains(failure.Error.Message, "previous configuration is still in force") {
		t.Fatalf("error = %+v", failure.Error)
	}
	text, err := os.ReadFile(core.cfgPath)
	if err != nil {
		t.Fatalf("read configuration: %v", err)
	}
	if string(text) != original {
		t.Fatalf("the file was not restored:\n%s", text)
	}
	configView := apiGet[api.ConfigView](t, core.api, "/v1/config")
	if configView.RoutingSummary == nil || configView.RoutingSummary.DefaultTarget != "manual" {
		t.Fatalf("routing_summary = %+v", configView.RoutingSummary)
	}
	if got := tunnelThrough(t, core.proxyAddr, "example.test:443"); got != "alpha" {
		t.Fatalf("the old route stopped working: %q", got)
	}
}

func TestDefaultRouteApplyReportsFailedRollback(t *testing.T) {
	core, original := startDefaultRouteCore(t)

	preview, code, body := postDefaultRoute[api.DefaultRoutePreviewView](t, core, "/v1/default-route/preview",
		api.DefaultRoutePreviewRequest{Target: "backup"})
	if code != http.StatusOK {
		t.Fatalf("preview = %d (%s)", code, body)
	}
	third := strings.Replace(original, "FINAL,manual", "FINAL,REJECT", 1)
	core.reloader.defaultRouteCommitErr = errors.New("install failed")
	core.reloader.beforeRollback = func() { core.writeConfig(t, third) }

	_, code, body = postDefaultRoute[api.DefaultRouteApplyView](t, core, "/v1/default-route/apply",
		api.DefaultRouteApplyRequest{Version: preview.Version, CurrentTarget: preview.CurrentTarget, Target: preview.Target})
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("apply = %d (%s)", code, body)
	}
	failure := decodeDefaultRouteError(t, body)
	if failure.Error.Code != "default_route_apply_failed" || !strings.Contains(failure.Error.Message, "could not be restored automatically") {
		t.Fatalf("error = %+v", failure.Error)
	}
	text, err := os.ReadFile(core.cfgPath)
	if err != nil {
		t.Fatalf("read configuration: %v", err)
	}
	if string(text) != third {
		t.Fatalf("the file changed unexpectedly:\n%s", text)
	}
	if got := tunnelThrough(t, core.proxyAddr, "example.test:443"); got != "alpha" {
		t.Fatalf("the old route stopped working: %q", got)
	}
}

func TestDefaultRoutePreviewRefusesAmbiguousFinal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "melonarc.ini")
	raw := "[General]\nlog-level = error\n\n[Proxy Group]\nmanual = select, DIRECT\nbackup = select, DIRECT\n\n[Rule]\nFINAL,manual\nFINAL,backup\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write configuration: %v", err)
	}
	r := &reloader{path: path}
	_, err := r.previewDefaultRoute(nil, api.DefaultRoutePreviewRequest{Target: "backup"})
	if err == nil {
		t.Fatal("preview accepted two FINAL rules")
	}
	var requestErr *api.RequestError
	if !errors.As(err, &requestErr) || requestErr.Code != "default_route_ambiguous_final" || requestErr.Status != http.StatusConflict {
		t.Fatalf("error = %v", err)
	}
}
