package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/melon-tgj/melonarc/internal/api"
)

// deleteSubscriptionConfig declares one subscription that nothing points at.
// The comment is there so a write can be checked for keeping every line it did
// not have to change.
func deleteSubscriptionConfig(httpPort int, source string) string {
	return fmt.Sprintf(`[General]
# a comment that must survive a removal
log-level = error
http-listen = 127.0.0.1:%d
socks5-listen = off
data-dir = ./data

[Subscription]
airport = %s interval=21600

[Rule]
FINAL,direct
`, httpPort, source)
}

// referencedSubscriptionConfig declares one subscription with both a policy
// group and a rule pointing at it, in the shape a compiled snapshot holds.
func referencedSubscriptionConfig(httpPort int, source string) string {
	return fmt.Sprintf(`[General]
log-level = error
http-listen = 127.0.0.1:%d
socks5-listen = off
data-dir = ./data

[Proxy Group]
auto = select,airport,DIRECT

[Subscription]
airport = %s interval=21600

[Rule]
DOMAIN,example.com,airport
FINAL,auto
`, httpPort, source)
}

// deleteSubscriptionRequest sends one removal through the real API server of an
// assembled core. The body is returned so a refusal can be inspected.
func deleteSubscriptionRequest(t *testing.T, core *testCore, name string) (int, api.SubscriptionDeleteView, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodDelete, core.api.URL()+"/v1/subscriptions/"+url.PathEscape(name), nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+core.api.Token())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("delete: %v", err)
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read the answer: %v", err)
	}
	var view api.SubscriptionDeleteView
	if resp.StatusCode < 400 {
		if err := json.Unmarshal(payload, &view); err != nil {
			t.Fatalf("decode %s: %v", payload, err)
		}
	}
	return resp.StatusCode, view, string(payload)
}

// deleteErrorView decodes the shared error shape, including references.
func deleteErrorView(t *testing.T, body string) struct {
	Error struct {
		Code       string                      `json:"code"`
		Message    string                      `json:"message"`
		References []api.SubscriptionReference `json:"references"`
	} `json:"error"`
} {
	t.Helper()
	var decoded struct {
		Error struct {
			Code       string                      `json:"code"`
			Message    string                      `json:"message"`
			References []api.SubscriptionReference `json:"references"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(body), &decoded); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	return decoded
}

// TestDeleteSubscriptionRemovesTheInstalledNodes checks the whole write: the
// declaration leaves the file, the imported node and its group leave the
// running routing state, and the manager no longer holds a result for it.
func TestDeleteSubscriptionRemovesTheInstalledNodes(t *testing.T) {
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "ss://YWVzLTI1Ni1nY206c2VjcmV0@node.example.com:8388#Node")
	}))
	defer source.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "melonarc.ini")
	text := deleteSubscriptionConfig(freePort(t), source.URL)
	if err := os.WriteFile(cfgPath, []byte(text), 0o600); err != nil {
		t.Fatalf("write configuration: %v", err)
	}
	core := assembleCore(t, cfgPath)
	if got := nodeNames(core); len(got) != 1 || got[0] != "airport/Node" {
		t.Fatalf("nodes before the removal = %v, want airport/Node", got)
	}

	code, view, payload := deleteSubscriptionRequest(t, core, "airport")
	if code != http.StatusOK {
		t.Fatalf("the removal answered %d: %s", code, payload)
	}
	if view.Subscription != "airport" || view.Nodes != 1 {
		t.Fatalf("view = %+v, want one removed node", view)
	}
	if got := nodeNames(core); len(got) != 0 {
		t.Fatalf("nodes after the removal = %v, want none", got)
	}
	if _, err := core.state.snapshot().registry.Resolve("airport"); err == nil {
		t.Fatal("the removed group is still routable")
	}
	if len(core.state.snapshot().cfg.Subscriptions) != 0 {
		t.Fatal("the running configuration still declares the subscription")
	}
	if got := core.state.subs.Snapshot(); len(got) != 0 {
		t.Fatalf("the manager kept a removed subscription: %+v", got)
	}
	list := apiGet[api.SubscriptionListView](t, core.api, "/v1/subscriptions")
	if len(list.Subscriptions) != 0 {
		t.Fatalf("the subscription list is not empty: %+v", list.Subscriptions)
	}
	onDisk, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(onDisk), "airport =") || strings.Contains(string(onDisk), source.URL) {
		t.Fatalf("the file still declares the removed subscription:\n%s", onDisk)
	}
	for _, keep := range []string{"# a comment that must survive a removal", "[Subscription]", "FINAL,direct"} {
		if !strings.Contains(string(onDisk), keep) {
			t.Errorf("the file lost %q:\n%s", keep, onDisk)
		}
	}
	entries := apiGet[api.AuditListView](t, core.api, "/v1/audit")
	for _, entry := range entries.Entries {
		if entry.Action == api.ActionSubscriptionDelete && entry.Detail == "airport: deleted" {
			if code, _, payload := deleteSubscriptionRequest(t, core, "airport"); code != http.StatusNotFound ||
				!strings.Contains(payload, `"unknown_subscription"`) {
				t.Fatalf("removing an already removed name answered %d: %s", code, payload)
			}
			return
		}
	}
	t.Fatalf("the audit ring has no removal record: %+v", entries.Entries)
}

// TestDeleteSubscriptionInUseListsReferencesAndKeepsTheState drives D3: the
// refusal names the group and the rule that still point at the declaration,
// and neither the file nor the compiled state changes.
func TestDeleteSubscriptionInUseListsReferencesAndKeepsTheState(t *testing.T) {
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "ss://YWVzLTI1Ni1nY206c2VjcmV0@node.example.com:8388#Node")
	}))
	defer source.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "melonarc.ini")
	text := referencedSubscriptionConfig(freePort(t), source.URL)
	if err := os.WriteFile(cfgPath, []byte(text), 0o600); err != nil {
		t.Fatalf("write configuration: %v", err)
	}
	core := assembleCore(t, cfgPath)

	code, _, payload := deleteSubscriptionRequest(t, core, "airport")
	if code != http.StatusConflict {
		t.Fatalf("an in-use removal answered %d: %s", code, payload)
	}
	answer := deleteErrorView(t, payload)
	if answer.Error.Code != "subscription_in_use" {
		t.Fatalf("code = %q, want subscription_in_use: %s", answer.Error.Code, payload)
	}
	want := map[string]string{"group:auto": "airport", "rule:DOMAIN,example.com,airport": "airport"}
	for _, ref := range answer.Error.References {
		delete(want, ref.Kind+":"+ref.Name)
		if ref.Target != "airport" {
			t.Errorf("reference %+v has the wrong target", ref)
		}
	}
	if len(want) != 0 {
		t.Fatalf("the answer is missing references %v: %+v", want, answer.Error.References)
	}
	onDisk, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(onDisk) != text {
		t.Fatalf("a refused removal rewrote the file:\n%s", onDisk)
	}
	if got := nodeNames(core); len(got) != 1 || got[0] != "airport/Node" {
		t.Fatalf("nodes after the refusal = %v, want airport/Node", got)
	}
	if _, err := core.state.snapshot().registry.Resolve("airport"); err != nil {
		t.Fatalf("the old group is not routable: %v", err)
	}
	list := apiGet[api.SubscriptionListView](t, core.api, "/v1/subscriptions")
	if len(list.Subscriptions) != 1 || list.Subscriptions[0].Nodes != 1 {
		t.Fatalf("the manager lost the declared subscription: %+v", list.Subscriptions)
	}
}

// TestDeleteSubscriptionConfigChangedKeepsThePreviousState places a hand edit
// in the window between the rebuild and the commit. The removal must lose the
// race with a config_changed conflict and leave the old state installed.
func TestDeleteSubscriptionConfigChangedKeepsThePreviousState(t *testing.T) {
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "ss://YWVzLTI1Ni1nY206c2VjcmV0@node.example.com:8388#Node")
	}))
	defer source.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "melonarc.ini")
	text := deleteSubscriptionConfig(freePort(t), source.URL)
	if err := os.WriteFile(cfgPath, []byte(text), 0o600); err != nil {
		t.Fatalf("write configuration: %v", err)
	}
	core := assembleCore(t, cfgPath)
	concurrent := text + "# a concurrent edit\n"
	core.reloader.beforeCommit = func() { core.writeConfig(t, concurrent) }

	code, _, payload := deleteSubscriptionRequest(t, core, "airport")
	if code != http.StatusConflict || !strings.Contains(payload, `"config_changed"`) {
		t.Fatalf("the conflict answered %d: %s", code, payload)
	}
	onDisk, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(onDisk) != concurrent {
		t.Fatalf("the candidate was written over the concurrent edit:\n%s", onDisk)
	}
	if got := nodeNames(core); len(got) != 1 || got[0] != "airport/Node" {
		t.Fatalf("nodes after the refused removal = %v, want airport/Node", got)
	}
	if _, err := core.state.snapshot().registry.Resolve("airport"); err != nil {
		t.Fatalf("the old group is not routable: %v", err)
	}
	if got := core.state.subs.Snapshot(); len(got) != 1 || got[0].Name != "airport" {
		t.Fatalf("the manager was adopted despite the refusal: %+v", got)
	}
}
