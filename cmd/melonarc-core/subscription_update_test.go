package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/melon-tgj/melonarc/internal/api"
)

// updateSubscriptionConfig is a configuration whose only target is one
// declared subscription. The comment is there so a write can be checked for
// keeping every line it did not have to change.
func updateSubscriptionConfig(httpPort int, source string, interval int) string {
	return fmt.Sprintf(`[General]
# a note that must survive an update
log-level = error
http-listen = 127.0.0.1:%d
socks5-listen = off
data-dir = ./data

[Subscription]
airport = %s interval=%d

[Rule]
FINAL,airport
`, httpPort, source, interval)
}

// putSubscription sends one replacement body through the real API server of an
// assembled core. The body is returned so a refusal can be inspected.
func putSubscription(t *testing.T, core *testCore, name, body string) (int, api.SubscriptionView, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, core.api.URL()+"/v1/subscriptions/"+url.PathEscape(name), bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+core.api.Token())
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("put update: %v", err)
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read the answer: %v", err)
	}
	var view api.SubscriptionView
	if resp.StatusCode < 400 {
		if err := json.Unmarshal(payload, &view); err != nil {
			t.Fatalf("decode %s: %v", payload, err)
		}
	}
	return resp.StatusCode, view, string(payload)
}

// nodeNames returns the names of the proxies the running daemon holds.
func nodeNames(core *testCore) []string {
	cfg := core.state.snapshot().cfg
	out := make([]string, 0, len(cfg.Proxies))
	for _, p := range cfg.Proxies {
		out = append(out, p.Name)
	}
	return out
}

// TestUpdateSubscriptionReplacesTheInstalledNodes checks the whole write: a new
// address is fetched on the staging fork, the old node is replaced in the
// running routing state, and the file keeps everything but the one line. A
// retry of the same body must not fetch or write again.
func TestUpdateSubscriptionReplacesTheInstalledNodes(t *testing.T) {
	var oldFetches, newFetches atomic.Int32
	oldSource := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		oldFetches.Add(1)
		fmt.Fprintln(w, "ss://YWVzLTI1Ni1nY206c2VjcmV0@old.example.com:8388#Old")
	}))
	defer oldSource.Close()
	newSource := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		newFetches.Add(1)
		fmt.Fprintln(w, "ss://YWVzLTI1Ni1nY206c2VjcmV0@new.example.com:8388#New")
	}))
	defer newSource.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "melonarc.ini")
	text := updateSubscriptionConfig(freePort(t), oldSource.URL, 21600)
	if err := os.WriteFile(cfgPath, []byte(text), 0o600); err != nil {
		t.Fatalf("write configuration: %v", err)
	}
	core := assembleCore(t, cfgPath)
	if got := nodeNames(core); len(got) != 1 || got[0] != "airport/Old" {
		t.Fatalf("nodes before the update = %v, want airport/Old", got)
	}

	body := fmt.Sprintf(`{"url":%q,"interval_seconds":43200}`, newSource.URL)
	code, view, payload := putSubscription(t, core, "airport", body)
	if code != http.StatusOK {
		t.Fatalf("the update answered %d: %s", code, payload)
	}
	if view.Name != "airport" || view.Nodes != 1 {
		t.Fatalf("view = %+v, want one node", view)
	}
	if got := nodeNames(core); len(got) != 1 || got[0] != "airport/New" {
		t.Fatalf("nodes after the update = %v, want airport/New", got)
	}
	snapshot := core.state.snapshot()
	if _, err := snapshot.registry.Resolve("airport"); err != nil {
		t.Fatalf("the subscription group is not routable: %v", err)
	}
	if got := snapshot.cfg.Subscriptions[0]; got.URL != newSource.URL || got.Interval != 12*time.Hour {
		t.Fatalf("declared subscription = %+v", got)
	}
	if oldFetches.Load() != 1 || newFetches.Load() != 1 {
		t.Fatalf("fetches = %d old / %d new, want 1 / 1", oldFetches.Load(), newFetches.Load())
	}
	onDisk, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, keep := range []string{"# a note that must survive an update", "FINAL,airport", "interval=43200", newSource.URL} {
		if !strings.Contains(string(onDisk), keep) {
			t.Errorf("the file lost %q:\n%s", keep, onDisk)
		}
	}
	if strings.Contains(string(onDisk), oldSource.URL) {
		t.Fatalf("the file still declares the old address:\n%s", onDisk)
	}

	// A second request with the same values is a no-change answer: neither the
	// source nor the file nor the routing state is touched again.
	code, _, payload = putSubscription(t, core, "airport", body)
	if code != http.StatusOK {
		t.Fatalf("a no-change update answered %d: %s", code, payload)
	}
	if newFetches.Load() != 1 {
		t.Fatalf("the retry fetched %d times, want 1", newFetches.Load())
	}
	again, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, again) {
		t.Fatalf("a no-change update rewrote the file:\n%s", again)
	}
	entries := apiGet[api.AuditListView](t, core.api, "/v1/audit")
	for _, want := range []string{"airport: updated", "airport: unchanged"} {
		found := false
		for _, entry := range entries.Entries {
			if entry.Action == api.ActionSubscriptionUpdate && entry.Detail == want {
				found = true
			}
		}
		if !found {
			t.Errorf("the audit ring has no %q: %+v", want, entries.Entries)
		}
	}

	if code, _, payload := putSubscription(t, core, "ghost", body); code != http.StatusNotFound ||
		!strings.Contains(payload, `"unknown_subscription"`) {
		t.Fatalf("an unknown name answered %d: %s", code, payload)
	}
}

// TestUpdateSubscriptionInvalidPatchKeepsThePreviousState checks that a patch
// the validation refuses costs nothing: the file is byte-for-byte the same and
// the installed nodes are the ones the daemon started with.
func TestUpdateSubscriptionInvalidPatchKeepsThePreviousState(t *testing.T) {
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "ss://YWVzLTI1Ni1nY206c2VjcmV0@old.example.com:8388#Old")
	}))
	defer source.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "melonarc.ini")
	text := updateSubscriptionConfig(freePort(t), source.URL, 21600)
	if err := os.WriteFile(cfgPath, []byte(text), 0o600); err != nil {
		t.Fatalf("write configuration: %v", err)
	}
	core := assembleCore(t, cfgPath)

	for name, body := range map[string]string{
		"bad scheme":        `{"url":"ftp://example.com/list"}`,
		"short interval":    fmt.Sprintf(`{"url":%q,"interval_seconds":1}`, source.URL),
		"negative interval": fmt.Sprintf(`{"url":%q,"interval_seconds":-60}`, source.URL),
	} {
		t.Run(name, func(t *testing.T) {
			code, _, payload := putSubscription(t, core, "airport", body)
			if code != http.StatusBadRequest || !strings.Contains(payload, `"invalid_subscription"`) {
				t.Fatalf("an invalid patch answered %d: %s", code, payload)
			}
			onDisk, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(onDisk) != text {
				t.Fatalf("a refused patch rewrote the file:\n%s", onDisk)
			}
			if got := nodeNames(core); len(got) != 1 || got[0] != "airport/Old" {
				t.Fatalf("nodes after a refused patch = %v, want airport/Old", got)
			}
		})
	}
}

// TestUpdateSubscriptionConfigChangedKeepsThePreviousState places a hand edit
// in the window between the fetch and the commit. The update must lose the
// race with a config_changed conflict: no candidate file, no adopted fork and
// no swap of the routing state.
func TestUpdateSubscriptionConfigChangedKeepsThePreviousState(t *testing.T) {
	oldSource := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "ss://YWVzLTI1Ni1nY206c2VjcmV0@old.example.com:8388#Old")
	}))
	defer oldSource.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "melonarc.ini")
	text := updateSubscriptionConfig(freePort(t), oldSource.URL, 21600)
	if err := os.WriteFile(cfgPath, []byte(text), 0o600); err != nil {
		t.Fatalf("write configuration: %v", err)
	}
	core := assembleCore(t, cfgPath)

	// The new source answers with a good body, so the fetch succeeds and the
	// only thing that can refuse the write is the version check at commit.
	// Editing the file inside the handler is deterministic: Import cannot
	// return before this response has been read.
	concurrent := text + "# a concurrent edit\n"
	newSource := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		core.writeConfig(t, concurrent)
		fmt.Fprintln(w, "ss://YWVzLTI1Ni1nY206c2VjcmV0@new.example.com:8388#New")
	}))
	defer newSource.Close()

	code, _, payload := putSubscription(t, core, "airport", fmt.Sprintf(`{"url":%q}`, newSource.URL))
	if code != http.StatusConflict || !strings.Contains(payload, `"config_changed"`) {
		t.Fatalf("the conflict answered %d: %s", code, payload)
	}
	onDisk, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(onDisk) != concurrent || strings.Contains(string(onDisk), newSource.URL) {
		t.Fatalf("the candidate was written over the concurrent edit:\n%s", onDisk)
	}
	if got := nodeNames(core); len(got) != 1 || got[0] != "airport/Old" {
		t.Fatalf("nodes after the refused update = %v, want airport/Old", got)
	}
	snapshot := core.state.snapshot()
	if _, err := snapshot.registry.Resolve("airport"); err != nil {
		t.Fatalf("the old group is not routable: %v", err)
	}
	if snapshot.cfg.Subscriptions[0].URL != oldSource.URL {
		t.Fatalf("the running declaration changed to %q", snapshot.cfg.Subscriptions[0].URL)
	}
	list := apiGet[api.SubscriptionListView](t, core.api, "/v1/subscriptions")
	if len(list.Subscriptions) != 1 || list.Subscriptions[0].Nodes != 1 || list.Subscriptions[0].Attempts != 0 {
		t.Fatalf("the manager was adopted despite the refusal: %+v", list.Subscriptions)
	}
}

// TestUpdateSubscriptionIntervalOnlyWithAnUnreachableSource is the documented
// trade-off of keeping the shared Import commit flow: changing only the
// interval does not force a fetch, so a source that went away cannot roll the
// write back. The file and the installed nodes must still agree afterwards.
func TestUpdateSubscriptionIntervalOnlyWithAnUnreachableSource(t *testing.T) {
	var fetches atomic.Int32
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		fmt.Fprintln(w, "ss://YWVzLTI1Ni1nY206c2VjcmV0@node.example.com:8388#Only")
	}))

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "melonarc.ini")
	text := updateSubscriptionConfig(freePort(t), source.URL, 21600)
	if err := os.WriteFile(cfgPath, []byte(text), 0o600); err != nil {
		t.Fatalf("write configuration: %v", err)
	}
	core := assembleCore(t, cfgPath)
	source.Close() // the provider is unreachable from here on

	body := fmt.Sprintf(`{"url":%q,"interval_seconds":43200}`, source.URL)
	code, view, payload := putSubscription(t, core, "airport", body)
	if code != http.StatusOK {
		t.Fatalf("an interval-only update answered %d: %s", code, payload)
	}
	if view.Nodes != 1 {
		t.Fatalf("view = %+v, want the previous node", view)
	}
	if fetches.Load() != 1 {
		t.Fatalf("the interval-only update fetched %d times, want the initial one only", fetches.Load())
	}
	if got := nodeNames(core); len(got) != 1 || got[0] != "airport/Only" {
		t.Fatalf("nodes after the interval change = %v, want airport/Only", got)
	}
	snapshot := core.state.snapshot()
	if got := snapshot.cfg.Subscriptions[0].Interval; got != 12*time.Hour {
		t.Fatalf("the running interval = %s, want 12h", got)
	}
	if _, err := snapshot.registry.Resolve("airport"); err != nil {
		t.Fatalf("the group is not routable after the interval change: %v", err)
	}
	onDisk, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(onDisk), "interval=43200") ||
		!strings.Contains(string(onDisk), "# a note that must survive an update") {
		t.Fatalf("the file lost the interval or the comment:\n%s", onDisk)
	}
	entries := apiGet[api.AuditListView](t, core.api, "/v1/audit")
	found := false
	for _, entry := range entries.Entries {
		if entry.Action == api.ActionSubscriptionUpdate && entry.Detail == "airport: updated" {
			found = true
		}
	}
	if !found {
		t.Errorf("the interval change was not recorded as an update: %+v", entries.Entries)
	}
}
