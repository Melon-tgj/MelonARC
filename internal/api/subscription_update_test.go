package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// putSubscription runs one replacement request through the router without
// opening a socket. The name lives in the path, so the body is only values.
func putSubscription(t *testing.T, s *Server, target, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	s.http.Handler.ServeHTTP(rec, req)
	return rec
}

// TestSubscriptionUpdateEndpoint covers the two success answers of the
// replacement: the values reach the provider under the name in the path, and
// a no-change answer is still a success but is recorded as such. A URL with a
// private token must not reach the audit ring, exactly as on create.
func TestSubscriptionUpdateEndpoint(t *testing.T) {
	const body = `{"url":"https://example.com/new?token=private","interval_seconds":43200}`
	p := &fakeProvider{updateSubMade: true, updateSubView: SubscriptionView{Name: "daily", Nodes: 3}}
	s := newTestServer(t, p)

	rec := putSubscription(t, s, "/v1/subscriptions/daily", "test-token", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("an update gave %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if view := decode[SubscriptionView](t, rec); view.Name != "daily" || view.Nodes != 3 {
		t.Fatalf("view = %+v", view)
	}
	if p.lastSubUpdate.name != "daily" || p.lastSubUpdate.req.URL != "https://example.com/new?token=private" ||
		p.lastSubUpdate.req.IntervalSeconds != 43200 {
		t.Fatalf("provider saw %+v", p.lastSubUpdate)
	}
	entries := auditOf(t, s)
	if len(entries) != 1 || entries[0].Action != ActionSubscriptionUpdate || entries[0].Result != ResultOK {
		t.Fatalf("audit = %+v", entries)
	}
	if entries[0].Detail != "daily: updated" || strings.Contains(entries[0].Detail, "private") {
		t.Fatalf("the audit detail leaked a token or the outcome: %+v", entries[0])
	}

	p.updateSubMade = false
	rec = putSubscription(t, s, "/v1/subscriptions/daily", "test-token", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("a no-change update gave %d, want 200: %s", rec.Code, rec.Body.String())
	}
	entries = auditOf(t, s)
	if len(entries) != 2 || entries[1].Detail != "daily: unchanged" {
		t.Fatalf("audit = %+v, want an unchanged record", entries)
	}

	// A name with a slash is one path segment, escaped by the client. The
	// provider sees the decoded name, not two segments.
	rec = putSubscription(t, s, "/v1/subscriptions/airport%2Fus", "test-token", `{"url":"https://example.com/other"}`)
	if rec.Code != http.StatusOK || p.lastSubUpdate.name != "airport/us" {
		t.Fatalf("an escaped name gave %d (%s), provider saw %q", rec.Code, rec.Body.String(), p.lastSubUpdate.name)
	}
}

// TestSubscriptionUpdateErrors keeps the update's refusals in the same code
// family as the create path: an unknown name is a 404, a bad patch a 400, a
// failed fetch a 422 and a concurrent file edit a 409.
func TestSubscriptionUpdateErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		err    error
		status int
		code   string
	}{
		"unknown": {NotFound("unknown_subscription", "not declared"), http.StatusNotFound, "unknown_subscription"},
		"invalid": {BadRequest("invalid_subscription", "bad url"), http.StatusBadRequest, "invalid_subscription"},
		"fetch":   {Unprocessable("subscription_import_failed", "fetch failed"), http.StatusUnprocessableEntity, "subscription_import_failed"},
		"stale":   {Conflict("config_changed", "retry"), http.StatusConflict, "config_changed"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newTestServer(t, &fakeProvider{updateSubErr: tc.err})
			rec := putSubscription(t, s, "/v1/subscriptions/daily", "test-token", `{"url":"https://example.com/new"}`)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, tc.status, rec.Body.String())
			}
			if body := decode[errorView](t, rec); body.Error.Code != tc.code {
				t.Fatalf("code = %q, want %q", body.Error.Code, tc.code)
			}
			entries := auditOf(t, s)
			if len(entries) != 1 || entries[0].Result != ResultFailed {
				t.Fatalf("audit = %+v", entries)
			}
		})
	}
}

// TestSubscriptionUpdateRejectsBadRequests stops a malformed body before the
// provider is called, and refuses a body that tries to rename the declaration.
func TestSubscriptionUpdateRejectsBadRequests(t *testing.T) {
	for name, body := range map[string]string{
		"empty":         "",
		"not json":      "url=https://example.com/new",
		"array":         `["https://example.com/new"]`,
		"two objects":   `{"url":"https://example.com/new"}{"url":"https://example.com/new"}`,
		"unknown field": `{"url":"https://example.com/new","interval":42}`,
		"rename":        `{"name":"weekly","url":"https://example.com/new"}`,
	} {
		t.Run(name, func(t *testing.T) {
			p := &fakeProvider{}
			s := newTestServer(t, p)
			rec := putSubscription(t, s, "/v1/subscriptions/daily", "test-token", body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (%s)", rec.Code, rec.Body.String())
			}
			if got := decode[errorView](t, rec); got.Error.Code != "bad_request" {
				t.Fatalf("code = %q, want bad_request", got.Error.Code)
			}
			if p.lastSubUpdate.name != "" {
				t.Errorf("a malformed request reached the provider: %+v", p.lastSubUpdate)
			}
		})
	}
}

// TestSubscriptionUpdateRejectsOtherMethods pins the transport choice: PUT and
// DELETE are the two verbs on the named path, and the update still needs the
// token.
func TestSubscriptionUpdateRejectsOtherMethods(t *testing.T) {
	s := newTestServer(t, &fakeProvider{})
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPatch} {
		rec := request(t, s, method, "/v1/subscriptions/daily", "test-token")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s gave %d, want 405", method, rec.Code)
		}
		if got := rec.Header().Get("Allow"); got != "PUT, DELETE" {
			t.Errorf("%s Allow = %q, want PUT, DELETE", method, got)
		}
		if got := decode[errorView](t, rec); got.Error.Code != "method_not_allowed" {
			t.Errorf("%s error = %+v", method, got.Error)
		}
	}
	if rec := putSubscription(t, s, "/v1/subscriptions/daily", "", `{"url":"https://example.com/new"}`); rec.Code != http.StatusUnauthorized {
		t.Errorf("a request without a token gave %d, want 401", rec.Code)
	}
}
