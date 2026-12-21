package api

import (
	"net/http"
	"strings"
	"testing"
)

// TestSubscriptionDeleteEndpoint covers the successful removal: the decoded
// name reaches the provider, the answer is the delete view, and the audit
// record names the declaration without repeating a declared address.
func TestSubscriptionDeleteEndpoint(t *testing.T) {
	p := &fakeProvider{deleteView: SubscriptionDeleteView{Nodes: 2}}
	s := newTestServer(t, p)

	rec := request(t, s, http.MethodDelete, "/v1/subscriptions/daily", "test-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("a delete gave %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if view := decode[SubscriptionDeleteView](t, rec); view.Subscription != "daily" || view.Nodes != 2 {
		t.Fatalf("view = %+v", view)
	}
	if p.lastSubDelete != "daily" {
		t.Fatalf("provider saw %q, want daily", p.lastSubDelete)
	}
	entries := auditOf(t, s)
	if len(entries) != 1 || entries[0].Action != ActionSubscriptionDelete || entries[0].Result != ResultOK {
		t.Fatalf("audit = %+v", entries)
	}
	if entries[0].Detail != "daily: deleted" || strings.Contains(entries[0].Detail, "https://") {
		t.Fatalf("audit detail = %q", entries[0].Detail)
	}

	// A slash in a name is one path segment, escaped by the client.
	rec = request(t, s, http.MethodDelete, "/v1/subscriptions/airport%2Fus", "test-token")
	if rec.Code != http.StatusOK || p.lastSubDelete != "airport/us" {
		t.Fatalf("an escaped name gave %d (%s), provider saw %q", rec.Code, rec.Body.String(), p.lastSubDelete)
	}
	if view := decode[SubscriptionDeleteView](t, rec); view.Subscription != "airport/us" {
		t.Fatalf("view = %+v", view)
	}
}

// TestSubscriptionDeleteErrors keeps the refusals in the same code family as
// the create and update paths, and checks the in-use answer carries the
// referencing parties as structured data.
func TestSubscriptionDeleteErrors(t *testing.T) {
	refs := []SubscriptionReference{
		{Kind: "group", Name: "auto", Target: "daily"},
		{Kind: "rule", Name: "FINAL,daily", Target: "daily"},
	}
	for name, tc := range map[string]struct {
		err    error
		status int
		code   string
	}{
		"unknown": {NotFound("unknown_subscription", "not declared"), http.StatusNotFound, "unknown_subscription"},
		"in use": {ConflictWithReferences("subscription_in_use", "still referenced", refs),
			http.StatusConflict, "subscription_in_use"},
		"stale":   {Conflict("config_changed", "retry"), http.StatusConflict, "config_changed"},
		"import":  {Unprocessable("subscription_import_failed", "fetch failed"), http.StatusUnprocessableEntity, "subscription_import_failed"},
		"invalid": {BadRequest("invalid_subscription", "bad text"), http.StatusBadRequest, "invalid_subscription"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newTestServer(t, &fakeProvider{deleteErr: tc.err})
			rec := request(t, s, http.MethodDelete, "/v1/subscriptions/daily", "test-token")
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, tc.status, rec.Body.String())
			}
			body := decode[errorView](t, rec)
			if body.Error.Code != tc.code {
				t.Fatalf("code = %q, want %q", body.Error.Code, tc.code)
			}
			if tc.code == "subscription_in_use" {
				if len(body.Error.References) != 2 || body.Error.References[0].Kind != "group" ||
					body.Error.References[0].Name != "auto" || body.Error.References[1].Name != "FINAL,daily" {
					t.Fatalf("references = %+v", body.Error.References)
				}
			} else if len(body.Error.References) != 0 {
				t.Fatalf("an ordinary refusal carried references: %+v", body.Error.References)
			}
			entries := auditOf(t, s)
			if len(entries) != 1 || entries[0].Result != ResultFailed {
				t.Fatalf("audit = %+v", entries)
			}
		})
	}
}

// TestSubscriptionDeleteRejectsOtherMethods pins the transport choice and the
// authentication of the named path alongside the update verb.
func TestSubscriptionDeleteRejectsOtherMethods(t *testing.T) {
	s := newTestServer(t, &fakeProvider{})
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPatch, http.MethodHead} {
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
	if rec := request(t, s, http.MethodDelete, "/v1/subscriptions/daily", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("a request without a token gave %d, want 401", rec.Code)
	}
	if rec := request(t, s, http.MethodDelete, "/v1/subscriptions/", "test-token"); rec.Code != http.StatusNotFound {
		t.Errorf("an empty name gave %d, want 404", rec.Code)
	}
}
