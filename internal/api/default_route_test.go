package api

import (
	"net/http"
	"strings"
	"testing"
)

func TestDefaultRouteEndpointsRequireTheToken(t *testing.T) {
	for _, target := range []string{"/v1/default-route/preview", "/v1/default-route/apply"} {
		t.Run(target, func(t *testing.T) {
			p := &fakeProvider{}
			s := newTestServer(t, p)
			rec := post(t, s, target, "", `{"target":"manual"}`)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
			if p.lastPreview.Target != "" || p.lastApply.Target != "" {
				t.Errorf("an unauthorised request reached the provider")
			}
			if entries := auditOf(t, s); len(entries) != 0 {
				t.Errorf("an unauthorised request was recorded: %+v", entries)
			}
		})
	}
}

func TestDefaultRouteEndpointsRejectOtherMethods(t *testing.T) {
	s := newTestServer(t, &fakeProvider{})
	for _, target := range []string{"/v1/default-route/preview", "/v1/default-route/apply"} {
		rec := request(t, s, http.MethodGet, target, "test-token")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("GET %s = %d, want 405", target, rec.Code)
		}
		if got := rec.Header().Get("Allow"); got != http.MethodPost {
			t.Errorf("Allow = %q, want POST", got)
		}
	}
}

func TestDefaultRouteValidatesTheBody(t *testing.T) {
	tests := []struct {
		target string
		name   string
		body   string
		want   string
	}{
		{name: "empty preview", target: "/v1/default-route/preview", body: "", want: "JSON object"},
		{name: "preview unknown field", target: "/v1/default-route/preview", body: `{"target":"manual","extra":1}`, want: "unknown field"},
		{name: "preview no target", target: "/v1/default-route/preview", body: `{}`, want: "target is required"},
		{name: "apply no version", target: "/v1/default-route/apply", body: `{"current_target":"manual","target":"backup"}`, want: "version is required"},
		{name: "apply no current", target: "/v1/default-route/apply", body: `{"version":"abc","target":"backup"}`, want: "current_target is required"},
		{name: "apply no target", target: "/v1/default-route/apply", body: `{"version":"abc","current_target":"manual"}`, want: "target is required"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := &fakeProvider{}
			s := newTestServer(t, p)
			rec := post(t, s, tc.target, "test-token", tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (body %s)", rec.Code, rec.Body.String())
			}
			body := decode[errorView](t, rec)
			if body.Error.Code != "bad_request" {
				t.Errorf("code = %q, want bad_request", body.Error.Code)
			}
			if !strings.Contains(body.Error.Message, tc.want) {
				t.Errorf("message %q does not mention %q", body.Error.Message, tc.want)
			}
			if p.lastPreview.Target != "" || p.lastApply.Target != "" {
				t.Errorf("a malformed request reached the provider")
			}
		})
	}
}

func TestDefaultRoutePreviewAndApply(t *testing.T) {
	p := &fakeProvider{
		previewView: DefaultRoutePreviewView{
			Version:        "abc",
			CurrentTarget:  "manual",
			Target:         "backup",
			FrontRuleCount: 2,
		},
		applyView: DefaultRouteApplyView{
			Target:  "backup",
			Applied: true,
			Summary: &RoutingSummaryView{HasFinal: true, DefaultTarget: "backup"},
		},
	}
	s := newTestServer(t, p)

	previewRec := post(t, s, "/v1/default-route/preview", "test-token", `{"target":"backup"}`)
	if previewRec.Code != http.StatusOK {
		t.Fatalf("preview = %d (%s)", previewRec.Code, previewRec.Body.String())
	}
	preview := decode[DefaultRoutePreviewView](t, previewRec)
	if preview.Version != "abc" || preview.CurrentTarget != "manual" || preview.Target != "backup" || preview.FrontRuleCount != 2 {
		t.Errorf("preview = %+v", preview)
	}
	if p.lastPreview != (DefaultRoutePreviewRequest{Target: "backup"}) {
		t.Errorf("provider preview request = %+v", p.lastPreview)
	}

	applyRec := post(t, s, "/v1/default-route/apply", "test-token", `{"version":"abc","current_target":"manual","target":"backup"}`)
	if applyRec.Code != http.StatusOK {
		t.Fatalf("apply = %d (%s)", applyRec.Code, applyRec.Body.String())
	}
	applied := decode[DefaultRouteApplyView](t, applyRec)
	if applied.Target != "backup" || !applied.Applied || applied.Summary == nil || applied.Summary.DefaultTarget != "backup" {
		t.Errorf("apply = %+v", applied)
	}
	wantApply := DefaultRouteApplyRequest{Version: "abc", CurrentTarget: "manual", Target: "backup"}
	if p.lastApply != wantApply {
		t.Errorf("provider apply request = %+v, want %+v", p.lastApply, wantApply)
	}

	entries := auditOf(t, s)
	if len(entries) != 2 {
		t.Fatalf("audit holds %d entries, want 2: %+v", len(entries), entries)
	}
	if entries[0].Action != ActionDefaultRoutePreview || entries[0].Result != ResultOK {
		t.Errorf("preview audit = %+v", entries[0])
	}
	if entries[1].Action != ActionDefaultRouteApply || entries[1].Result != ResultOK {
		t.Errorf("apply audit = %+v", entries[1])
	}
	if !strings.Contains(entries[1].Detail, "manual -> backup") {
		t.Errorf("apply audit detail = %q", entries[1].Detail)
	}
}

func TestDefaultRouteMapsProviderErrors(t *testing.T) {
	p := &fakeProvider{previewErr: Conflict("config_changed", "read it again"), applyErr: Unprocessable("default_route_apply_failed", "could not be restored")}
	s := newTestServer(t, p)

	rec := post(t, s, "/v1/default-route/preview", "test-token", `{"target":"backup"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("preview = %d (%s)", rec.Code, rec.Body.String())
	}
	previewError := decode[errorView](t, rec)
	if previewError.Error.Code != "config_changed" {
		t.Errorf("preview code = %q", previewError.Error.Code)
	}

	rec = post(t, s, "/v1/default-route/apply", "test-token", `{"version":"abc","current_target":"manual","target":"backup"}`)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("apply = %d (%s)", rec.Code, rec.Body.String())
	}
	applyError := decode[errorView](t, rec)
	if applyError.Error.Code != "default_route_apply_failed" || !strings.Contains(applyError.Error.Message, "could not be restored") {
		t.Errorf("apply error = %+v", applyError.Error)
	}
}
