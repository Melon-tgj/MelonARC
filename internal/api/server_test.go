package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeProvider serves fixed views so the transport can be tested on its own.
type fakeProvider struct {
	status        StatusView
	config        ConfigView
	rules         RuleListView
	policies      []PolicyView
	explain       ExplainView
	explainErr    error
	inbound       InboundView
	failures      FailureListView
	dns           DNSView
	selectView    SelectView
	selectErr     error
	reloadView    ReloadView
	reloadErr     error
	updateView    ConfigUpdateView
	updateErr     error
	history       HistoryView
	connections   ConnectionListView
	events        EventListView
	traffic       TrafficListView
	subscriptions SubscriptionListView
	skipped       SkippedListView
	skippedErr    error
	refresh       SubscriptionRefreshView
	refreshErr    error
	createView    SubscriptionView
	createCreated bool
	createErr     error
	updateSubView SubscriptionView
	updateSubMade bool
	updateSubErr  error
	deleteView    SubscriptionDeleteView
	deleteErr     error
	previewView   DefaultRoutePreviewView
	previewErr    error
	applyView     DefaultRouteApplyView
	applyErr      error
	lastCreate    SubscriptionCreateRequest
	lastSubUpdate subUpdateQuery
	lastSubDelete string
	lastPreview   DefaultRoutePreviewRequest
	lastApply     DefaultRouteApplyRequest
	lastOffset    int
	lastLimit     int
	lastReq       ExplainRequest
	lastFailLimit int
	lastSelect    [2]string
	lastHistory   historyQuery
	lastSkipped   skippedQuery
	lastUpdate    ConfigUpdateRequest
	reloadCalls   int
}

// subUpdateQuery records the name and body an update request passed to the
// provider, so the transport test can check the path is the identity.
type subUpdateQuery struct {
	name string
	req  SubscriptionUpdateRequest
}

// skippedQuery records the page a test asked for, so the transport tests can
// check that the path segment and the two parameters arrived as parsed.
type skippedQuery struct {
	name   string
	offset int
	limit  int
}

// historyQuery records what the fake was asked for, so the transport tests can
// check that the query parameters arrive as they were parsed.
type historyQuery struct {
	limit int
	since time.Time
	kind  string
}

func (f *fakeProvider) Status(context.Context) StatusView { return f.status }
func (f *fakeProvider) Config(context.Context) ConfigView { return f.config }
func (f *fakeProvider) Rules(_ context.Context, offset, limit int) RuleListView {
	f.lastOffset = offset
	f.lastLimit = limit
	view := f.rules
	view.Offset = offset
	view.Limit = limit
	// Mirror the real provider: a window past the end is an empty page, not an
	// error, and still carries the real total and the current version.
	if view.Total > 0 && offset >= view.Total {
		view.Rules = []RuleView{}
	}
	return view
}
func (f *fakeProvider) Policies(context.Context) []PolicyView { return f.policies }
func (f *fakeProvider) Explain(_ context.Context, req ExplainRequest) (ExplainView, error) {
	f.lastReq = req
	return f.explain, f.explainErr
}
func (f *fakeProvider) Inbound(context.Context) InboundView { return f.inbound }
func (f *fakeProvider) Failures(_ context.Context, limit int) FailureListView {
	f.lastFailLimit = limit
	return f.failures
}
func (f *fakeProvider) DNS(context.Context) DNSView         { return f.dns }
func (f *fakeProvider) History(context.Context) HistoryView { return f.history }
func (f *fakeProvider) HistoryConnections(_ context.Context, limit int, since time.Time) ConnectionListView {
	f.lastHistory = historyQuery{limit: limit, since: since}
	return f.connections
}
func (f *fakeProvider) HistoryEvents(_ context.Context, limit int, kind string, since time.Time) EventListView {
	f.lastHistory = historyQuery{limit: limit, kind: kind, since: since}
	return f.events
}
func (f *fakeProvider) HistoryTraffic(_ context.Context, limit int, since time.Time) TrafficListView {
	f.lastHistory = historyQuery{limit: limit, since: since}
	return f.traffic
}
func (f *fakeProvider) SelectPolicy(_ context.Context, group, member string) (SelectView, error) {
	f.lastSelect = [2]string{group, member}
	return f.selectView, f.selectErr
}
func (f *fakeProvider) ReloadConfig(context.Context) (ReloadView, error) {
	f.reloadCalls++
	return f.reloadView, f.reloadErr
}
func (f *fakeProvider) UpdateConfig(_ context.Context, req ConfigUpdateRequest) (ConfigUpdateView, error) {
	f.lastUpdate = req
	return f.updateView, f.updateErr
}

func (f *fakeProvider) PreviewDefaultRoute(_ context.Context, req DefaultRoutePreviewRequest) (DefaultRoutePreviewView, error) {
	f.lastPreview = req
	return f.previewView, f.previewErr
}
func (f *fakeProvider) ApplyDefaultRoute(_ context.Context, req DefaultRouteApplyRequest) (DefaultRouteApplyView, error) {
	f.lastApply = req
	return f.applyView, f.applyErr
}
func (f *fakeProvider) Subscriptions(context.Context) SubscriptionListView {
	return f.subscriptions
}
func (f *fakeProvider) SubscriptionSkipped(_ context.Context, name string, offset, limit int) (SkippedListView, error) {
	f.lastSkipped = skippedQuery{name: name, offset: offset, limit: limit}
	return f.skipped, f.skippedErr
}
func (f *fakeProvider) RefreshSubscription(_ context.Context, name string) (SubscriptionRefreshView, error) {
	f.lastSkipped = skippedQuery{name: name}
	view := f.refresh
	view.Subscription = name
	return view, f.refreshErr
}
func (f *fakeProvider) CreateSubscription(_ context.Context, req SubscriptionCreateRequest) (SubscriptionView, bool, error) {
	f.lastCreate = req
	view := f.createView
	if view.Name == "" {
		view.Name = req.Name
	}
	return view, f.createCreated, f.createErr
}
func (f *fakeProvider) UpdateSubscription(_ context.Context, name string, req SubscriptionUpdateRequest) (SubscriptionView, bool, error) {
	f.lastSubUpdate = subUpdateQuery{name: name, req: req}
	view := f.updateSubView
	if view.Name == "" {
		view.Name = name
	}
	return view, f.updateSubMade, f.updateSubErr
}
func (f *fakeProvider) DeleteSubscription(_ context.Context, name string) (SubscriptionDeleteView, error) {
	f.lastSubDelete = name
	view := f.deleteView
	if view.Subscription == "" {
		view.Subscription = name
	}
	return view, f.deleteErr
}

func newTestServer(t *testing.T, p Provider) *Server {
	t.Helper()
	s, err := New(Options{Addr: "127.0.0.1:0", Token: "test-token", Provider: p, Version: "test"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = s.Close(ctx)
	})
	return s
}

// request runs one request through the router without opening a socket.
func request(t *testing.T, s *Server, method, target, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	s.http.Handler.ServeHTTP(rec, req)
	return rec
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return v
}

func TestNewRejectsNonLoopback(t *testing.T) {
	tests := []struct {
		name string
		addr string
	}{
		{name: "all interfaces", addr: "0.0.0.0:7946"},
		{name: "empty host", addr: ":7946"},
		{name: "lan address", addr: "192.168.1.5:7946"},
		{name: "hostname", addr: "example.com:7946"},
		{name: "missing port", addr: "127.0.0.1"},
		{name: "bad port", addr: "127.0.0.1:http"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(Options{Addr: tc.addr, Provider: &fakeProvider{}}); err == nil {
				t.Fatalf("New accepted %q", tc.addr)
			}
		})
	}
}

func TestNewAcceptsLoopback(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:0", "localhost:0", "[::1]:0"} {
		s, err := New(Options{Addr: addr, Provider: &fakeProvider{}})
		if err != nil {
			t.Fatalf("New(%q): %v", addr, err)
		}
		if !strings.Contains(s.URL(), "://") {
			t.Errorf("URL = %q", s.URL())
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_ = s.Close(ctx)
		cancel()
	}
}

func TestNewRequiresProvider(t *testing.T) {
	if _, err := New(Options{Addr: "127.0.0.1:0"}); err == nil {
		t.Fatal("a server without a provider must be rejected")
	}
}

func TestTokenIsRandom(t *testing.T) {
	makeServer := func() *Server {
		s, err := New(Options{Addr: "127.0.0.1:0", Provider: &fakeProvider{}})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		t.Cleanup(func() {
			_ = s.Close(ctx)
			cancel()
		})
		return s
	}
	a, b := makeServer(), makeServer()
	if a.Token() == b.Token() {
		t.Fatal("two servers share a token")
	}
	if len(a.Token()) < 40 {
		t.Fatalf("token %q is too short", a.Token())
	}
}

func TestAuthorisation(t *testing.T) {
	p := &fakeProvider{status: StatusView{RuleCount: 7}}
	s := newTestServer(t, p)

	tests := []struct {
		name   string
		header string
		want   int
	}{
		{name: "no header", header: "", want: http.StatusUnauthorized},
		{name: "wrong token", header: "Bearer nope", want: http.StatusUnauthorized},
		{name: "empty bearer", header: "Bearer ", want: http.StatusUnauthorized},
		{name: "basic scheme", header: "Basic test-token", want: http.StatusUnauthorized},
		{name: "correct", header: "Bearer test-token", want: http.StatusOK},
		{name: "correct lower case scheme", header: "bearer test-token", want: http.StatusOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			rec := httptest.NewRecorder()
			s.http.Handler.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}

func TestUnauthorisedBody(t *testing.T) {
	s := newTestServer(t, &fakeProvider{})
	rec := request(t, s, http.MethodGet, "/v1/status", "")
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("content type = %q", ct)
	}
	body := decode[errorView](t, rec)
	if body.Error.Code != "unauthorized" {
		t.Fatalf("error = %+v", body.Error)
	}
	if got := rec.Header().Get("WWW-Authenticate"); got == "" {
		t.Error("a 401 should carry a challenge")
	}
}

func TestHealth(t *testing.T) {
	s := newTestServer(t, &fakeProvider{})
	rec := request(t, s, http.MethodGet, "/healthz", "test-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	body := decode[HealthView](t, rec)
	if body.Status != "ok" || body.Version != "test" || body.UptimeSeconds < 0 {
		t.Fatalf("health = %+v", body)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
}

func TestStatusFallsBackToServerMetadata(t *testing.T) {
	s := newTestServer(t, &fakeProvider{status: StatusView{RuleCount: 3, PolicyCount: 2}})
	rec := request(t, s, http.MethodGet, "/v1/status", "test-token")
	body := decode[StatusView](t, rec)
	if body.Version != "test" {
		t.Errorf("version = %q", body.Version)
	}
	if body.StartedAt.IsZero() || body.UptimeSeconds <= 0 {
		t.Errorf("timestamps are missing: %+v", body)
	}
	if body.RuleCount != 3 || body.PolicyCount != 2 {
		t.Errorf("counts = %+v", body)
	}
}

func TestConfigEndpoint(t *testing.T) {
	p := &fakeProvider{config: ConfigView{
		Path:     "/etc/melonarc/config.conf",
		LogLevel: "info",
		Proxies:  []ProxyView{{Name: "a", Type: "ss", Server: "203.0.113.1", Port: 8388}},
		Groups:   []GroupView{{Name: "G", Type: "select", Members: []string{"a"}}},
	}}
	s := newTestServer(t, p)
	rec := request(t, s, http.MethodGet, "/v1/config", "test-token")
	body := decode[ConfigView](t, rec)
	if body.LogLevel != "info" || len(body.Proxies) != 1 || body.Proxies[0].Port != 8388 {
		t.Fatalf("config = %+v", body)
	}
	if strings.Contains(rec.Body.String(), "password") {
		t.Error("the configuration view must not carry credentials")
	}
}

func TestRulesEndpoint(t *testing.T) {
	p := &fakeProvider{rules: RuleListView{
		Total: 2,
		Limit: 1,
		Rules: []RuleView{{Index: 0, Type: "DOMAIN", Payload: "a.example.com", Target: "DIRECT"}},
	}}
	s := newTestServer(t, p)

	rec := request(t, s, http.MethodGet, "/v1/rules?limit=1", "test-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if p.lastLimit != 1 || p.lastOffset != 0 {
		t.Errorf("provider saw offset=%d limit=%d", p.lastOffset, p.lastLimit)
	}
	body := decode[RuleListView](t, rec)
	if body.Total != 2 || len(body.Rules) != 1 || body.Rules[0].Payload != "a.example.com" {
		t.Fatalf("rules = %+v", body)
	}
	// Old callers do not send offset; the response still carries offset 0 so a
	// paged client can read it without a special case. Version 0 is omitted so
	// the initial snapshot keeps the old wire shape.
	if body.Offset != 0 || body.Version != 0 {
		t.Fatalf("offset = %d version = %d", body.Offset, body.Version)
	}
	if strings.Contains(rec.Body.String(), `"version"`) {
		t.Fatalf("version 0 must be omitted: %s", rec.Body.String())
	}
	if body.Total != 2 || body.Limit != 1 {
		t.Fatalf("total = %d limit = %d", body.Total, body.Limit)
	}

	// No offset and no limit is still the old call; only the shared policy
	// decides the default page size.
	rec = request(t, s, http.MethodGet, "/v1/rules", "test-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if p.lastOffset != 0 || p.lastLimit != RulePagePolicy.DefaultLimit {
		t.Fatalf("provider saw offset=%d limit=%d, want 0/%d",
			p.lastOffset, p.lastLimit, RulePagePolicy.DefaultLimit)
	}

	for _, bad := range []string{"-1", "abc", "999999"} {
		rec := request(t, s, http.MethodGet, "/v1/rules?limit="+bad, "test-token")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("limit=%s gave %d, want 400", bad, rec.Code)
		}
	}
}

func TestRulesEndpointOffset(t *testing.T) {
	p := &fakeProvider{rules: RuleListView{
		Total:   206,
		Offset:  200,
		Limit:   200,
		Version: 7,
		Rules:   []RuleView{{Index: 200, Type: "FINAL", Target: "DIRECT"}},
	}}
	s := newTestServer(t, p)

	rec := request(t, s, http.MethodGet, "/v1/rules?offset=200&limit=200", "test-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if p.lastOffset != 200 || p.lastLimit != 200 {
		t.Fatalf("provider saw offset=%d limit=%d", p.lastOffset, p.lastLimit)
	}
	body := decode[RuleListView](t, rec)
	if body.Total != 206 || body.Offset != 200 || body.Limit != 200 || body.Version != 7 {
		t.Fatalf("rules = %+v", body)
	}
	if len(body.Rules) != 1 || body.Rules[0].Index != 200 || body.Rules[0].Type != "FINAL" {
		t.Fatalf("rules = %+v", body.Rules)
	}
	if !strings.Contains(rec.Body.String(), `"version":7`) {
		t.Fatalf("snapshot version not on the wire: %s", rec.Body.String())
	}
}

func TestRulesEndpointOffsetPastEndReturnsEmptyPage(t *testing.T) {
	p := &fakeProvider{rules: RuleListView{
		Total: 206, Version: 3,
		Rules: []RuleView{{Index: 0, Type: "DOMAIN", Payload: "a.example.com", Target: "DIRECT"}},
	}}
	s := newTestServer(t, p)
	rec := request(t, s, http.MethodGet, "/v1/rules?offset=999&limit=200", "test-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 for a window past the end: %s", rec.Code, rec.Body.String())
	}
	if p.lastOffset != 999 || p.lastLimit != 200 {
		t.Fatalf("provider saw offset=%d limit=%d", p.lastOffset, p.lastLimit)
	}
	body := decode[RuleListView](t, rec)
	if body.Total != 206 || body.Offset != 999 || body.Limit != 200 || body.Version != 3 {
		t.Fatalf("empty page = %+v", body)
	}
	if body.Rules == nil || len(body.Rules) != 0 {
		t.Fatalf("rules = %+v, want a non-nil empty page", body.Rules)
	}
	if !strings.Contains(rec.Body.String(), `"rules":[]`) {
		t.Fatalf("empty page must be [] not null: %s", rec.Body.String())
	}
}

func TestRulesEndpointBadOffset(t *testing.T) {
	p := &fakeProvider{}
	s := newTestServer(t, p)
	// Whitespace around a number is tolerated by the shared parser, as it is
	// for the skip-detail window; the malformed values below are not.
	for _, bad := range []string{"-1", "abc", "1.5", "999999999999999999999999"} {
		rec := request(t, s, http.MethodGet, "/v1/rules?offset="+bad, "test-token")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("offset=%q gave %d, want 400", bad, rec.Code)
		}
		body := decode[errorView](t, rec)
		if body.Error.Code != "bad_request" {
			t.Fatalf("error = %+v", body.Error)
		}
		if body.Error.Message == "" {
			t.Fatalf("message missing: %+v", body.Error)
		}
	}
	if p.lastOffset != 0 || p.lastLimit != 0 {
		t.Fatalf("provider was called for a bad offset: offset=%d limit=%d", p.lastOffset, p.lastLimit)
	}
}

func TestPoliciesEndpoint(t *testing.T) {
	p := &fakeProvider{policies: []PolicyView{{
		Name: "Auto", Type: "url-test", Active: "b",
		Members: []MemberView{{Name: "a", Healthy: false, Checked: true}, {Name: "b", Healthy: true, Checked: true, LatencyMS: 12.5}},
	}, {
		Name: "Manual", Type: "select", Active: "a", CanSelect: true,
		Members: []MemberView{{Name: "a", Healthy: true, Checked: false}, {Name: "b", Healthy: true, Checked: false}},
	}, {
		Name: "Mystery", Type: "load-balance", Active: "a", CanSelect: false,
		Members: []MemberView{{Name: "a", Healthy: true, Checked: false}},
	}}}
	s := newTestServer(t, p)
	rec := request(t, s, http.MethodGet, "/v1/policies", "test-token")
	var body struct {
		Policies []PolicyView `json:"policies"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.Policies) != 3 || body.Policies[0].Active != "b" {
		t.Fatalf("policies = %+v", body.Policies)
	}
	if body.Policies[0].Members[1].LatencyMS != 12.5 {
		t.Fatalf("latency = %+v", body.Policies[0].Members[1])
	}
	if body.Policies[0].CanSelect {
		t.Fatalf("url-test group must not be selectable: %+v", body.Policies[0])
	}
	if !body.Policies[1].CanSelect {
		t.Fatalf("select group must be selectable: %+v", body.Policies[1])
	}
	if body.Policies[2].CanSelect {
		t.Fatalf("unknown type must not be selectable: %+v", body.Policies[2])
	}
	// The capability is optional and omitted when false, so an older client
	// and the current one see the same bytes for a read-only group.
	var raw struct {
		Policies []map[string]json.RawMessage `json:"policies"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode raw: %v", err)
	}
	if _, ok := raw.Policies[0]["can_select"]; ok {
		t.Fatalf("read-only group should omit can_select: %s", rec.Body.String())
	}
	if _, ok := raw.Policies[1]["can_select"]; !ok {
		t.Fatalf("manual group should carry can_select: %s", rec.Body.String())
	}
}

func TestPoliciesEmptyIsAnArray(t *testing.T) {
	s := newTestServer(t, &fakeProvider{})
	rec := request(t, s, http.MethodGet, "/v1/policies", "test-token")
	if got := strings.TrimSpace(rec.Body.String()); got != `{"policies":[]}` {
		t.Fatalf("body = %s", got)
	}
}

func TestExplainEndpoint(t *testing.T) {
	p := &fakeProvider{explain: ExplainView{
		Matched: true,
		Target:  "Proxy",
		Steps:   []StepView{{Type: "DOMAIN", Match: true, Detail: "exact entry"}},
	}}
	s := newTestServer(t, p)

	rec := request(t, s, http.MethodGet, "/v1/rules/explain?name=a.example.com&port=443&network=TCP", "test-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (%s)", rec.Code, rec.Body.String())
	}
	body := decode[ExplainView](t, rec)
	if !body.Matched || body.Target != "Proxy" || len(body.Steps) != 1 {
		t.Fatalf("explain = %+v", body)
	}
	if p.lastReq.Name != "a.example.com" || p.lastReq.Port != 443 || p.lastReq.Network != "tcp" {
		t.Fatalf("request = %+v", p.lastReq)
	}
}

func TestExplainBadRequests(t *testing.T) {
	s := newTestServer(t, &fakeProvider{})
	tests := []string{
		"/v1/rules/explain",
		"/v1/rules/explain?port=70000",
		"/v1/rules/explain?addr=not-an-ip",
		"/v1/rules/explain?network=sctp",
	}
	for _, target := range tests {
		rec := request(t, s, http.MethodGet, target, "test-token")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s gave %d, want 400 (%s)", target, rec.Code, rec.Body.String())
		}
	}
}

func TestExplainProviderFailure(t *testing.T) {
	p := &fakeProvider{explainErr: errors.New("boom")}
	s := newTestServer(t, p)
	rec := request(t, s, http.MethodGet, "/v1/rules/explain?name=a.example.com", "test-token")
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d", rec.Code)
	}
	if body := decode[errorView](t, rec); body.Error.Code != "explain_failed" {
		t.Fatalf("error = %+v", body.Error)
	}
}

func TestUnknownPath(t *testing.T) {
	s := newTestServer(t, &fakeProvider{})
	rec := request(t, s, http.MethodGet, "/v1/nope", "test-token")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d", rec.Code)
	}
	if body := decode[errorView](t, rec); body.Error.Code != "not_found" {
		t.Fatalf("error = %+v", body.Error)
	}
}

func TestMethodNotAllowed(t *testing.T) {
	s := newTestServer(t, &fakeProvider{})
	for _, method := range []string{http.MethodPost, http.MethodDelete} {
		rec := request(t, s, method, "/v1/config", "test-token")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s gave %d, want 405", method, rec.Code)
		}
		if got := rec.Header().Get("Allow"); got != http.MethodGet {
			t.Errorf("Allow = %q", got)
		}
		if body := decode[errorView](t, rec); body.Error.Code != "method_not_allowed" {
			t.Errorf("error = %+v", body.Error)
		}
	}
}

// TestServeOverTCP exercises the real listener, not just the handler tree.
func TestServeOverTCP(t *testing.T) {
	s := newTestServer(t, &fakeProvider{status: StatusView{RuleCount: 1}})
	done := s.Start()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = s.Close(ctx)
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("the server did not stop")
		}
	}()

	req, err := http.NewRequest(http.MethodGet, s.URL()+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+s.Token())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d (%s)", resp.StatusCode, body)
	}
	var health HealthView
	if err := json.Unmarshal(body, &health); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	if health.Status != "ok" {
		t.Fatalf("health = %+v", health)
	}

	// The listener is bound to loopback, so the port is reachable on 127.0.0.1
	// but the address never appears as a wildcard bind.
	if !strings.HasPrefix(s.Addr(), "127.0.0.1:") {
		t.Fatalf("address = %q", s.Addr())
	}
}
