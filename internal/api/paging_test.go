package api

import (
	"net/url"
	"strings"
	"testing"
)

// TestPagePoliciesShareOneParser pins the single definition point for paging
// parameters. Every list endpoint supplies only its own policy; bounds,
// parsing and error wording stay shared. A future truncated list can therefore
// adopt the same convention by adding one PagePolicy.
func TestPagePoliciesShareOneParser(t *testing.T) {
	tests := []struct {
		name    string
		policy  PagePolicy
		query   string
		want    PageParams
		wantErr string
	}{
		{name: "rules default", policy: RulePagePolicy, want: PageParams{Offset: 0, Limit: 1000}},
		{name: "rules window", policy: RulePagePolicy, query: "offset=205&limit=1", want: PageParams{Offset: 205, Limit: 1}},
		{name: "rules at maximum", policy: RulePagePolicy, query: "limit=5000", want: PageParams{Offset: 0, Limit: 5000}},
		{name: "rules above maximum", policy: RulePagePolicy, query: "limit=5001", wantErr: "above the maximum"},
		{name: "negative offset", policy: RulePagePolicy, query: "offset=-1", wantErr: "not a non-negative number"},
		{name: "negative limit", policy: RulePagePolicy, query: "limit=-1", wantErr: "not a non-negative number"},
		{name: "offset past end is legal", policy: RulePagePolicy, query: "offset=999999&limit=1", want: PageParams{Offset: 999999, Limit: 1}},
		{name: "whitespace around offset", policy: RulePagePolicy, query: "offset=%201%20", want: PageParams{Offset: 1, Limit: 1000}},
		{name: "skipped detail window", policy: SkippedPagePolicy, query: "offset=5&limit=5", want: PageParams{Offset: 5, Limit: 5}},
		{name: "skipped detail has no default", policy: SkippedPagePolicy, want: PageParams{Offset: 0, Limit: 0}},
		{name: "skipped detail above maximum", policy: SkippedPagePolicy, query: "limit=501", wantErr: "above the maximum"},
		{name: "future list policy", policy: PagePolicy{DefaultLimit: 25, MaxLimit: 50}, query: "offset=7", want: PageParams{Offset: 7, Limit: 25}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			q, err := url.ParseQuery(tc.query)
			if err != nil {
				t.Fatalf("parse query: %v", err)
			}
			got, err := ParsePageParams(q, tc.policy)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want one containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if got != tc.want {
				t.Fatalf("params = %+v, want %+v", got, tc.want)
			}
		})
	}
}
