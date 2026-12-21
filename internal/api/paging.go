package api

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// SnapshotVersion is the identity of the compiled snapshot a page came from.
// It is opaque to clients and monotonic for the life of one process. A client
// whose next page carries a different value than the previous one must start
// again from offset 0. It is the single type behind the optional version field
// of paged views, so another list that needs the same restart detection can
// reuse the wire contract without inventing a parallel field.
type SnapshotVersion uint64

// PageParams is the window a client asked for: Offset is the zero-based index
// of the first item in the whole list, Limit the largest page the endpoint may
// serve. Indices in a response are always global, never relative to the page.
type PageParams struct {
	Offset int
	Limit  int
}

// PagePolicy is the one definition of an endpoint's paging parameters. A new
// paged list needs only a policy of its own; parsing, error wording, bounds and
// the response fields stay shared here.
type PagePolicy struct {
	// DefaultLimit is used when the client sends no limit, so a provider never
	// has to guess the page size. Zero means the provider chooses.
	DefaultLimit int
	// MaxLimit is the largest accepted limit. A request above it is refused
	// with the number it would have been shortened to rather than cut silently.
	MaxLimit int
}

var (
	// RulePagePolicy keeps the historical rules endpoint semantics: a large
	// rule set is never serialised in full by default, and one response is
	// bounded so a client cannot ask for the whole table at once.
	RulePagePolicy = PagePolicy{DefaultLimit: 1000, MaxLimit: 5000}
	// SkippedPagePolicy bounds one page of a subscription's skip detail. A body
	// of four megabytes can carry hundreds of thousands of rejected links, and
	// a client that asks for all of them at once is asking the daemon to
	// serialise the whole list. The same bound is applied by the subscription
	// manager; it lives here as well because a request above it is refused with
	// a reason rather than silently shortened.
	SkippedPagePolicy = PagePolicy{MaxLimit: 500}
)

// ParsePageParams reads the optional offset and limit of one paged endpoint.
// An offset at or past the end is valid: the provider answers with an empty
// page and the real total, so a client that walked to the end needs no special
// case. Malformed or negative values are refused before the provider is called.
func ParsePageParams(q url.Values, policy PagePolicy) (PageParams, error) {
	offset, err := parseOffset(q.Get("offset"))
	if err != nil {
		return PageParams{}, err
	}
	limit, err := parseLimitWithin(q.Get("limit"), policy.MaxLimit)
	if err != nil {
		return PageParams{}, err
	}
	if limit == 0 {
		limit = policy.DefaultLimit
	}
	return PageParams{Offset: offset, Limit: limit}, nil
}

// parseLimit reads the optional limit of a read endpoint that has no paging
// policy of its own, against the same maximum as the rules list.
func parseLimit(raw string) (int, error) {
	return parseLimitWithin(raw, RulePagePolicy.MaxLimit)
}

// parseLimitWithin reads the optional limit parameter against an endpoint's own
// maximum, so a request that asks for more than an endpoint can serve is refused
// with the number it would have been shortened to instead of being cut silently.
func parseLimitWithin(raw string, max int) (int, error) {
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("limit %q is not a non-negative number", raw)
	}
	if n > max {
		return 0, fmt.Errorf("limit %d is above the maximum of %d", n, max)
	}
	return n, nil
}

// parseOffset reads the optional offset parameter. Surrounding whitespace is
// tolerated, the same way a detail endpoint reads its window.
func parseOffset(raw string) (int, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("offset %q is not a non-negative number", raw)
	}
	return n, nil
}
