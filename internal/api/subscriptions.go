package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

// handleSubscriptions serves the summary of every declared subscription.
func (s *Server) handleSubscriptions(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), handlerTimeout)
	defer cancel()
	view := s.provider.Subscriptions(ctx)
	if view.Subscriptions == nil {
		view.Subscriptions = []SubscriptionView{}
	}
	writeJSON(w, http.StatusOK, view)
}

// handleSubscriptionCreate writes one declaration and installs the nodes it
// contributes. The URL is never put in the audit detail: subscription links
// commonly carry a private token, and the audit ring is readable by every local
// client with a token of its own.
func (s *Server) handleSubscriptionCreate(w http.ResponseWriter, r *http.Request) {
	var req SubscriptionCreateRequest
	if err := decodeBody(r, &req); err != nil {
		s.record(r, ActionSubscriptionCreate, ResultFailed, "malformed request: "+err.Error())
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	defer drainBody(r)
	name := strings.TrimSpace(req.Name)
	if name == "" {
		s.record(r, ActionSubscriptionCreate, ResultFailed, "no name given")
		writeError(w, http.StatusBadRequest, "bad_request", "name is required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), reloadTimeout)
	defer cancel()
	view, created, err := s.provider.CreateSubscription(ctx, req)
	if err != nil {
		s.record(r, ActionSubscriptionCreate, ResultFailed, name+": "+err.Error())
		writeProviderError(w, err)
		return
	}
	result := "already declared"
	if created {
		result = "created"
	}
	s.record(r, ActionSubscriptionCreate, ResultOK, name+": "+result)
	if created {
		writeJSON(w, http.StatusCreated, view)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// handleSubscriptionUpdate replaces the values of one declared subscription.
// The name is the path segment, so the body cannot rename a declaration; the
// URL is kept out of the audit detail for the same reason as on create. A
// request whose values are already declared is a successful no-change answer.
func (s *Server) handleSubscriptionUpdate(w http.ResponseWriter, r *http.Request) {
	var req SubscriptionUpdateRequest
	if err := decodeBody(r, &req); err != nil {
		s.record(r, ActionSubscriptionUpdate, ResultFailed, "malformed request: "+err.Error())
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	defer drainBody(r)
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		s.record(r, ActionSubscriptionUpdate, ResultFailed, "no name given")
		writeError(w, http.StatusNotFound, "unknown_subscription", "no subscription is named here")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), reloadTimeout)
	defer cancel()
	view, updated, err := s.provider.UpdateSubscription(ctx, name, req)
	if err != nil {
		s.record(r, ActionSubscriptionUpdate, ResultFailed, name+": "+err.Error())
		writeProviderError(w, err)
		return
	}
	result := "unchanged"
	if updated {
		result = "updated"
	}
	s.record(r, ActionSubscriptionUpdate, ResultOK, name+": "+result)
	writeJSON(w, http.StatusOK, view)
}

// handleSubscriptionDelete removes one declared subscription. The name is a
// path segment and the request takes no body; the audit detail carries only the
// name and the outcome, never the address of a declared source.
func (s *Server) handleSubscriptionDelete(w http.ResponseWriter, r *http.Request) {
	defer drainBody(r)
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		s.record(r, ActionSubscriptionDelete, ResultFailed, "no name given")
		writeError(w, http.StatusNotFound, "unknown_subscription", "no subscription is named here")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), reloadTimeout)
	defer cancel()
	view, err := s.provider.DeleteSubscription(ctx, name)
	if err != nil {
		s.record(r, ActionSubscriptionDelete, ResultFailed, name+": "+err.Error())
		writeProviderError(w, err)
		return
	}
	s.record(r, ActionSubscriptionDelete, ResultOK, name+": deleted")
	writeJSON(w, http.StatusOK, view)
}

// handleSubscriptionSkipped serves one page of a subscription's skip detail.
//
// The name is a path segment, so a subscription whose name contains a slash —
// configuration names may — arrives percent-encoded and is decoded by the mux
// before it reaches here.
func (s *Server) handleSubscriptionSkipped(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	offset, limit, err := parseSkippedPage(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if name == "" {
		writeError(w, http.StatusNotFound, "unknown_subscription", "no subscription is named here")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), handlerTimeout)
	defer cancel()
	view, err := s.provider.SubscriptionSkipped(ctx, name, offset, limit)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	if view.Skipped == nil {
		view.Skipped = []SkippedEntryView{}
	}
	writeJSON(w, http.StatusOK, view)
}

// handleSubscriptionRefresh forces one declared subscription to fetch now.
// The name is a path segment like the skipped-detail endpoint, so a name with
// a slash arrives percent-encoded and is decoded by the mux before it gets
// here. The response always describes what is in force after the attempt: a
// failed fetch keeps the previous nodes and reports them with an Error.
func (s *Server) handleSubscriptionRefresh(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		writeError(w, http.StatusNotFound, "unknown_subscription", "no subscription is named here")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), reloadTimeout)
	defer cancel()
	view, err := s.provider.RefreshSubscription(ctx, name)
	if err != nil {
		s.record(r, ActionSubscriptionRefresh, ResultFailed, name+": "+err.Error())
		writeProviderError(w, err)
		return
	}
	detail := fmt.Sprintf("%s: refreshed=%t reloaded=%t nodes=%d", name, view.Refreshed, view.Reloaded, view.Nodes)
	if view.Error != "" {
		detail += ": " + view.Error
	}
	s.record(r, ActionSubscriptionRefresh, ResultOK, detail)
	writeJSON(w, http.StatusOK, view)
}

// parseSkippedPage reads the two parameters of a skip-detail page through the
// shared paging convention.
//
// They are separate from the single limit of the other read endpoints because a
// detail is walked rather than truncated: a client asks for the window it has
// not shown yet, and the total tells it when to stop. Only this endpoint's
// policy differs; parsing stays in paging.go.
func parseSkippedPage(r *http.Request) (int, int, error) {
	page, err := ParsePageParams(r.URL.Query(), SkippedPagePolicy)
	if err != nil {
		return 0, 0, err
	}
	return page.Offset, page.Limit, nil
}
