package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/melon-tgj/melonarc/internal/api"
	"github.com/melon-tgj/melonarc/internal/config"
)

// maxReportedReferences bounds the reference list of a refused removal. A rule
// set can contribute a great many rules with the same target, and an error
// response must stay small; the message still carries the full count.
const maxReportedReferences = 8

// deleteSubscription removes one declaration and its nodes in the same atomic
// step as a create or an update.
//
// The refusal comes before any file work: references are read from the compiled
// configuration in force, so a declaration that a policy group or rule still
// points at is reported with those parties instead of being removed and then
// rejected by validation. A removal with no references prepares the new file
// text and hands it to applySubscriptionWrite, which owns the shared commit.
func (r *reloader) deleteSubscription(ctx context.Context, name string) (api.SubscriptionDeleteView, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	name = strings.TrimSpace(name)
	if r.subs == nil {
		return api.SubscriptionDeleteView{}, api.Unprocessable("subscription_unavailable",
			"subscription management is not available in this process")
	}
	snap := r.state.snapshot()
	if !declaresSubscription(snap.cfg, name) {
		return api.SubscriptionDeleteView{}, api.NotFound("unknown_subscription",
			fmt.Sprintf("no subscription is named %q", name))
	}
	if refs, count := subscriptionReferences(snap, name); count > 0 {
		return api.SubscriptionDeleteView{}, api.ConflictWithReferences("subscription_in_use",
			fmt.Sprintf("subscription %q has %d references in policy groups or rules; remove them before deleting it", name, count),
			refs)
	}
	nodes := len(subscriptionOwnedNames(snap, name)) - 1

	path := r.path
	original, err := os.ReadFile(path)
	if err != nil {
		return api.SubscriptionDeleteView{}, api.Unprocessable("config_not_readable", err.Error())
	}
	updated, err := config.RemoveSubscription(original, name)
	if err != nil {
		var missing *config.SubscriptionMissing
		if errors.As(err, &missing) {
			return api.SubscriptionDeleteView{}, api.NotFound("unknown_subscription", err.Error())
		}
		return api.SubscriptionDeleteView{}, api.BadRequest("invalid_subscription", err.Error())
	}
	if _, err := r.applySubscriptionWrite(ctx, subscriptionWrite{
		name: name, original: original, updated: updated, verb: "deleted", action: "delete",
	}); err != nil {
		return api.SubscriptionDeleteView{}, err
	}
	return api.SubscriptionDeleteView{Subscription: name, Nodes: nodes}, nil
}

// subscriptionOwnedNames reports the names the compiled configuration gives a
// subscription: its group and the nodes its import contributed. The registry
// is the compiled graph, so node names come from the group's members rather
// than from guessing a prefix.
func subscriptionOwnedNames(snap stateSnapshot, name string) []string {
	owned := []string{name}
	if group, ok := snap.registry.Group(name); ok {
		owned = append(owned, group.Members()...)
	}
	return owned
}

// subscriptionReferences lists the policy groups and compiled rules that point
// at a subscription's group or at one of its nodes. It returns at most
// maxReportedReferences entries and the total number of references, in group
// order followed by rule priority order.
func subscriptionReferences(snap stateSnapshot, name string) ([]api.SubscriptionReference, int) {
	owned := make(map[string]bool)
	for _, target := range subscriptionOwnedNames(snap, name) {
		owned[target] = true
	}
	var refs []api.SubscriptionReference
	count := 0
	add := func(ref api.SubscriptionReference) {
		count++
		if len(refs) < maxReportedReferences {
			refs = append(refs, ref)
		}
	}
	for _, group := range snap.registry.Groups() {
		if group.Name() == name {
			continue // the subscription's own group is not a reference to itself
		}
		for _, member := range group.Members() {
			if owned[member] {
				add(api.SubscriptionReference{Kind: "group", Name: group.Name(), Target: member})
			}
		}
	}
	for _, rule := range snap.program.Rules() {
		if owned[rule.Target] {
			add(api.SubscriptionReference{Kind: "rule", Name: rule.String(), Target: rule.Target})
		}
	}
	return refs, count
}
