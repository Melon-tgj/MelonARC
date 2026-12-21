package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/melon-tgj/melonarc/internal/api"
	"github.com/melon-tgj/melonarc/internal/policy"
)

type stateProber struct{}

func (stateProber) Probe(context.Context, string) (time.Duration, error) { return 0, nil }

func TestPoliciesExposeCanSelectFromPolicyType(t *testing.T) {
	reg := policy.NewRegistry()
	manual, err := policy.NewSelect("manual", []string{"a", "b"}, "a")
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.AddGroup(manual); err != nil {
		t.Fatal(err)
	}
	auto, err := policy.NewURLTest("auto", []string{"a", "b"}, stateProber{}, time.Hour, time.Second, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.AddGroup(auto); err != nil {
		t.Fatal(err)
	}
	fallback, err := policy.NewFallback("fallback", []string{"a", "b"}, stateProber{}, time.Hour, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.AddGroup(fallback); err != nil {
		t.Fatal(err)
	}

	state := &daemonState{registry: reg}
	got := state.Policies(context.Background())
	if len(got) != 3 {
		t.Fatalf("len = %d, want 3: %+v", len(got), got)
	}
	byName := map[string]api.PolicyView{}
	for _, p := range got {
		byName[p.Name] = p
	}
	if !byName["manual"].CanSelect {
		t.Fatalf("manual must be selectable: %+v", byName["manual"])
	}
	if byName["auto"].CanSelect {
		t.Fatalf("url-test must not be selectable: %+v", byName["auto"])
	}
	if byName["fallback"].CanSelect {
		t.Fatalf("fallback must not be selectable: %+v", byName["fallback"])
	}
}

func TestSelectPolicyRejectsAutomaticGroups(t *testing.T) {
	reg := policy.NewRegistry()
	auto, err := policy.NewURLTest("auto", []string{"a", "b"}, stateProber{}, time.Hour, time.Second, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.AddGroup(auto); err != nil {
		t.Fatal(err)
	}
	fallback, err := policy.NewFallback("fallback", []string{"a", "b"}, stateProber{}, time.Hour, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.AddGroup(fallback); err != nil {
		t.Fatal(err)
	}

	state := &daemonState{registry: reg}
	for _, name := range []string{"auto", "fallback"} {
		_, err := state.SelectPolicy(context.Background(), name, "b")
		var re *api.RequestError
		if !errors.As(err, &re) {
			t.Fatalf("%s: err = %T %v, want RequestError", name, err, err)
		}
		if re.Status != 409 || re.Code != "not_selectable" {
			t.Fatalf("%s: err = %+v, want 409 not_selectable", name, re)
		}
	}
}

func TestSelectPolicySelectsManualGroup(t *testing.T) {
	reg := policy.NewRegistry()
	manual, err := policy.NewSelect("manual", []string{"a", "b"}, "a")
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.AddGroup(manual); err != nil {
		t.Fatal(err)
	}
	state := &daemonState{registry: reg}
	view, err := state.SelectPolicy(context.Background(), "manual", "b")
	if err != nil {
		t.Fatalf("select: %v", err)
	}
	if view.Previous != "a" || view.Active != "b" {
		t.Fatalf("view = %+v", view)
	}
}
