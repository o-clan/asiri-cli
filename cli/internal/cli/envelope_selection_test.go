package cli

import (
	"strings"
	"testing"
)

func TestResolvedEnvelopeSelectionKeepsSiblingPrefixesOut(t *testing.T) {
	selection := resolvedEnvelopeSelection{Envelopes: []string{"oclan-co/prod/api"}, IncludeDescendants: true}
	for _, scope := range []string{"oclan-co/prod/api", "oclan-co/prod/api/worker"} {
		if !selection.matches(scope) {
			t.Fatalf("expected selection to include %s", scope)
		}
	}
	if selection.matches("oclan-co/prod/api-private") {
		t.Fatal("descendant selection crossed a sibling-prefix boundary")
	}
	selection.IncludeDescendants = false
	if selection.matches("oclan-co/prod/api/worker") {
		t.Fatal("direct envelope selection included a child envelope")
	}
}

func TestScopedSyncRequiresMatchingControlPlaneConfirmation(t *testing.T) {
	requested := resolvedEnvelopeSelection{Envelopes: []string{"oclan-co/prod/api", "oclan-co/staging/api"}, IncludeDescendants: true}
	if err := validateSyncBundleSelection(syncBundleResponse{}, requested); err == nil || !strings.Contains(err.Error(), "did not confirm") {
		t.Fatalf("missing selection confirmation should fail, got %v", err)
	}
	confirmed := syncBundleResponse{Selection: &resolvedEnvelopeSelection{
		Envelopes:          []string{"oclan-co/staging/api", "oclan-co/prod/api"},
		IncludeDescendants: true,
	}}
	if err := validateSyncBundleSelection(confirmed, requested); err != nil {
		t.Fatalf("matching selection confirmation failed: %v", err)
	}
	confirmed.Selection.IncludeDescendants = false
	if err := validateSyncBundleSelection(confirmed, requested); err == nil || !strings.Contains(err.Error(), "different envelope") {
		t.Fatalf("mismatched selection confirmation should fail, got %v", err)
	}
}

func TestEnvelopeSelectionFlagsRequireExplicitEnvelope(t *testing.T) {
	for command, parse := range map[string]func([]string) error{
		"pull":   func(args []string) error { _, err := parsePullArgs(args); return err },
		"sync":   func(args []string) error { _, err := parseSyncArgs(args); return err },
		"rewrap": func(args []string) error { _, err := parseRewrapArgs(args); return err },
		"push":   func(args []string) error { _, err := parsePushArgs(args); return err },
	} {
		t.Run(command, func(t *testing.T) {
			err := parse([]string{"--workspace", "oclan-co", "--include-descendants"})
			if err == nil || !strings.Contains(err.Error(), "requires") {
				t.Fatalf("include-descendants without an envelope should fail, got %v", err)
			}
		})
	}
}
