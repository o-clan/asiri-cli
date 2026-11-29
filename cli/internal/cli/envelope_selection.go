package cli

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/o-clan/asiri/cli/internal/store"
)

type envelopeSelection struct {
	Envelopes          []string
	IncludeDescendants bool
}

func (selection envelopeSelection) HasTargets() bool {
	return len(selection.Envelopes) > 0
}

func (selection envelopeSelection) validate(command string) error {
	if selection.IncludeDescendants && len(selection.Envelopes) == 0 {
		return fmt.Errorf("%s --include-descendants requires at least one --envelope", command)
	}
	return nil
}

func appendEnvelopeArg(selection *envelopeSelection, args []string, index int, command, flag string) (int, error) {
	if index+1 >= len(args) || strings.HasPrefix(args[index+1], "-") {
		return index, fmt.Errorf("%s %s requires an envelope", command, flag)
	}
	selection.Envelopes = append(selection.Envelopes, args[index+1])
	return index + 1, nil
}

type resolvedEnvelopeSelection struct {
	Envelopes          []string `json:"envelopes"`
	IncludeDescendants bool     `json:"includeDescendants"`
}

func (selection resolvedEnvelopeSelection) HasTargets() bool {
	return len(selection.Envelopes) > 0
}

func resolveEnvelopeSelection(st *store.FileStore, workspaceSlug, command string, selection envelopeSelection) (resolvedEnvelopeSelection, error) {
	if err := selection.validate(command); err != nil {
		return resolvedEnvelopeSelection{}, err
	}
	if len(selection.Envelopes) == 0 {
		return resolvedEnvelopeSelection{}, nil
	}
	target := workspacePathTarget{Slug: workspaceSlug, KnownSlugs: knownWorkspaceSlugs(st)}
	seen := make(map[string]bool, len(selection.Envelopes))
	resolved := resolvedEnvelopeSelection{IncludeDescendants: selection.IncludeDescendants}
	for _, envelope := range selection.Envelopes {
		fullScope, err := workspacePrefixedScope(target, envelope, command)
		if err != nil {
			return resolvedEnvelopeSelection{}, err
		}
		if seen[fullScope] {
			continue
		}
		seen[fullScope] = true
		resolved.Envelopes = append(resolved.Envelopes, fullScope)
	}
	sort.Strings(resolved.Envelopes)
	return resolved, nil
}

func (selection resolvedEnvelopeSelection) matches(scope string) bool {
	if len(selection.Envelopes) == 0 {
		return true
	}
	for _, envelope := range selection.Envelopes {
		if scope == envelope || (selection.IncludeDescendants && strings.HasPrefix(scope, envelope+"/")) {
			return true
		}
	}
	return false
}

func (selection resolvedEnvelopeSelection) appendQuery(endpoint string) string {
	if len(selection.Envelopes) == 0 {
		return endpoint
	}
	separator := "?"
	if strings.Contains(endpoint, "?") {
		separator = "&"
	}
	var query strings.Builder
	query.WriteString(endpoint)
	for _, envelope := range selection.Envelopes {
		query.WriteString(separator)
		query.WriteString("envelope=")
		query.WriteString(url.QueryEscape(envelope))
		separator = "&"
	}
	if selection.IncludeDescendants {
		query.WriteString(separator)
		query.WriteString("includeDescendants=1")
	}
	return query.String()
}

func validateSyncBundleSelection(bundle syncBundleResponse, requested resolvedEnvelopeSelection) error {
	if !requested.HasTargets() {
		return nil
	}
	if bundle.Selection == nil {
		return errors.New("control plane did not confirm the requested envelope selection")
	}
	actual := resolvedEnvelopeSelection{
		Envelopes:          append([]string(nil), bundle.Selection.Envelopes...),
		IncludeDescendants: bundle.Selection.IncludeDescendants,
	}
	sort.Strings(actual.Envelopes)
	if actual.IncludeDescendants != requested.IncludeDescendants || strings.Join(actual.Envelopes, "\x00") != strings.Join(requested.Envelopes, "\x00") {
		return errors.New("control plane returned a sync bundle for a different envelope selection")
	}
	for _, secret := range bundle.EncryptedSecrets {
		if !requested.matches(secret.Scope) {
			return errors.New("control plane returned an encrypted secret outside the requested envelope selection")
		}
	}
	for _, tombstone := range bundle.Tombstones {
		if !requested.matches(tombstone.Scope) {
			return errors.New("control plane returned a deletion tombstone outside the requested envelope selection")
		}
	}
	for _, scope := range bundle.Scopes {
		if !requested.matches(scope.Path) {
			return errors.New("control plane returned audit settings outside the requested envelope selection")
		}
	}
	return nil
}

func filterRemoteSecretRecords(records []remoteSecretRecord, selection resolvedEnvelopeSelection) []remoteSecretRecord {
	if !selection.HasTargets() {
		return records
	}
	filtered := make([]remoteSecretRecord, 0, len(records))
	for _, record := range records {
		if selection.matches(record.Scope) {
			filtered = append(filtered, record)
		}
	}
	return filtered
}
