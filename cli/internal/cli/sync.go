package cli

import (
	"errors"
	"fmt"

	"github.com/o-clan/asiri/cli/internal/store"
)

func (a App) sync(st *store.FileStore, args []string) int {
	if err := st.RequireInitialized(); err != nil {
		return a.fail(err)
	}
	if st.State.ControlPlane == nil {
		return a.fail(errors.New("asiri is not linked to a control plane"))
	}
	options, err := parseSyncArgs(args)
	if err != nil {
		return a.fail(err)
	}
	if options.DryRun {
		return a.syncDryRun(st, options)
	}
	pullArgs := []string{"--workspace", options.Workspace, "--force"}
	pullArgs = appendEnvelopeSelectionArgs(pullArgs, options.envelopeSelection)
	if code := a.pullForSync(st, pullArgs); code != 0 {
		return code
	}
	if st.State.ControlPlane.Source == "service-account" {
		fmt.Fprintf(a.Out, "✓ Synchronized receive-only workspace %s with the control-plane ledger\n", options.Workspace)
		return 0
	}
	pushArgs := appendEnvelopeSelectionArgs([]string{"--workspace", options.Workspace}, options.envelopeSelection)
	if code := a.pushForSync(st, pushArgs); code != 0 {
		return code
	}
	fmt.Fprintf(a.Out, "✓ Finished reconciliation for workspace %s against the control-plane ledger\n", options.Workspace)
	return 0
}

type syncOptions struct {
	Workspace string
	DryRun    bool
	envelopeSelection
}

func parseSyncArgs(args []string) (syncOptions, error) {
	workspace, remaining, err := splitWorkspaceFlag(args, "sync", true)
	if err != nil {
		return syncOptions{}, err
	}
	options := syncOptions{Workspace: workspace}
	for i := 0; i < len(remaining); i++ {
		switch remaining[i] {
		case "--dry-run":
			options.DryRun = true
		case "--envelope":
			i, err = appendEnvelopeArg(&options.envelopeSelection, remaining, i, "sync", "--envelope")
			if err != nil {
				return syncOptions{}, err
			}
		case "--include-descendants":
			options.IncludeDescendants = true
		default:
			return syncOptions{}, fmt.Errorf("unknown option %q", remaining[i])
		}
	}
	if err := options.envelopeSelection.validate("sync"); err != nil {
		return syncOptions{}, err
	}
	return options, nil
}

func appendEnvelopeSelectionArgs(args []string, selection envelopeSelection) []string {
	for _, envelope := range selection.Envelopes {
		args = append(args, "--envelope", envelope)
	}
	if selection.IncludeDescendants {
		args = append(args, "--include-descendants")
	}
	return args
}

func (a App) syncDryRun(st *store.FileStore, options syncOptions) int {
	var accessToken string
	err := a.withProgress("Checking control-plane session", func() error {
		var accessErr error
		accessToken, accessErr = ensureControlPlaneAccess(st.State.ControlPlane.Origin, st)
		return accessErr
	})
	if err != nil {
		return a.fail(err)
	}
	var target remoteWorkspaceResponse
	err = a.withProgress("Resolving workspace", func() error {
		var targetErr error
		target, accessToken, targetErr = a.remoteWorkspaceTarget(st, accessToken, options.Workspace)
		return targetErr
	})
	if err != nil {
		return a.fail(err)
	}
	selection, err := resolveEnvelopeSelection(st, target.Slug, "sync", options.envelopeSelection)
	if err != nil {
		return a.fail(err)
	}
	bundle, err := a.downloadSyncBundle(st, accessToken, target, selection)
	if err != nil {
		return a.fail(err)
	}
	// Push planning can refresh the session and save the live vault.
	preview := &store.FileStore{State: st.State}
	preview.State.Secrets = cloneLocalSecrets(st.State.Secrets)
	if _, err := preview.ReconcileRemoteTombstonesInScopes(target.ID, target.Slug, bundle.Tombstones, selection.matches); err != nil {
		return a.fail(err)
	}
	fmt.Fprintf(a.Out, "Would import up to %d encrypted secret version(s) and reconcile %d deletion tombstone(s)\n", len(bundle.EncryptedSecrets), len(bundle.Tombstones))
	if st.State.ControlPlane.Source == "service-account" {
		fmt.Fprintf(a.Out, "Would synchronize receive-only workspace %s with the control-plane ledger\n", target.Slug)
		return 0
	}
	pushArgs := appendEnvelopeSelectionArgs([]string{"--workspace", options.Workspace, "--dry-run"}, options.envelopeSelection)
	if code := a.pushWithMode(st, pushArgs, true, preview); code != 0 {
		return code
	}
	fmt.Fprintf(a.Out, "Would finish reconciliation for workspace %s against the control-plane ledger\n", target.Slug)
	return 0
}
