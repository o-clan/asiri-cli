package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"

	"github.com/o-clan/asiri/cli/internal/asiri"
	"github.com/o-clan/asiri/cli/internal/store"
)

var asiriRefPattern = regexp.MustCompile(`asiri://[A-Za-z0-9][A-Za-z0-9/_-]{1,96}/[A-Za-z0-9][A-Za-z0-9_.-]{1,96}`)

func (a App) run(st *store.FileStore, args []string) int {
	if err := st.RequireInitialized(); err != nil {
		return a.fail(err)
	}
	workspaceArg, remaining, err := splitWorkspaceFlag(args, "run", true)
	if err != nil {
		return a.fail(err)
	}
	target, err := a.workspacePathTarget(st, workspaceArg, "run")
	if err != nil {
		return a.fail(err)
	}
	if runUsesUnsafeArgv(remaining) {
		if runUsesExplicitEnvMapping(remaining) {
			return a.fail(errors.New("run cannot combine --unsafe-argv with --env"))
		}
		return a.runWithUnsafeArgv(st, target, remaining)
	}
	if runUsesExplicitEnvMapping(remaining) {
		return a.runWithEnvMappings(st, target, remaining)
	}
	for _, arg := range remaining {
		if strings.Contains(arg, "asiri://") {
			return a.fail(errors.New("asiri:// argument substitution is disabled; use --unsafe-argv"))
		}
	}
	return a.fail(errors.New("run requires --env or --unsafe-argv"))
}

func runUsesUnsafeArgv(args []string) bool {
	return runHasLeadingOption(args, "--unsafe-argv")
}

func runUsesExplicitEnvMapping(args []string) bool {
	return runHasLeadingOption(args, "--env", "--map")
}

func runHasLeadingOption(args []string, targets ...string) bool {
	target := map[string]bool{}
	for _, item := range targets {
		target[item] = true
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return false
		}
		if target[arg] {
			return true
		}
		switch arg {
		case "--label", "--agent", "--env", "--map", "--workspace", "-w":
			i++
		case "--unsafe-argv":
		default:
			return false
		}
	}
	return false
}

func (a App) runWithEnvMappings(st *store.FileStore, target workspacePathTarget, remaining []string) int {
	var mappings []string
	var label string
	labelExplicit := false
	cmdIndex := -1
	for i := 0; i < len(remaining); i++ {
		switch remaining[i] {
		case "--env", "--map":
			if i+1 >= len(remaining) {
				return a.fail(errors.New("--env requires NAME=scope/name"))
			}
			mappings = append(mappings, remaining[i+1])
			i++
		case "--label", "--agent":
			if i+1 >= len(remaining) {
				return a.fail(fmt.Errorf("%s requires a label", remaining[i]))
			}
			if labelExplicit {
				return a.fail(errors.New("run accepts only one --label or --agent value"))
			}
			labelExplicit = true
			label = remaining[i+1]
			i++
		case "--":
			cmdIndex = i + 1
			i = len(remaining)
		default:
			if strings.HasPrefix(remaining[i], "--") {
				return a.fail(fmt.Errorf("unknown run option %s", remaining[i]))
			}
		}
	}
	if len(mappings) == 0 {
		return a.fail(errors.New("run requires at least one explicit --env NAME=scope/name mapping"))
	}
	if cmdIndex < 0 || cmdIndex >= len(remaining) {
		return a.fail(errors.New("run requires -- <command...>"))
	}
	runtime, err := runtimeAccess(st, label, filepath.Base(remaining[cmdIndex]), labelExplicit)
	if err != nil {
		return a.fail(err)
	}
	env := os.Environ()
	prepared := []envPreparedSecret{}
	for _, mapping := range mappings {
		name, path, ok := strings.Cut(mapping, "=")
		if !ok || name == "" || path == "" {
			return a.fail(fmt.Errorf("invalid env mapping %q", mapping))
		}
		fullPath, err := workspacePrefixedPath(target, path, "run")
		if err != nil {
			return a.fail(err)
		}
		release, err := a.prepareSecretRelease(st, runtime, "inject", "secret_injected", fullPath, "explicit env mapping", map[string]string{"env": name})
		if err != nil {
			_ = st.Save()
			a.syncRuntimeAuditBestEffort(st)
			return a.fail(err)
		}
		prepared = append(prepared, envPreparedSecret{preparedSecretRelease: release, EnvName: name})
	}
	preparedReleases := make([]preparedSecretRelease, 0, len(prepared))
	for _, item := range prepared {
		preparedReleases = append(preparedReleases, item.preparedSecretRelease)
	}
	if err := a.gatePreparedSecretReleases(st, runtime.Actor, preparedReleases); err != nil {
		return a.fail(err)
	}
	for _, item := range prepared {
		value, _, err := st.GetSecret(item.Path)
		if err != nil {
			a.auditFailedPreparedRelease(st, runtime.Actor, item.preparedSecretRelease, "secret release failed after audit gate: "+err.Error())
			_ = st.Save()
			a.syncRuntimeAuditBestEffort(st)
			return a.fail(err)
		}
		env = append(env, item.EnvName+"="+value)
	}
	return a.execChild(remaining[cmdIndex], remaining[cmdIndex+1:], env)
}

func (a App) runWithUnsafeArgv(st *store.FileStore, target workspacePathTarget, remaining []string) int {
	label, labelExplicit, commandArgs, err := parseUnsafeArgvArgs(remaining)
	if err != nil {
		return a.fail(err)
	}
	runtime, err := runtimeAccess(st, label, filepath.Base(commandArgs[0]), labelExplicit)
	if err != nil {
		return a.fail(err)
	}
	resolvedArgs := make([]string, len(commandArgs))
	resolvedArgs[0] = commandArgs[0]
	if strings.Contains(commandArgs[0], "asiri://") {
		return a.fail(errors.New("unsafe argv substitution is not allowed in the command name"))
	}
	prepared := []preparedSecretRelease{}
	for i, arg := range commandArgs[1:] {
		if err := a.prepareUnsafeArgvArg(st, target, runtime, arg, &prepared); err != nil {
			_ = st.Save()
			a.syncRuntimeAuditBestEffort(st)
			return a.fail(err)
		}
		resolvedArgs[i+1] = arg
	}
	if err := a.gatePreparedSecretReleases(st, runtime.Actor, prepared); err != nil {
		return a.fail(err)
	}
	values := map[string]string{}
	for _, release := range prepared {
		if _, ok := values[release.Path]; ok {
			continue
		}
		value, _, err := st.GetSecret(release.Path)
		if err != nil {
			a.auditFailedPreparedRelease(st, runtime.Actor, release, "secret release failed after audit gate: "+err.Error())
			_ = st.Save()
			a.syncRuntimeAuditBestEffort(st)
			return a.fail(err)
		}
		values[release.Path] = value
	}
	for i, arg := range resolvedArgs[1:] {
		resolved, err := replaceUnsafeArgvValues(target, arg, values)
		if err != nil {
			return a.fail(err)
		}
		resolvedArgs[i+1] = resolved
	}
	return a.execChild(resolvedArgs[0], resolvedArgs[1:], os.Environ())
}

func parseUnsafeArgvArgs(args []string) (string, bool, []string, error) {
	label := ""
	labelExplicit := false
	unsafe := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--unsafe-argv":
			unsafe = true
		case "--label", "--agent":
			if i+1 >= len(args) {
				return "", false, nil, fmt.Errorf("%s requires a label", args[i])
			}
			if labelExplicit {
				return "", false, nil, errors.New("run accepts only one --label or --agent value")
			}
			label = store.NormalizeSubjectLabel(args[i+1])
			labelExplicit = true
			i++
		case "--":
			if i+1 >= len(args) {
				return "", false, nil, errors.New("run requires a command")
			}
			if !unsafe {
				return "", false, nil, errors.New("--unsafe-argv is required for argument substitution")
			}
			return label, labelExplicit, args[i+1:], nil
		default:
			if strings.HasPrefix(args[i], "--") {
				return "", false, nil, fmt.Errorf("unknown run option %s", args[i])
			}
			if !unsafe {
				return "", false, nil, errors.New("--unsafe-argv is required for argument substitution")
			}
			return label, labelExplicit, args[i:], nil
		}
	}
	return "", false, nil, errors.New("run requires a command")
}

func (a App) resolveUnsafeArgvArg(st *store.FileStore, target workspacePathTarget, runtime runtimeAccessContext, arg string, resolvedSecrets *[]resolvedSecret) (string, error) {
	if !strings.Contains(arg, "asiri://") {
		return arg, nil
	}
	matches := asiriRefPattern.FindAllStringIndex(arg, -1)
	if len(matches) == 0 {
		return "", errors.New("invalid asiri:// reference; expected asiri://scope/name")
	}
	for offset := 0; ; {
		index := strings.Index(arg[offset:], "asiri://")
		if index < 0 {
			break
		}
		start := offset + index
		covered := false
		for _, match := range matches {
			if match[0] == start {
				covered = true
				break
			}
		}
		if !covered {
			return "", errors.New("invalid asiri:// reference; expected asiri://scope/name")
		}
		offset = start + len("asiri://")
	}
	var resolveErr error
	resolved := asiriRefPattern.ReplaceAllStringFunc(arg, func(ref string) string {
		if resolveErr != nil {
			return ref
		}
		value, err := a.resolveUnsafeArgvSecret(st, target, runtime, strings.TrimPrefix(ref, "asiri://"), resolvedSecrets)
		if err != nil {
			resolveErr = err
			return ref
		}
		return value
	})
	if resolveErr != nil {
		return "", resolveErr
	}
	return resolved, nil
}

func (a App) prepareUnsafeArgvArg(st *store.FileStore, target workspacePathTarget, runtime runtimeAccessContext, arg string, releases *[]preparedSecretRelease) error {
	refs, err := unsafeArgvRefs(arg)
	if err != nil {
		return err
	}
	for _, ref := range refs {
		fullPath, err := workspacePrefixedPath(target, strings.TrimPrefix(ref, "asiri://"), "run")
		if err != nil {
			return err
		}
		release, err := a.prepareSecretRelease(st, runtime, "inject", "secret_unsafe_argv_injected", fullPath, "unsafe argv materialization", map[string]string{"mode": "unsafe-argv"})
		if err != nil {
			return err
		}
		*releases = append(*releases, release)
	}
	return nil
}

func unsafeArgvRefs(arg string) ([]string, error) {
	if !strings.Contains(arg, "asiri://") {
		return nil, nil
	}
	matches := asiriRefPattern.FindAllStringIndex(arg, -1)
	if len(matches) == 0 {
		return nil, errors.New("invalid asiri:// reference; expected asiri://scope/name")
	}
	for offset := 0; ; {
		index := strings.Index(arg[offset:], "asiri://")
		if index < 0 {
			break
		}
		start := offset + index
		covered := false
		for _, match := range matches {
			if match[0] == start {
				covered = true
				break
			}
		}
		if !covered {
			return nil, errors.New("invalid asiri:// reference; expected asiri://scope/name")
		}
		offset = start + len("asiri://")
	}
	return asiriRefPattern.FindAllString(arg, -1), nil
}

func replaceUnsafeArgvValues(target workspacePathTarget, arg string, values map[string]string) (string, error) {
	if _, err := unsafeArgvRefs(arg); err != nil {
		return "", err
	}
	var resolveErr error
	resolved := asiriRefPattern.ReplaceAllStringFunc(arg, func(ref string) string {
		if resolveErr != nil {
			return ref
		}
		fullPath, err := workspacePrefixedPath(target, strings.TrimPrefix(ref, "asiri://"), "run")
		if err != nil {
			resolveErr = err
			return ref
		}
		value, ok := values[fullPath]
		if !ok {
			resolveErr = fmt.Errorf("secret %s was not prepared for unsafe argv materialization", fullPath)
			return ref
		}
		return value
	})
	if resolveErr != nil {
		return "", resolveErr
	}
	return resolved, nil
}

func (a App) resolveUnsafeArgvSecret(st *store.FileStore, target workspacePathTarget, runtime runtimeAccessContext, shortPath string, resolvedSecrets *[]resolvedSecret) (string, error) {
	fullPath, err := workspacePrefixedPath(target, shortPath, "run")
	if err != nil {
		return "", err
	}
	allowed, reason := st.CheckPolicy(runtime.Actor, fullPath, "inject")
	scope, name, parseErr := store.ParseSecretPath(fullPath)
	metadataScope := ""
	if parseErr == nil {
		metadataScope = scope
	}
	metadata := runtimeAuditMetadata(st, metadataScope, runtime.Label, runtime.LabelType, map[string]string{"mode": "unsafe-argv"})
	if !allowed {
		if parseErr == nil {
			st.Audit(runtime.Actor, "secret_unsafe_argv_injected", "denied", scope, store.HashSecretName(scope, name), reason, metadata)
		} else {
			st.Audit(runtime.Actor, "secret_unsafe_argv_injected", "denied", "", "", reason, metadata)
		}
		return "", fmt.Errorf("%s: authenticated runtime cannot inject %s", reason, fullPath)
	}
	secret, err := st.SecretMetadata(fullPath)
	if err != nil {
		return "", err
	}
	if err := st.CheckSecretReadable(fullPath); err != nil {
		st.Audit(runtime.Actor, "secret_unsafe_argv_injected", "failed", secret.Scope, secret.NameHash, "secret not locally usable: "+err.Error(), metadata)
		return "", err
	}
	if err := a.gateSecretRelease(st, runtime.Actor, "secret_unsafe_argv_injected", secret.Scope, secret.NameHash, "unsafe argv materialization", metadata); err != nil {
		return "", err
	}
	value, _, err := st.GetSecret(fullPath)
	if err != nil {
		st.Audit(runtime.Actor, "secret_unsafe_argv_injected", "failed", secret.Scope, secret.NameHash, "secret release failed after audit gate: "+err.Error(), metadata)
		return "", err
	}
	*resolvedSecrets = append(*resolvedSecrets, resolvedSecret{Path: fullPath, Scope: secret.Scope, Name: secret.Name, Hash: secret.NameHash, Value: value})
	return value, nil
}

func (a App) auditDeniedSecretUse(st *store.FileStore, runtime runtimeAccessContext, fullPath, reason string) {
	scope, name, err := store.ParseSecretPath(fullPath)
	if err != nil {
		metadata := runtimeAuditMetadata(st, "", runtime.Label, runtime.LabelType, nil)
		st.Audit(runtime.Actor, "secret_injected", "denied", "", "", reason, metadata)
		return
	}
	metadata := runtimeAuditMetadata(st, scope, runtime.Label, runtime.LabelType, nil)
	st.Audit(runtime.Actor, "secret_injected", "denied", scope, store.HashSecretName(scope, name), reason, metadata)
}

func (a App) execChild(name string, args []string, env []string) int {
	signals, stop := notifyTermination()
	defer stop()
	return a.execChildWithSignals(signals, name, args, env)
}

// notifyTermination catches the signals that would otherwise end Asiri before
// its deferred cleanup runs. Signals ignored at startup, as under nohup, stay ignored.
func notifyTermination() (<-chan os.Signal, func()) {
	signals := make(chan os.Signal, 8)
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} {
		if !signal.Ignored(sig) {
			signal.Notify(signals, sig)
		}
	}
	return signals, func() { signal.Stop(signals) }
}

func (a App) execChildWithSignals(signals <-chan os.Signal, name string, args []string, env []string) int {
	command := exec.Command(name, args...)
	command.Env = env
	command.Stdout = a.Out
	command.Stderr = a.Err
	command.Stdin = os.Stdin
	select {
	case sig := <-signals:
		return signalExitCode(sig)
	default:
	}
	if err := command.Start(); err != nil {
		return a.fail(err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	interrupted := false
	for {
		select {
		case sig := <-signals:
			// The terminal already sent Ctrl-C to the child, and a duplicate makes
			// tools such as Terraform abandon their graceful shutdown. A direct
			// kill looks the same, so only the first interrupt is held back.
			if sig == os.Interrupt && !interrupted && inTerminalForeground() {
				interrupted = true
				continue
			}
			_ = command.Process.Signal(sig)
		case err := <-done:
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				if status, ok := exitErr.Sys().(syscall.WaitStatus); ok && status.Signaled() {
					return signalExitCode(status.Signal())
				}
				return exitErr.ExitCode()
			}
			if err != nil {
				return a.fail(err)
			}
			return 0
		}
	}
}

// signalExitCode follows the shell convention for a process ended by a signal.
func signalExitCode(sig os.Signal) int {
	if number, ok := sig.(syscall.Signal); ok {
		return 128 + int(number)
	}
	return 1
}

type resolvedSecret struct {
	Path  string
	Scope string
	Name  string
	Hash  string
	Value string
}

type preparedSecretRelease struct {
	Path        string
	Secret      asiri.Secret
	Metadata    map[string]string
	AuditAction string
	AuditReason string
}

type envPreparedSecret struct {
	preparedSecretRelease
	EnvName string
}

func (a App) prepareSecretRelease(st *store.FileStore, runtime runtimeAccessContext, action, auditAction, fullPath, auditReason string, extra map[string]string) (preparedSecretRelease, error) {
	allowed, reason := st.CheckPolicy(runtime.Actor, fullPath, action)
	scope, name, parseErr := store.ParseSecretPath(fullPath)
	metadataScope := ""
	if parseErr == nil {
		metadataScope = scope
	}
	metadata := runtimeAuditMetadata(st, metadataScope, runtime.Label, runtime.LabelType, extra)
	if !allowed {
		if parseErr == nil {
			st.Audit(runtime.Actor, auditAction, "denied", scope, store.HashSecretName(scope, name), reason, metadata)
		} else {
			st.Audit(runtime.Actor, auditAction, "denied", "", "", reason, metadata)
		}
		return preparedSecretRelease{}, fmt.Errorf("%s: authenticated runtime cannot %s %s", reason, action, fullPath)
	}
	secret, err := st.SecretMetadata(fullPath)
	if err != nil {
		return preparedSecretRelease{}, err
	}
	if err := st.CheckSecretReadable(fullPath); err != nil {
		st.Audit(runtime.Actor, auditAction, "failed", secret.Scope, secret.NameHash, "secret not locally usable: "+err.Error(), metadata)
		return preparedSecretRelease{}, err
	}
	if auditReason == "" {
		auditReason = fmt.Sprintf("%s materialization", action)
	}
	return preparedSecretRelease{Path: fullPath, Secret: secret, Metadata: metadata, AuditAction: auditAction, AuditReason: auditReason}, nil
}

func (a App) gatePreparedSecretRelease(st *store.FileStore, actor string, release preparedSecretRelease) error {
	return a.gateSecretRelease(st, actor, release.AuditAction, release.Secret.Scope, release.Secret.NameHash, release.AuditReason, release.Metadata)
}

func (a App) gatePreparedSecretReleases(st *store.FileStore, actor string, releases []preparedSecretRelease) error {
	if len(releases) == 0 {
		return nil
	}
	strictReleases := []preparedSecretRelease{}
	bufferedReleases := []preparedSecretRelease{}
	for _, release := range releases {
		if st.ResolveEnvelopeAuditMode(release.Secret.Scope) == asiri.AuditModeStrict {
			strictReleases = append(strictReleases, release)
		} else {
			bufferedReleases = append(bufferedReleases, release)
		}
	}
	strictEvents, strictReleasesByEventID := appendPreparedReleaseAuditGroups(st, actor, strictReleases)
	if len(strictEvents) > 0 {
		if err := a.saveRuntimeAuditAppendsWithRetry(st, strictEvents); err != nil {
			return err
		}
		if err := a.syncRuntimeAuditStrictBatch(st, strictEvents); err != nil {
			failedEvents := make([]asiri.AuditEvent, 0, len(strictEvents))
			for _, event := range strictEvents {
				group := strictReleasesByEventID[event.ID]
				failedMetadata := copyStringMap(event.Metadata)
				if failedMetadata == nil {
					failedMetadata = map[string]string{}
				}
				failedMetadata["blockedLocalAuditId"] = event.ID
				failedMetadata["blockedEventDigest"] = event.Digest
				st.Audit(actor, event.Action, "failed", event.Scope, event.SecretNameHash, "secret release blocked because strict audit ack failed: "+err.Error(), failedMetadata)
				failedEvent, ok := st.AuditEventByID(st.LatestAuditEventID())
				if ok && len(group) > 0 {
					failedEvents = append(failedEvents, failedEvent)
				}
			}
			if saveErr := a.saveRuntimeAuditAppendsWithRetry(st, failedEvents); saveErr != nil {
				return fmt.Errorf("strict audit ack required before secret release: %w; failed to persist failed audit record: %v", err, saveErr)
			}
			return fmt.Errorf("strict audit ack required before secret release: %w", err)
		}
	}
	bufferedEvents, _ := appendPreparedReleaseAuditGroups(st, actor, bufferedReleases)
	if len(bufferedReleases) > 0 {
		if err := a.saveRuntimeAuditAppendsWithRetry(st, bufferedEvents); err != nil {
			return err
		}
		a.syncRuntimeAuditBestEffort(st)
	}
	return nil
}

const preparedReleaseAuditGroupMaxSecrets = 50

func appendPreparedReleaseAuditGroups(st *store.FileStore, actor string, releases []preparedSecretRelease) ([]asiri.AuditEvent, map[string][]preparedSecretRelease) {
	type releaseGroup struct {
		releases []preparedSecretRelease
	}
	groupsByKey := map[string]*releaseGroup{}
	groupOrder := []string{}
	for _, release := range releases {
		metadata, _ := json.Marshal(release.Metadata)
		key := release.AuditAction + "\x00" + release.AuditReason + "\x00" + string(metadata)
		if groupsByKey[key] == nil {
			groupsByKey[key] = &releaseGroup{}
			groupOrder = append(groupOrder, key)
		}
		groupsByKey[key].releases = append(groupsByKey[key].releases, release)
	}
	events := []asiri.AuditEvent{}
	releasesByEventID := map[string][]preparedSecretRelease{}
	for _, key := range groupOrder {
		group := groupsByKey[key].releases
		groupID := store.NewID("agrp")
		parts := (len(group) + preparedReleaseAuditGroupMaxSecrets - 1) / preparedReleaseAuditGroupMaxSecrets
		for start := 0; start < len(group); start += preparedReleaseAuditGroupMaxSecrets {
			end := start + preparedReleaseAuditGroupMaxSecrets
			if end > len(group) {
				end = len(group)
			}
			chunk := group[start:end]
			first := chunk[0]
			scope := first.Secret.Scope
			hashes := make([]string, 0, len(chunk))
			for _, release := range chunk {
				if release.Secret.Scope != scope {
					scope = ""
				}
				hashes = append(hashes, release.Secret.NameHash)
			}
			sort.Strings(hashes)
			metadata := copyStringMap(first.Metadata)
			secretNameHash := first.Secret.NameHash
			if len(chunk) > 1 || parts > 1 {
				if metadata == nil {
					metadata = map[string]string{}
				}
				metadata["auditGroupId"] = groupID
				metadata["auditGroupPart"] = fmt.Sprintf("%d", start/preparedReleaseAuditGroupMaxSecrets+1)
				metadata["auditGroupParts"] = fmt.Sprintf("%d", parts)
				metadata["secretCount"] = fmt.Sprintf("%d", len(chunk))
				metadata["secretNameHashes"] = strings.Join(hashes, ",")
				secretNameHash = ""
			}
			st.Audit(actor, first.AuditAction, "allowed", scope, secretNameHash, first.AuditReason, metadata)
			if event, ok := st.AuditEventByID(st.LatestAuditEventID()); ok {
				events = append(events, event)
				releasesByEventID[event.ID] = chunk
			}
		}
	}
	return events, releasesByEventID
}

func (a App) auditFailedPreparedRelease(st *store.FileStore, actor string, release preparedSecretRelease, reason string) {
	st.Audit(actor, release.AuditAction, "failed", release.Secret.Scope, release.Secret.NameHash, reason, release.Metadata)
}
