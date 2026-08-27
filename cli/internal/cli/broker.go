package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/o-clan/asiri/cli/internal/asiri"
	"github.com/o-clan/asiri/cli/internal/broker"
	"github.com/o-clan/asiri/cli/internal/store"
)

func (a App) broker(st *store.FileStore, args []string) int {
	if len(args) == 0 || args[0] != "start" {
		return a.fail(errors.New("broker start is required"))
	}
	if err := st.RequireInitialized(); err != nil {
		return a.fail(err)
	}
	options, err := parseBrokerStartArgs(args[1:])
	if err != nil {
		return a.fail(err)
	}
	target, err := a.workspacePathTarget(st, options.Workspace, "broker start")
	if err != nil {
		return a.fail(err)
	}
	runtime, err := runtimeAccess(st, options.Label, "broker", options.Label != "")
	if err != nil {
		return a.fail(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	var mu sync.Mutex
	runtimeStore := brokerRuntimeStore{path: st.Path, current: st}
	requestAuditSync, waitAuditSync := a.startRuntimeAuditSyncWorker(ctx)
	defer func() {
		stop()
		waitAuditSync()
	}()
	brokerOptions := broker.Options{
		Workspace:   target.Slug,
		Label:       runtime.Label,
		SocketPath:  options.SocketPath,
		ListenAddr:  options.ListenAddr,
		ClientFile:  options.ClientFile,
		TokenTTL:    options.TokenTTL,
		IdleTimeout: options.IdleTimeout,
		MaxRuntime:  options.MaxRuntime,
		Once:        options.Once,
		OnReady: func(summary broker.Summary) {
			fmt.Fprintf(a.Out, "asiri broker ready\nmode\t%s\naddress\t%s\nclient\t%s\nworkspace\t%s\nlabel\t%s\nexpires\t%s\n", summary.Mode, summary.Address, summary.ClientFile, summary.Workspace, summary.Label, summary.ExpiresAt.Format(time.RFC3339))
		},
		OnEvent: func(event broker.Event) {
			mu.Lock()
			_ = runtimeStore.audit(runtime.Actor, event.Action, event.Result, "", "", event.Reason, target.Slug, runtime.Label, runtime.LabelType, event.RequestID, nil)
			requestAuditSync(runtimeStore.currentStore())
			mu.Unlock()
		},
	}
	_, runErr := broker.Run(ctx, brokerOptions, func(requestCtx context.Context, request broker.ValueRequest) (broker.ValueResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		return a.handleBrokerValueRequest(requestCtx, &runtimeStore, target, runtime, request, requestAuditSync)
	})
	if runErr != nil {
		return a.fail(runErr)
	}
	return 0
}

type brokerRuntimeStore struct {
	path    string
	current *store.FileStore
}

func (runtime *brokerRuntimeStore) currentStore() *store.FileStore {
	return runtime.current
}

func (runtime *brokerRuntimeStore) load() (*store.FileStore, error) {
	latest, err := store.LoadRuntime(runtime.path)
	if err != nil {
		return nil, err
	}
	runtime.current = latest
	return latest, nil
}

func (runtime *brokerRuntimeStore) audit(actor, action, result, scope, nameHash, reason, workspaceSlug, label, labelType, requestID string, extra map[string]string) error {
	latest, err := runtime.load()
	if err != nil {
		return err
	}
	latest.Audit(actor, action, result, scope, nameHash, reason, brokerRuntimeAuditMetadata(latest, workspaceSlug, label, labelType, requestID, extra))
	if err := latest.Save(); err != nil {
		return err
	}
	runtime.current = latest
	return nil
}

func (a App) startRuntimeAuditSyncWorker(ctx context.Context) (func(*store.FileStore), func()) {
	return startRuntimeAuditSyncWorkerWith(ctx, a.syncRuntimeAuditBestEffort)
}

const brokerAuditBurstWindow = 10 * time.Millisecond

func startRuntimeAuditSyncWorkerWith(ctx context.Context, syncAudit func(*store.FileStore)) (func(*store.FileStore), func()) {
	requested := make(chan *store.FileStore, 256)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case first := <-requested:
				snapshots := []*store.FileStore{first}
				timer := time.NewTimer(brokerAuditBurstWindow)
			collect:
				for len(snapshots) < runtimeAuditBestEffortMaxEvents {
					select {
					case snapshot := <-requested:
						snapshots = append(snapshots, snapshot)
						if !timer.Stop() {
							select {
							case <-timer.C:
							default:
							}
						}
						timer.Reset(brokerAuditBurstWindow)
					case <-timer.C:
						break collect
					case <-ctx.Done():
						if !timer.Stop() {
							select {
							case <-timer.C:
							default:
							}
						}
						return
					}
				}
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				syncAudit(mergeRuntimeAuditSyncSnapshots(snapshots))
			}
		}
	}()
	requestSync := func(st *store.FileStore) {
		snapshot := st.RuntimeAuditSyncSnapshot()
		if snapshot == nil {
			return
		}
		select {
		case requested <- snapshot:
		default:
		}
	}
	wait := func() {
		<-done
	}
	return requestSync, wait
}

func mergeRuntimeAuditSyncSnapshots(snapshots []*store.FileStore) *store.FileStore {
	carrier := snapshots[len(snapshots)-1]
	events := make([]asiri.AuditEvent, 0, len(snapshots))
	seen := map[string]struct{}{}
	for snapshotIndex := len(snapshots) - 1; snapshotIndex >= 0; snapshotIndex-- {
		for _, event := range snapshots[snapshotIndex].State.Audit {
			if _, exists := seen[event.ID]; exists {
				continue
			}
			seen[event.ID] = struct{}{}
			events = append(events, event)
		}
	}
	carrier.SetRuntimeAuditSyncEvents(events)
	return carrier
}

type brokerStartOptions struct {
	Workspace   string
	Label       string
	SocketPath  string
	ListenAddr  string
	ClientFile  string
	TokenTTL    time.Duration
	IdleTimeout time.Duration
	MaxRuntime  time.Duration
	Once        bool
}

func parseBrokerStartArgs(args []string) (brokerStartOptions, error) {
	options := brokerStartOptions{}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--workspace", "-w":
			if options.Workspace != "" {
				return options, errors.New("broker start accepts one --workspace value")
			}
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
				return options, errors.New("--workspace requires a slug")
			}
			options.Workspace = args[i+1]
			i++
		case "--label", "--agent":
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
				return options, fmt.Errorf("%s requires a label", args[i])
			}
			if options.Label != "" {
				return options, errors.New("broker start accepts only one --label or --agent value")
			}
			options.Label = store.NormalizeSubjectLabel(args[i+1])
			i++
		case "--socket":
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
				return options, errors.New("--socket requires a path")
			}
			options.SocketPath = args[i+1]
			i++
		case "--listen":
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
				return options, errors.New("--listen requires an address")
			}
			options.ListenAddr = args[i+1]
			i++
		case "--client-file":
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
				return options, errors.New("--client-file requires a path")
			}
			options.ClientFile = args[i+1]
			i++
		case "--token-ttl":
			value, err := parseBrokerDurationFlag(args, &i, "--token-ttl")
			if err != nil {
				return options, err
			}
			options.TokenTTL = value
		case "--idle-timeout":
			value, err := parseBrokerDurationFlag(args, &i, "--idle-timeout")
			if err != nil {
				return options, err
			}
			options.IdleTimeout = value
		case "--max-runtime":
			value, err := parseBrokerDurationFlag(args, &i, "--max-runtime")
			if err != nil {
				return options, err
			}
			options.MaxRuntime = value
		case "--once":
			options.Once = true
		default:
			return options, fmt.Errorf("unknown broker start argument %q", args[i])
		}
	}
	if options.Workspace == "" {
		return options, errors.New("broker start requires --workspace")
	}
	return options, nil
}

func parseBrokerDurationFlag(args []string, index *int, flag string) (time.Duration, error) {
	if *index+1 >= len(args) || strings.HasPrefix(args[*index+1], "--") {
		return 0, fmt.Errorf("%s requires a duration", flag)
	}
	value, err := time.ParseDuration(args[*index+1])
	if err != nil {
		return 0, fmt.Errorf("%s must be a duration like 15m or 1h: %w", flag, err)
	}
	if value < time.Second {
		return 0, fmt.Errorf("%s must be at least 1s", flag)
	}
	*index = *index + 1
	return value, nil
}

func (a App) handleBrokerValueRequest(requestCtx context.Context, runtimeStore *brokerRuntimeStore, target workspacePathTarget, runtime runtimeAccessContext, request broker.ValueRequest, requestAuditSync func(*store.FileStore)) (broker.ValueResponse, error) {
	if err := requestCtx.Err(); err != nil {
		return broker.ValueResponse{}, &broker.Error{Status: http.StatusUnauthorized, Code: "token_expired", Message: "broker token expired"}
	}
	st, err := runtimeStore.load()
	if err != nil {
		return broker.ValueResponse{}, err
	}
	requestID := strings.TrimSpace(request.RequestID)
	if requestID == "" || len(requestID) > 128 {
		_ = runtimeStore.audit(runtime.Actor, "broker_request", "denied", "", "", "invalid broker request id", target.Slug, runtime.Label, runtime.LabelType, "", nil)
		requestAuditSync(runtimeStore.currentStore())
		return broker.ValueResponse{}, &broker.Error{Status: http.StatusBadRequest, Code: "invalid_request_id", Message: "broker request requires a short requestId"}
	}
	if strings.TrimSpace(request.Workspace) != target.Slug {
		_ = runtimeStore.audit(runtime.Actor, "broker_request", "denied", "", "", "broker workspace mismatch", target.Slug, runtime.Label, runtime.LabelType, requestID, nil)
		requestAuditSync(runtimeStore.currentStore())
		return broker.ValueResponse{}, &broker.Error{Status: http.StatusForbidden, Code: "workspace_mismatch", Message: "broker workspace mismatch"}
	}
	shortPath := strings.TrimSpace(request.Path)
	if shortPath == "" {
		_ = runtimeStore.audit(runtime.Actor, "broker_request", "denied", "", "", "missing broker secret path", target.Slug, runtime.Label, runtime.LabelType, requestID, nil)
		requestAuditSync(runtimeStore.currentStore())
		return broker.ValueResponse{}, &broker.Error{Status: http.StatusBadRequest, Code: "missing_path", Message: "broker request requires a secret path"}
	}
	fullPath, err := workspacePrefixedPath(target, shortPath, "broker")
	if err != nil {
		_ = runtimeStore.audit(runtime.Actor, "broker_request", "denied", "", "", "invalid broker secret path", target.Slug, runtime.Label, runtime.LabelType, requestID, nil)
		requestAuditSync(runtimeStore.currentStore())
		return broker.ValueResponse{}, &broker.Error{Status: http.StatusBadRequest, Code: "invalid_path", Message: err.Error()}
	}
	allowed, reason := st.CheckPolicy(runtime.Actor, fullPath, "broker")
	scope, name, parseErr := store.ParseSecretPath(fullPath)
	hash := ""
	if parseErr == nil {
		hash = store.HashSecretName(scope, name)
	}
	if !allowed {
		_ = runtimeStore.audit(runtime.Actor, "secret_brokered", "denied", scope, hash, reason, target.Slug, runtime.Label, runtime.LabelType, requestID, map[string]string{"mode": "broker"})
		requestAuditSync(runtimeStore.currentStore())
		return broker.ValueResponse{}, &broker.Error{Status: http.StatusForbidden, Code: "policy_denied", Message: reason}
	}
	secretMetadata, err := st.SecretMetadata(fullPath)
	if err != nil {
		message := err.Error()
		if hint := a.remoteSelectionHint(st, fullPath, runtime.Actor, "broker", false); hint != "" {
			message = hint
		}
		_ = runtimeStore.audit(runtime.Actor, "secret_brokered", "failed", scope, hash, "secret not locally usable", target.Slug, runtime.Label, runtime.LabelType, requestID, map[string]string{"mode": "broker"})
		requestAuditSync(runtimeStore.currentStore())
		return broker.ValueResponse{}, &broker.Error{Status: http.StatusNotFound, Code: "secret_not_local", Message: message}
	}
	if err := st.CheckSecretReadable(fullPath); err != nil {
		_ = runtimeStore.audit(runtime.Actor, "secret_brokered", "failed", scope, hash, "secret not locally usable", target.Slug, runtime.Label, runtime.LabelType, requestID, map[string]string{"mode": "broker"})
		requestAuditSync(runtimeStore.currentStore())
		return broker.ValueResponse{}, &broker.Error{Status: http.StatusNotFound, Code: "secret_not_local", Message: err.Error()}
	}
	if err := a.gateSecretRelease(st, runtime.Actor, "secret_brokered", secretMetadata.Scope, secretMetadata.NameHash, "broker value request", brokerRuntimeAuditMetadata(st, target.Slug, runtime.Label, runtime.LabelType, requestID, map[string]string{"mode": "broker"})); err != nil {
		runtimeStore.current = st
		return broker.ValueResponse{}, err
	}
	runtimeStore.current = st
	value, _, err := st.GetSecret(fullPath)
	if err != nil {
		message := err.Error()
		if hint := a.remoteSelectionHint(st, fullPath, runtime.Actor, "broker", false); hint != "" {
			message = hint
		}
		_ = runtimeStore.audit(runtime.Actor, "secret_brokered", "failed", scope, hash, "secret not locally usable", target.Slug, runtime.Label, runtime.LabelType, requestID, map[string]string{"mode": "broker"})
		requestAuditSync(runtimeStore.currentStore())
		return broker.ValueResponse{}, &broker.Error{Status: http.StatusNotFound, Code: "secret_not_local", Message: message}
	}
	if err := requestCtx.Err(); err != nil {
		return broker.ValueResponse{}, &broker.Error{Status: http.StatusUnauthorized, Code: "token_expired", Message: "broker token expired"}
	}
	requestAuditSync(runtimeStore.currentStore())
	return broker.ValueResponse{RequestID: requestID, Value: value}, nil
}

func brokerRuntimeAuditMetadata(st *store.FileStore, workspaceSlug, label, labelType, requestID string, extra map[string]string) map[string]string {
	metadata := runtimeAuditMetadata(st, "", label, labelType, extra)
	if metadata == nil {
		metadata = map[string]string{}
	}
	if workspaceSlug != "" {
		metadata["workspaceSlug"] = workspaceSlug
		if st != nil {
			if binding, ok := st.RemoteBindingForPrefix(workspaceSlug); ok && binding.WorkspaceID != "" {
				metadata["workspaceId"] = binding.WorkspaceID
			}
		}
	}
	if requestID != "" {
		metadata["requestId"] = requestID
	}
	return metadata
}
