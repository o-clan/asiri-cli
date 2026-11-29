package cli

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/o-clan/asiri/cli/internal/asiri"
	"github.com/o-clan/asiri/cli/internal/keystore"
	"github.com/o-clan/asiri/cli/internal/store"
)

const (
	performanceWorkspaceID   = "org_performance"
	performanceWorkspaceSlug = "performance"
	performanceRemoteDevice  = "dev_performance"
)

// TestTenThousandSecretCommandPerformance is intentionally gated because it
// creates realistic file-backed key material and multi-megabyte sync bundles.
// Run it in Docker with ASIRI_PERF_10000=1.
func TestTenThousandSecretCommandPerformance(t *testing.T) {
	if os.Getenv("ASIRI_PERF_10000") != "1" {
		t.Skip("set ASIRI_PERF_10000=1 to run the 10,000-secret command benchmark")
	}
	oldHome := os.Getenv("ASIRI_HOME")
	t.Cleanup(func() {
		_ = os.Setenv("ASIRI_HOME", oldHome)
		keystore.ClearConfiguredFileKeyStoreDir()
	})
	secretCount := 10_000
	if value := os.Getenv("ASIRI_PERF_SECRET_COUNT"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 {
			t.Fatalf("invalid ASIRI_PERF_SECRET_COUNT %q", value)
		}
		secretCount = parsed
	}
	scopedSecretCount := (secretCount + 1) / 2

	serverState := &performanceControlPlane{}
	server := httptest.NewServer(http.HandlerFunc(serverState.serveHTTP))
	defer server.Close()

	root := t.TempDir()
	sourceHome := filepath.Join(root, "source")
	emptyHome := filepath.Join(root, "empty")
	versions, records, metadata, paths, targets := preparePerformanceFixtures(t, server.URL, sourceHome, emptyHome, secretCount)
	serverState.versions = versions
	serverState.records = records
	serverState.metadata = metadata
	serverState.paths = paths
	serverState.targets = targets

	threshold := 10 * time.Second
	results := map[string]time.Duration{}
	for _, testCase := range []struct {
		name          string
		template      string
		remotePresent bool
		selectedCount int
		args          []string
		verify        func(*testing.T, string, *performanceControlPlane)
	}{
		{
			name: "push", template: sourceHome, remotePresent: false,
			args: []string{"push", "--workspace", performanceWorkspaceSlug},
			verify: func(t *testing.T, _ string, control *performanceControlPlane) {
				if atomic.LoadInt64(&control.pushCommits) != 1 || atomic.LoadInt64(&control.pushedSecrets) != int64(secretCount) {
					t.Fatalf("push did not commit one %d-secret batch: commits=%d secrets=%d", secretCount, control.pushCommits, control.pushedSecrets)
				}
			},
		},
		{
			name: "rewrap", template: sourceHome, remotePresent: true,
			args: []string{"rewrap", "--workspace", performanceWorkspaceSlug},
			verify: func(t *testing.T, _ string, control *performanceControlPlane) {
				if atomic.LoadInt64(&control.rewrappedSecrets) != int64(secretCount) {
					t.Fatalf("rewrap covered %d secrets, want %d", control.rewrappedSecrets, secretCount)
				}
			},
		},
		{
			name: "pull", template: emptyHome, remotePresent: true,
			args: []string{"pull", "--workspace", performanceWorkspaceSlug},
			verify: func(t *testing.T, home string, _ *performanceControlPlane) {
				assertPerformanceSecretCount(t, home, secretCount)
			},
		},
		{
			name: "sync", template: emptyHome, remotePresent: true,
			args: []string{"sync", "--workspace", performanceWorkspaceSlug},
			verify: func(t *testing.T, home string, control *performanceControlPlane) {
				assertPerformanceSecretCount(t, home, secretCount)
				if atomic.LoadInt64(&control.pushPlans) != 1 {
					t.Fatalf("sync did not complete its publish reconciliation: push plans=%d", control.pushPlans)
				}
			},
		},
		{
			name: "scoped-push", template: sourceHome, remotePresent: false, selectedCount: scopedSecretCount,
			args: []string{"push", "--workspace", performanceWorkspaceSlug, "--envelope", "bulk"},
			verify: func(t *testing.T, _ string, control *performanceControlPlane) {
				if atomic.LoadInt64(&control.pushCommits) != 1 || atomic.LoadInt64(&control.pushedSecrets) != int64(scopedSecretCount) {
					t.Fatalf("scoped push did not commit one %d-secret batch: commits=%d secrets=%d", scopedSecretCount, control.pushCommits, control.pushedSecrets)
				}
			},
		},
		{
			name: "scoped-rewrap", template: sourceHome, remotePresent: true, selectedCount: scopedSecretCount,
			args: []string{"rewrap", "--workspace", performanceWorkspaceSlug, "--envelope", "bulk"},
			verify: func(t *testing.T, _ string, control *performanceControlPlane) {
				if atomic.LoadInt64(&control.rewrappedSecrets) != int64(scopedSecretCount) {
					t.Fatalf("scoped rewrap covered %d secrets, want %d", control.rewrappedSecrets, scopedSecretCount)
				}
			},
		},
		{
			name: "scoped-pull", template: emptyHome, remotePresent: true, selectedCount: scopedSecretCount,
			args: []string{"pull", "--workspace", performanceWorkspaceSlug, "--envelope", "bulk"},
			verify: func(t *testing.T, home string, _ *performanceControlPlane) {
				assertPerformanceSecretCount(t, home, scopedSecretCount)
			},
		},
		{
			name: "scoped-sync", template: emptyHome, remotePresent: true, selectedCount: scopedSecretCount,
			args: []string{"sync", "--workspace", performanceWorkspaceSlug, "--envelope", "bulk"},
			verify: func(t *testing.T, home string, control *performanceControlPlane) {
				assertPerformanceSecretCount(t, home, scopedSecretCount)
				if atomic.LoadInt64(&control.pushPlans) != 1 {
					t.Fatalf("scoped sync did not complete its publish reconciliation: push plans=%d", control.pushPlans)
				}
			},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			home := filepath.Join(root, "run-"+testCase.name)
			clonePerformanceTree(t, testCase.template, home)
			setPerformanceHome(t, home)
			serverState.reset(testCase.remotePresent)

			started := time.Now()
			code := New(io.Discard, io.Discard).Run(testCase.args)
			elapsed := time.Since(started)
			results[testCase.name] = elapsed
			selectedCount := testCase.selectedCount
			if selectedCount == 0 {
				selectedCount = secretCount
			}
			t.Logf("%s %d secrets: %s", testCase.name, selectedCount, elapsed.Round(time.Millisecond))
			if code != 0 {
				t.Fatalf("%s exited with code %d", testCase.name, code)
			}
			testCase.verify(t, home, serverState)
			if elapsed > threshold {
				t.Errorf("%s took %s for %d secrets; target is <= %s", testCase.name, elapsed.Round(time.Millisecond), selectedCount, threshold)
			}
		})
	}
	for _, command := range []string{"rewrap", "sync", "push", "pull", "scoped-rewrap", "scoped-sync", "scoped-push", "scoped-pull"} {
		if _, ok := results[command]; !ok {
			t.Fatalf("missing %s benchmark result", command)
		}
	}
}

func TestConcurrentLifecyclePerformanceWorker(t *testing.T) {
	if os.Getenv("ASIRI_PERF_LIFECYCLE_WORKER") != "1" {
		t.Skip("concurrent lifecycle performance worker")
	}
	startAt, err := strconv.ParseInt(os.Getenv("ASIRI_PERF_LIFECYCLE_START"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if delay := time.Until(time.Unix(0, startAt)); delay > 0 {
		time.Sleep(delay)
	}
	operation := os.Getenv("ASIRI_PERF_LIFECYCLE_OPERATION")
	if operation != "push" && operation != "pull" && operation != "sync" && operation != "rewrap" {
		t.Fatalf("unsupported lifecycle operation %q", operation)
	}
	started := time.Now()
	var stderr bytes.Buffer
	code := New(io.Discard, &stderr).Run([]string{operation, "--workspace", performanceWorkspaceSlug})
	if code != 0 {
		t.Fatalf("%s worker exited with code %d: %s", operation, code, stderr.String())
	}
	fmt.Printf("ASIRI_PERF_DURATION_NS=%d\n", time.Since(started).Nanoseconds())
}

// TestConcurrentLifecyclePerformance starts several real CLI processes against
// one 10,000-secret vault. The first process performs the mutation; overlapping
// identical followers verify and share that successful completion.
func TestConcurrentLifecyclePerformance(t *testing.T) {
	if os.Getenv("ASIRI_PERF_CONCURRENCY") != "1" {
		t.Skip("set ASIRI_PERF_CONCURRENCY=1 to run the concurrent lifecycle benchmark")
	}
	workerCount := 8
	if value := os.Getenv("ASIRI_PERF_LIFECYCLE_WORKERS"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 2 {
			t.Fatalf("invalid ASIRI_PERF_LIFECYCLE_WORKERS %q", value)
		}
		workerCount = parsed
	}

	serverState := &performanceControlPlane{}
	server := httptest.NewServer(http.HandlerFunc(serverState.serveHTTP))
	defer server.Close()
	root := t.TempDir()
	sourceHome := filepath.Join(root, "source")
	emptyHome := filepath.Join(root, "empty")
	versions, records, metadata, paths, targets := preparePerformanceFixtures(t, server.URL, sourceHome, emptyHome, 10_000)
	serverState.versions = versions
	serverState.records = records
	serverState.metadata = metadata
	serverState.paths = paths
	serverState.targets = targets

	oldHome := os.Getenv("ASIRI_HOME")
	t.Cleanup(func() {
		_ = os.Setenv("ASIRI_HOME", oldHome)
		keystore.ClearConfiguredFileKeyStoreDir()
	})
	for _, testCase := range []struct {
		operation     string
		template      string
		remotePresent bool
	}{
		{operation: "push", template: sourceHome, remotePresent: false},
		{operation: "rewrap", template: sourceHome, remotePresent: true},
		{operation: "pull", template: emptyHome, remotePresent: true},
		{operation: "sync", template: emptyHome, remotePresent: true},
	} {
		t.Run(testCase.operation, func(t *testing.T) {
			home := filepath.Join(root, "concurrent-lifecycle-"+testCase.operation)
			clonePerformanceTree(t, testCase.template, home)
			setPerformanceHome(t, home)
			serverState.reset(testCase.remotePresent)
			startAt := time.Now().Add(5 * time.Second)
			type workerProcess struct {
				command *exec.Cmd
				output  *bytes.Buffer
			}
			workers := make([]workerProcess, 0, workerCount)
			for index := 0; index < workerCount; index++ {
				output := &bytes.Buffer{}
				command := exec.Command(os.Args[0], "-test.run=^TestConcurrentLifecyclePerformanceWorker$", "-test.count=1")
				command.Env = append(os.Environ(),
					"ASIRI_PERF_LIFECYCLE_WORKER=1",
					"ASIRI_PERF_LIFECYCLE_START="+strconv.FormatInt(startAt.UnixNano(), 10),
					"ASIRI_PERF_LIFECYCLE_OPERATION="+testCase.operation,
				)
				command.Stdout = output
				command.Stderr = output
				if err := command.Start(); err != nil {
					t.Fatalf("start %s worker %d: %v", testCase.operation, index, err)
				}
				workers = append(workers, workerProcess{command: command, output: output})
			}
			latencies := make([]time.Duration, 0, workerCount)
			for index, worker := range workers {
				if err := worker.command.Wait(); err != nil {
					t.Fatalf("%s worker %d failed: %v: %s", testCase.operation, index, err, worker.output.String())
				}
				duration := performanceWorkerDuration(worker.output.String())
				if duration <= 0 {
					t.Fatalf("%s worker %d did not report duration: %s", testCase.operation, index, worker.output.String())
				}
				latencies = append(latencies, duration)
			}
			sort.Slice(latencies, func(left, right int) bool { return latencies[left] < latencies[right] })
			maximum := latencies[len(latencies)-1]
			p95 := latencies[int(float64(len(latencies)-1)*0.95)]
			t.Logf("%d concurrent %s commands: p95=%s max=%s", workerCount, testCase.operation, p95.Round(time.Millisecond), maximum.Round(time.Millisecond))
			if maximum > 10*time.Second {
				t.Errorf("concurrent %s max=%s, target is <=10s", testCase.operation, maximum.Round(time.Millisecond))
			}
		})
	}
}

// TestLargeRuntimeAuditBacklogPerformance reproduces the production-shaped
// 43,000-entry ledger/backlog without touching the installed Asiri state.
func TestLargeRuntimeAuditBacklogPerformance(t *testing.T) {
	if os.Getenv("ASIRI_PERF_10000") != "1" {
		t.Skip("set ASIRI_PERF_10000=1 to run the large audit backlog benchmark")
	}
	backlogCount := 43_000
	if value := os.Getenv("ASIRI_PERF_AUDIT_COUNT"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 {
			t.Fatalf("invalid ASIRI_PERF_AUDIT_COUNT %q", value)
		}
		backlogCount = parsed
	}
	var requests int64
	var uploaded int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/audit/batch" {
			http.NotFound(w, r)
			return
		}
		var batch runtimeAuditBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if len(batch.Events) > runtimeAuditBatchMaxEvents {
			http.Error(w, "audit batch exceeds server limit", http.StatusBadRequest)
			return
		}
		atomic.AddInt64(&requests, 1)
		atomic.AddInt64(&uploaded, int64(len(batch.Events)))
		acks := make([]runtimeAuditAck, 0, len(batch.Events))
		for index, event := range batch.Events {
			acks = append(acks, runtimeAuditAck{LocalAuditID: event.LocalAuditID, EventDigest: event.EventDigest, ServerEventID: fmt.Sprintf("aud_remote_%d", index), ServerCreatedAt: time.Now().UTC().Format(time.RFC3339)})
		}
		w.WriteHeader(http.StatusCreated)
		writePerformanceJSON(w, runtimeAuditBatchResponse{Acks: acks})
	}))
	defer server.Close()

	home := filepath.Join(t.TempDir(), "large-audit")
	oldHome := os.Getenv("ASIRI_HOME")
	t.Cleanup(func() {
		_ = os.Setenv("ASIRI_HOME", oldHome)
		keystore.ClearConfiguredFileKeyStoreDir()
	})
	setPerformanceHome(t, home)
	app := New(io.Discard, io.Discard)
	if code := app.Run([]string{"init", "--device", "performance", "--kind", "server", "--workspace", performanceWorkspaceSlug}); code != 0 {
		t.Fatalf("performance fixture init failed with code %d", code)
	}
	st, err := store.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	device, err := st.ActiveDevice()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.LinkControlPlaneForDevice(server.URL, performanceWorkspaceID, performanceWorkspaceSlug, "usr_performance", performanceRemoteDevice, device.ID, "at_performance", "rt_performance", 3600, time.Now().UTC().Add(24*time.Hour).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if err := st.BindWorkspacePrefix(performanceWorkspaceSlug, performanceWorkspaceID, performanceWorkspaceSlug); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	backlog := make([]asiri.AuditEvent, 0, backlogCount)
	metadata := map[string]string{"runtimeLabel": "remote-connect", "runtimeLabelType": "agent", "workspaceId": performanceWorkspaceID, "workspaceSlug": performanceWorkspaceSlug}
	for index := 0; index < backlogCount; index++ {
		backlog = append(backlog, asiri.AuditEvent{ID: fmt.Sprintf("aud_backlog_%05d", index), Actor: "codex", Action: "secret_read", Scope: performanceWorkspaceSlug + "/remote", SecretNameHash: "hash_remote", Result: "allowed", Reason: "remote connect", Metadata: metadata, CreatedAt: now.Add(-time.Duration(index) * time.Millisecond)})
	}
	st.State.Audit = append(backlog, st.State.Audit...)
	if err := st.SaveWithAuditLedger(); err != nil {
		t.Fatal(err)
	}
	if stateInfo, err := os.Stat(st.Path); err == nil {
		if ledgerInfo, ledgerErr := os.Stat(st.Path + ".audit-ledger"); ledgerErr == nil {
			t.Logf("audit fixture: %d events, state=%.1f MiB ledger=%.1f MiB total=%.1f MiB", backlogCount, float64(stateInfo.Size())/(1024*1024), float64(ledgerInfo.Size())/(1024*1024), float64(stateInfo.Size()+ledgerInfo.Size())/(1024*1024))
			if ledgerInfo.Size() > 10*1024*1024 {
				t.Errorf("compressed audit ledger is %.1f MiB; target is <=10 MiB", float64(ledgerInfo.Size())/(1024*1024))
			}
		}
	}

	started := time.Now()
	loaded, err := store.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	loadElapsed := time.Since(started)
	if err := app.gateSecretRelease(loaded, "codex", "secret_read", performanceWorkspaceSlug+"/remote", "hash_remote", "remote connect", metadata); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(started)
	t.Logf("runtime access with %d pending audits: load=%s total=%s", backlogCount, loadElapsed.Round(time.Millisecond), elapsed.Round(time.Millisecond))
	if elapsed > 10*time.Second {
		t.Errorf("runtime access took %s with %d pending audits; target is <= 10s", elapsed.Round(time.Millisecond), backlogCount)
	}
	if got := atomic.LoadInt64(&requests); got != 1 {
		t.Fatalf("bounded best-effort sync made %d requests, want 1", got)
	}
	if got := atomic.LoadInt64(&uploaded); got != runtimeAuditBatchMaxEvents {
		t.Fatalf("bounded best-effort sync uploaded %d events, want %d", got, runtimeAuditBatchMaxEvents)
	}
	reloaded, err := store.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	synced := 0
	for _, event := range reloaded.State.Audit {
		if event.RemoteSyncedAt != nil {
			synced++
		}
	}
	if synced != runtimeAuditBatchMaxEvents {
		t.Fatalf("persisted synced audit count=%d, want %d", synced, runtimeAuditBatchMaxEvents)
	}
	allIDs := make([]string, 0, len(reloaded.State.Audit))
	for _, event := range reloaded.State.Audit {
		allIDs = append(allIDs, event.ID)
	}
	reloaded.MarkAuditEventsRemoteSynced(allIDs, time.Now().UTC())
	started = time.Now()
	if err := reloaded.SaveWithAuditLedger(); err != nil {
		t.Fatal(err)
	}
	fullyAckedSave := time.Since(started)
	stateInfo, stateErr := os.Stat(reloaded.Path)
	if stateErr != nil {
		t.Fatal(stateErr)
	}
	t.Logf("fully acknowledged audit state: %.1f MiB save=%s", float64(stateInfo.Size())/(1024*1024), fullyAckedSave.Round(time.Millisecond))
	if fullyAckedSave > 10*time.Second {
		t.Errorf("fully acknowledged audit save took %s; target is <=10s", fullyAckedSave.Round(time.Millisecond))
	}
}

func TestConcurrentAgentRuntimePerformanceWorker(t *testing.T) {
	if os.Getenv("ASIRI_PERF_CONCURRENCY_WORKER") != "1" {
		t.Skip("concurrent performance worker")
	}
	startAt, err := strconv.ParseInt(os.Getenv("ASIRI_PERF_CONCURRENCY_START"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if delay := time.Until(time.Unix(0, startAt)); delay > 0 {
		time.Sleep(delay)
	}
	started := time.Now()
	var stderr bytes.Buffer
	label := os.Getenv("ASIRI_PERF_CONCURRENCY_LABEL")
	switch os.Getenv("ASIRI_PERF_CONCURRENCY_OPERATION") {
	case "", "get":
		code := New(io.Discard, &stderr).Run([]string{"get", "--workspace", performanceWorkspaceSlug, "bulk/SECRET_00000", "--label", label})
		if code != 0 {
			t.Fatalf("worker exited with code %d: %s", code, stderr.String())
		}
	case "broker":
		path, err := store.DefaultPath()
		if err != nil {
			t.Fatal(err)
		}
		runtimeStore := brokerRuntimeStore{path: path}
		st, err := runtimeStore.load()
		if err != nil {
			t.Fatal(err)
		}
		value, secret, err := st.GetSecret(performanceWorkspaceSlug + "/bulk/SECRET_00000")
		if err != nil || value != "performance-value-SECRET_00000" {
			t.Fatalf("broker worker secret read failed: value length=%d err=%v", len(value), err)
		}
		if err := runtimeStore.audit("codex", "secret_brokered", "allowed", secret.Scope, secret.NameHash, "concurrent broker access", performanceWorkspaceSlug, label, "agent", label, map[string]string{"mode": "broker"}); err != nil {
			t.Fatal(err)
		}
		New(io.Discard, &stderr).syncRuntimeAuditBestEffort(runtimeStore.currentStore())
	default:
		t.Fatalf("unsupported concurrency operation %q", os.Getenv("ASIRI_PERF_CONCURRENCY_OPERATION"))
	}
	fmt.Printf("ASIRI_PERF_DURATION_NS=%d\n", time.Since(started).Nanoseconds())
}

// TestConcurrentAgentRuntimePerformance measures separate agent processes
// loading one vault, appending encrypted audits, and delivering them together.
func TestConcurrentAgentRuntimePerformance(t *testing.T) {
	if os.Getenv("ASIRI_PERF_CONCURRENCY") != "1" {
		t.Skip("set ASIRI_PERF_CONCURRENCY=1 to run the concurrent agent benchmark")
	}
	workerCount := 32
	if value := os.Getenv("ASIRI_PERF_CONCURRENCY_WORKERS"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 2 {
			t.Fatalf("invalid ASIRI_PERF_CONCURRENCY_WORKERS %q", value)
		}
		workerCount = parsed
	}
	operation := os.Getenv("ASIRI_PERF_CONCURRENCY_OPERATION")
	if operation == "" {
		operation = "get"
	}
	if operation != "get" && operation != "broker" {
		t.Fatalf("invalid ASIRI_PERF_CONCURRENCY_OPERATION %q", operation)
	}
	secretCount := 10_000
	backlogCount := 43_000
	var auditRequests int64
	var uploadedEvents int64
	serverState := &performanceControlPlane{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/audit/batch" {
			serverState.serveHTTP(w, r)
			return
		}
		var batch runtimeAuditBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if len(batch.Events) > runtimeAuditBatchMaxEvents {
			http.Error(w, "audit batch exceeds server limit", http.StatusBadRequest)
			return
		}
		atomic.AddInt64(&auditRequests, 1)
		atomic.AddInt64(&uploadedEvents, int64(len(batch.Events)))
		acks := make([]runtimeAuditAck, 0, len(batch.Events))
		for index, event := range batch.Events {
			acks = append(acks, runtimeAuditAck{LocalAuditID: event.LocalAuditID, EventDigest: event.EventDigest, ServerEventID: fmt.Sprintf("aud_concurrent_%d", index), ServerCreatedAt: time.Now().UTC().Format(time.RFC3339)})
		}
		w.WriteHeader(http.StatusCreated)
		writePerformanceJSON(w, runtimeAuditBatchResponse{Acks: acks})
	}))
	defer server.Close()

	root := t.TempDir()
	home := filepath.Join(root, "concurrent")
	oldHome := os.Getenv("ASIRI_HOME")
	t.Cleanup(func() {
		_ = os.Setenv("ASIRI_HOME", oldHome)
		keystore.ClearConfiguredFileKeyStoreDir()
	})
	_, _, _, _, _ = preparePerformanceFixtures(t, server.URL, home, filepath.Join(root, "unused-empty"), secretCount)
	setPerformanceHome(t, home)
	st, err := store.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	metadata := map[string]string{"runtimeLabel": "backlog-agent", "runtimeLabelType": "agent", "workspaceId": performanceWorkspaceID, "workspaceSlug": performanceWorkspaceSlug}
	backlog := make([]asiri.AuditEvent, 0, backlogCount)
	for index := 0; index < backlogCount; index++ {
		backlog = append(backlog, asiri.AuditEvent{ID: fmt.Sprintf("aud_concurrency_backlog_%05d", index), Actor: "codex", Action: "secret_read", Scope: performanceWorkspaceSlug + "/bulk", SecretNameHash: "hash_concurrency", Result: "allowed", Reason: "concurrent agent fixture", Metadata: metadata, CreatedAt: now.Add(-time.Duration(index) * time.Millisecond)})
	}
	st.State.Audit = backlog
	if err := st.SaveWithAuditLedger(); err != nil {
		t.Fatal(err)
	}
	if stateInfo, err := os.Stat(st.Path); err == nil {
		if ledgerInfo, ledgerErr := os.Stat(st.Path + ".audit-ledger"); ledgerErr == nil {
			t.Logf("concurrency fixture: %d secrets, %d pending audits, state=%.1f MiB ledger=%.1f MiB", secretCount, backlogCount, float64(stateInfo.Size())/(1024*1024), float64(ledgerInfo.Size())/(1024*1024))
		}
	}

	type operationResult struct {
		duration time.Duration
		output   string
		err      error
	}
	startAt := time.Now().Add(5 * time.Second)
	results := make(chan operationResult, workerCount)
	var workers sync.WaitGroup
	workers.Add(workerCount)
	commands := make([]*exec.Cmd, 0, workerCount)
	outputs := make([]*bytes.Buffer, 0, workerCount)
	for index := 0; index < workerCount; index++ {
		output := &bytes.Buffer{}
		command := exec.Command(os.Args[0], "-test.run=^TestConcurrentAgentRuntimePerformanceWorker$", "-test.count=1")
		command.Env = append(os.Environ(),
			"ASIRI_PERF_CONCURRENCY_WORKER=1",
			"ASIRI_PERF_CONCURRENCY_START="+strconv.FormatInt(startAt.UnixNano(), 10),
			fmt.Sprintf("ASIRI_PERF_CONCURRENCY_LABEL=concurrent-agent-%03d", index),
			"ASIRI_PERF_CONCURRENCY_OPERATION="+operation,
		)
		command.Stdout = output
		command.Stderr = output
		if err := command.Start(); err != nil {
			t.Fatalf("start concurrent agent %d: %v", index, err)
		}
		commands = append(commands, command)
		outputs = append(outputs, output)
	}
	for index, command := range commands {
		go func(worker int, command *exec.Cmd, output *bytes.Buffer) {
			defer workers.Done()
			err := command.Wait()
			text := output.String()
			duration := performanceWorkerDuration(text)
			results <- operationResult{duration: duration, output: text, err: err}
		}(index, command, outputs[index])
	}
	workers.Wait()
	close(results)
	wallElapsed := time.Since(startAt)

	latencies := make([]time.Duration, 0, workerCount)
	for result := range results {
		if result.err != nil {
			t.Errorf("concurrent agent failed: %v: %s", result.err, result.output)
		}
		if result.duration <= 0 {
			t.Errorf("concurrent agent did not report a duration: %s", result.output)
			continue
		}
		latencies = append(latencies, result.duration)
	}
	if len(latencies) != workerCount {
		t.Fatalf("successful concurrent agents=%d, want %d", len(latencies), workerCount)
	}
	sort.Slice(latencies, func(left, right int) bool { return latencies[left] < latencies[right] })
	percentile := func(value float64) time.Duration {
		index := int(float64(len(latencies)-1) * value)
		return latencies[index]
	}
	p50, p95, p99, maximum := percentile(0.50), percentile(0.95), percentile(0.99), latencies[len(latencies)-1]
	t.Logf("%d concurrent %s agents: wall=%s throughput=%.2f/s p50=%s p95=%s p99=%s max=%s auditRequests=%d uploaded=%d", workerCount, operation, wallElapsed.Round(time.Millisecond), float64(workerCount)/wallElapsed.Seconds(), p50.Round(time.Millisecond), p95.Round(time.Millisecond), p99.Round(time.Millisecond), maximum.Round(time.Millisecond), atomic.LoadInt64(&auditRequests), atomic.LoadInt64(&uploadedEvents))
	if p95 > 10*time.Second {
		t.Errorf("concurrent agent p95=%s, target is <=10s", p95.Round(time.Millisecond))
	}
	if got := atomic.LoadInt64(&auditRequests); got > int64(workerCount) {
		t.Errorf("audit request count=%d exceeds one bounded request per agent", got)
	}

	reloaded, err := store.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	persisted := 0
	for _, event := range reloaded.State.Audit {
		if strings.HasPrefix(event.Metadata["runtimeLabel"], "concurrent-agent-") {
			persisted++
		}
	}
	if persisted != workerCount {
		t.Fatalf("persisted concurrent audit count=%d, want %d", persisted, workerCount)
	}
	value, _, err := reloaded.GetSecret(performanceWorkspaceSlug + "/bulk/SECRET_00000")
	if err != nil || value != "performance-value-SECRET_00000" {
		t.Fatalf("concurrency corrupted the secret state: value length=%d err=%v", len(value), err)
	}
}

func performanceWorkerDuration(output string) time.Duration {
	const marker = "ASIRI_PERF_DURATION_NS="
	index := strings.Index(output, marker)
	if index < 0 {
		return 0
	}
	value := output[index+len(marker):]
	if end := strings.IndexByte(value, '\n'); end >= 0 {
		value = value[:end]
	}
	nanoseconds, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil {
		return 0
	}
	return time.Duration(nanoseconds)
}

type performanceControlPlane struct {
	versions         []store.RemoteSecretVersion
	records          []remoteSecretRecord
	metadata         []remoteSecretRecord
	paths            []writePathOption
	targets          []remotePushWrappingTargetResponse
	remotePresent    atomic.Bool
	rewrapComplete   atomic.Bool
	pushCommits      int64
	pushedSecrets    int64
	pushPlans        int64
	rewrapBatches    int64
	rewrappedSecrets int64
}

func (p *performanceControlPlane) reset(remotePresent bool) {
	p.remotePresent.Store(remotePresent)
	p.rewrapComplete.Store(false)
	atomic.StoreInt64(&p.pushCommits, 0)
	atomic.StoreInt64(&p.pushedSecrets, 0)
	atomic.StoreInt64(&p.pushPlans, 0)
	atomic.StoreInt64(&p.rewrapBatches, 0)
	atomic.StoreInt64(&p.rewrappedSecrets, 0)
}

func (p *performanceControlPlane) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("content-type", "application/json")
	switch r.URL.Path {
	case "/v1/orgs":
		trusted, writable := true, true
		writePerformanceJSON(w, remoteWorkspacesResponse{Organizations: []remoteWorkspaceResponse{{
			ID: performanceWorkspaceID, Name: "Performance", Slug: performanceWorkspaceSlug,
			CanonicalSlug: performanceWorkspaceSlug, Role: "owner", CanPull: &trusted, CanWrite: &writable,
			CurrentDeviceTrusted: &trusted, CurrentDeviceStatus: "trusted", CurrentDeviceID: performanceRemoteDevice,
		}}})
	case "/v1/sync":
		bundle := syncBundleResponse{
			OrgID: performanceWorkspaceID, DeviceID: performanceRemoteDevice, IssuedAt: time.Now().UTC().Format(time.RFC3339),
			EncryptedSecrets: p.versions, Tombstones: []asiri.SecretTombstone{}, Policies: []syncPolicyResponse{}, Scopes: []syncScopeResponse{},
		}
		if selection := performanceEnvelopeSelection(r); selection.HasTargets() {
			bundle.Selection = &selection
			bundle.EncryptedSecrets = filterPerformanceVersions(bundle.EncryptedSecrets, selection)
		}
		writePerformanceJSON(w, bundle)
	case "/v1/sync/push-plan":
		atomic.AddInt64(&p.pushPlans, 1)
		response := remotePushPlanResponse{
			RequestedWorkspaceSlug: performanceWorkspaceSlug,
			Workspace:              writeWorkspaceOption{ID: performanceWorkspaceID, Slug: performanceWorkspaceSlug, CanWrite: true, Paths: p.paths},
			Targets:                p.targets, Tombstones: []asiri.SecretTombstone{},
		}
		if p.remotePresent.Load() {
			response.EncryptedSecrets = p.records
			response.Secrets = p.metadata
		}
		writePerformanceJSON(w, response)
	case "/v1/secrets/batch":
		var request remotePushBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if len(request.Uploads) > 0 {
			atomic.AddInt64(&p.pushCommits, 1)
			atomic.AddInt64(&p.pushedSecrets, int64(len(request.Uploads)))
			p.remotePresent.Store(true)
		}
		if len(request.Rewraps) > 0 {
			atomic.AddInt64(&p.rewrapBatches, 1)
			atomic.AddInt64(&p.rewrappedSecrets, int64(len(request.Rewraps)))
			p.rewrapComplete.Store(true)
		}
		writePerformanceJSON(w, map[string]any{"saved": []any{}, "rewrapped": []any{}})
	case "/v1/secrets":
		writePerformanceJSON(w, remoteSecretsResponse{Secrets: filterRemoteSecretRecords(p.visibleMetadata(), performanceEnvelopeSelection(r))})
	case "/v1/secrets/encrypted":
		writePerformanceJSON(w, remoteSecretsResponse{Secrets: filterRemoteSecretRecords(p.visibleRecords(), performanceEnvelopeSelection(r))})
	case "/v1/devices/wrapping-targets":
		result := remoteWrappingTargetsResponse{Targets: make([]remoteWrappingTargetResponse, 0, len(p.records))}
		selection := performanceEnvelopeSelection(r)
		for index, record := range p.records {
			if !selection.matches(record.Scope) {
				continue
			}
			result.Targets = append(result.Targets, remoteWrappingTargetResponse{SecretID: record.ID, Devices: p.targets[index].Devices})
		}
		writePerformanceJSON(w, result)
	case "/v1/secrets/wrapped-keys/batch":
		var request struct {
			Entries []remoteWrappedKeyBatchEntry `json:"entries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		atomic.AddInt64(&p.rewrapBatches, 1)
		atomic.AddInt64(&p.rewrappedSecrets, int64(len(request.Entries)))
		p.rewrapComplete.Store(true)
		writePerformanceJSON(w, map[string]any{"updated": len(request.Entries)})
	default:
		http.NotFound(w, r)
	}
}

func performanceEnvelopeSelection(r *http.Request) resolvedEnvelopeSelection {
	return resolvedEnvelopeSelection{
		Envelopes:          append([]string(nil), r.URL.Query()["envelope"]...),
		IncludeDescendants: r.URL.Query().Get("includeDescendants") == "1",
	}
}

func filterPerformanceVersions(versions []store.RemoteSecretVersion, selection resolvedEnvelopeSelection) []store.RemoteSecretVersion {
	if !selection.HasTargets() {
		return versions
	}
	filtered := make([]store.RemoteSecretVersion, 0, len(versions))
	for _, version := range versions {
		if selection.matches(version.Scope) {
			filtered = append(filtered, version)
		}
	}
	return filtered
}

func (p *performanceControlPlane) visibleMetadata() []remoteSecretRecord {
	if !p.rewrapComplete.Load() {
		return p.metadata
	}
	return performanceRecordsWithTarget(p.metadata)
}

func (p *performanceControlPlane) visibleRecords() []remoteSecretRecord {
	if !p.rewrapComplete.Load() {
		return p.records
	}
	return performanceRecordsWithTarget(p.records)
}

func performanceRecordsWithTarget(records []remoteSecretRecord) []remoteSecretRecord {
	result := make([]remoteSecretRecord, len(records))
	for index, record := range records {
		result[index] = record
		result[index].WrappedRecipients = append([]remoteWrappedRecipient(nil), record.WrappedRecipients...)
		result[index].WrappedRecipients = append(result[index].WrappedRecipients, remoteWrappedRecipient{RecipientType: "device", RecipientID: "dev_performance_target", WrapAlgorithm: "p256-hkdf-aes256gcm"})
		result[index].WrappedKeys = append([]store.RemoteWrappedKey(nil), record.WrappedKeys...)
		result[index].WrappedKeys = append(result[index].WrappedKeys, store.RemoteWrappedKey{RecipientType: "device", RecipientID: "dev_performance_target", WrapAlgorithm: "p256-hkdf-aes256gcm", WrappedKey: "wrapped-target"})
	}
	return result
}

func preparePerformanceFixtures(t *testing.T, origin, sourceHome, emptyHome string, count int) ([]store.RemoteSecretVersion, []remoteSecretRecord, []remoteSecretRecord, []writePathOption, []remotePushWrappingTargetResponse) {
	t.Helper()
	setPerformanceHome(t, sourceHome)
	app := New(io.Discard, io.Discard)
	if code := app.Run([]string{"init", "--device", "performance", "--kind", "server", "--workspace", performanceWorkspaceSlug}); code != 0 {
		t.Fatalf("performance fixture init failed with code %d", code)
	}
	st, err := store.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	device, err := st.ActiveDevice()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.LinkControlPlaneForDevice(origin, performanceWorkspaceID, performanceWorkspaceSlug, "usr_performance", performanceRemoteDevice, device.ID, "at_performance", "rt_performance", 3600, time.Now().UTC().Add(24*time.Hour).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if err := st.BindWorkspacePrefix(performanceWorkspaceSlug, performanceWorkspaceID, performanceWorkspaceSlug); err != nil {
		t.Fatal(err)
	}
	clonePerformanceTree(t, sourceHome, emptyHome)

	now := time.Now().UTC()
	refs := make([]store.LocalSecretRef, 0, count)
	paths := make([]writePathOption, 0, count)
	targets := make([]remotePushWrappingTargetResponse, 0, count)
	keyRefs := make([]asiri.KeyRef, 0, count)
	audits := make([]asiri.AuditEvent, 0, count)
	currentDevice := remoteDeviceResponse{ID: performanceRemoteDevice, Name: "performance", Kind: "server", Status: "trusted", EncryptionPublicKey: device.EncryptionPublicKey}
	newDevice := remoteDeviceResponse{ID: "dev_performance_target", Name: "performance-target", Kind: "server", Status: "trusted", EncryptionPublicKey: device.EncryptionPublicKey}
	for index := 0; index < count; index++ {
		name := fmt.Sprintf("SECRET_%05d", index)
		scope := performanceWorkspaceSlug + "/bulk"
		if index%2 == 1 {
			scope = performanceWorkspaceSlug + "/archive"
		}
		account := keystore.DataKeyAccount(performanceWorkspaceID, fmt.Sprintf("perf_%05d", index))
		dataKey := make([]byte, 32)
		if _, err := rand.Read(dataKey); err != nil {
			t.Fatal(err)
		}
		if err := keystore.Store(account, base64.StdEncoding.EncodeToString(dataKey)); err != nil {
			t.Fatal(err)
		}
		aad := fmt.Sprintf("%s:%s:%s:1:%s", performanceWorkspaceID, scope, name, device.ID)
		nonce, ciphertext, err := encryptPerformanceSecret(dataKey, []byte("performance-value-"+name), []byte(aad))
		if err != nil {
			t.Fatal(err)
		}
		st.State.Secrets[store.SecretKey(scope, name)] = asiri.Secret{
			Scope: scope, Name: name, NameHash: store.HashSecretName(scope, name), ActiveVersion: 1,
			Versions:  []asiri.SecretVersion{{Version: 1, Algorithm: "aes-256-gcm", Nonce: nonce, Ciphertext: ciphertext, AAD: aad, DataKeyAccount: account, Status: "active", CreatedAt: now}},
			CreatedAt: now, UpdatedAt: now,
		}
		refs = append(refs, store.LocalSecretRef{Scope: scope, Name: name, Version: 1})
		keyRefs = append(keyRefs, asiri.KeyRef{Purpose: "secret-data-key", Account: account})
		audits = append(audits, asiri.AuditEvent{ID: fmt.Sprintf("aud_perf_%05d", index), Actor: device.ID, Action: "secret_created", Scope: scope, SecretNameHash: store.HashSecretName(scope, name), Result: "allowed", Reason: "encrypted locally", CreatedAt: now})
		paths = append(paths, writePathOption{Scope: scope, Name: name, FullPath: store.SecretKey(scope, name), CanWrite: true})
		targets = append(targets, remotePushWrappingTargetResponse{Scope: scope, Name: name, Devices: []remoteDeviceResponse{currentDevice, newDevice}})
	}
	st.State.KeyRefs = append(st.State.KeyRefs, keyRefs...)
	st.State.Audit = append(audits, st.State.Audit...)
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	versions, err := st.RemoteSecretVersionsForRefsWithRecovery(performanceWorkspaceID, performanceWorkspaceSlug, performanceRemoteDevice, refs, nil)
	if err != nil {
		t.Fatal(err)
	}
	records := make([]remoteSecretRecord, 0, count)
	metadata := make([]remoteSecretRecord, 0, count)
	for index, version := range versions {
		id := fmt.Sprintf("sec_perf_%05d", index)
		record := remoteSecretRecord{
			ID: id, OrgID: version.OrgID, Scope: version.Scope, Name: version.Name, Version: version.Version,
			Algorithm: version.Algorithm, Nonce: version.Nonce, Ciphertext: version.Ciphertext, AAD: version.AAD,
			Status: "active", WrappedKeys: version.WrappedKeys,
			WrappedRecipients: []remoteWrappedRecipient{{RecipientType: "device", RecipientID: performanceRemoteDevice, WrapAlgorithm: "p256-hkdf-aes256gcm"}},
			CreatedByDeviceID: performanceRemoteDevice, CreatedAt: version.CreatedAt,
		}
		records = append(records, record)
		metadata = append(metadata, remoteSecretRecord{
			ID: id, OrgID: version.OrgID, Scope: version.Scope, Name: version.Name, Version: version.Version,
			Algorithm: version.Algorithm, Status: "active", WrappedRecipients: record.WrappedRecipients,
			CreatedByDeviceID: performanceRemoteDevice, CreatedAt: version.CreatedAt,
		})
	}
	return versions, records, metadata, paths, targets
}

func setPerformanceHome(t *testing.T, home string) {
	t.Helper()
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Setenv("ASIRI_HOME", home); err != nil {
		t.Fatal(err)
	}
	keystore.ConfigureFileKeyStoreDir(store.DefaultFileKeyStoreDir(filepath.Join(home, "local-state.json")))
}

func encryptPerformanceSecret(key, plaintext, aad []byte) (string, string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(nonce), base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, plaintext, aad)), nil
}

func clonePerformanceTree(t *testing.T, source, destination string) {
	t.Helper()
	if err := filepath.Walk(source, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		target := filepath.Join(destination, relative)
		if info.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		if err := os.Link(path, target); err == nil {
			return nil
		}
		input, err := os.Open(path)
		if err != nil {
			return err
		}
		defer input.Close()
		output, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, info.Mode().Perm())
		if err != nil {
			return err
		}
		if _, err := io.Copy(output, input); err != nil {
			_ = output.Close()
			return err
		}
		return output.Close()
	}); err != nil {
		t.Fatal(err)
	}
}

func assertPerformanceSecretCount(t *testing.T, home string, want int) {
	t.Helper()
	setPerformanceHome(t, home)
	st, err := store.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.State.Secrets) != want {
		t.Fatalf("local secret count=%d, want %d", len(st.State.Secrets), want)
	}
}

func writePerformanceJSON(w http.ResponseWriter, value any) {
	if err := json.NewEncoder(w).Encode(value); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
