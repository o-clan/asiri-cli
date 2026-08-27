package cli

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/o-clan/asiri/cli/internal/asiri"
	"github.com/o-clan/asiri/cli/internal/store"
)

func TestAuditPushSendsWorkspaceEventsAsGzippedOtlpProtobuf(t *testing.T) {
	t.Setenv("ASIRI_TEST_OTEL_TOKEN", "collector-secret")
	received := 0
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/v1/logs" {
			t.Fatalf("unexpected collector path %q", request.URL.Path)
		}
		if request.Header.Get("content-type") != "application/x-protobuf" || request.Header.Get("content-encoding") != "gzip" {
			t.Fatalf("unexpected OTLP headers: %#v", request.Header)
		}
		if request.Header.Get("authorization") != "Bearer collector-secret" {
			t.Fatalf("unexpected authorization header %q", request.Header.Get("authorization"))
		}
		reader, err := gzip.NewReader(request.Body)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		_ = reader.Close()
		if !bytes.Contains(payload, []byte("aud_direct_1")) || !bytes.Contains(payload, []byte("secret_injected")) {
			t.Fatalf("OTLP payload is missing stable audit identity: %q", payload)
		}
		received++
		response.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	now := time.Now().UTC()
	st := &store.FileStore{State: asiri.State{
		VaultID:  "vault_test",
		UserID:   "usr_test",
		KeyStore: store.KeyStoreFile,
		Workspaces: map[string]asiri.LocalWorkspace{
			"qa": {ID: "lws_qa", CanonicalSlug: "qa", CreatedAt: now, UpdatedAt: now},
		},
		Audit: []asiri.AuditEvent{
			{ID: "aud_other", Actor: "usr_test", Action: "secret_read", Result: "allowed", Scope: "other/dev", CreatedAt: now},
			{ID: "aud_direct_1", Actor: "usr_test", Action: "secret_injected", Result: "allowed", Scope: "qa/prod", CreatedAt: now.Add(-time.Minute)},
		},
	}}
	var output bytes.Buffer
	app := New(&output, &output)
	code := app.auditPush(st, []string{"--workspace", "qa", "--endpoint", server.URL, "--bearer-env", "ASIRI_TEST_OTEL_TOKEN"})
	if code != 0 {
		t.Fatalf("audit push failed with code %d: %s", code, output.String())
	}
	if received != 1 {
		t.Fatalf("expected one collector batch, got %d", received)
	}
	if !strings.Contains(output.String(), "Accepted 1 audit event(s) in 1 batch(es)") {
		t.Fatalf("unexpected output %q", output.String())
	}
}

func TestAuditPushRejectsCredentialOnCommandLineAndMissingEnvironment(t *testing.T) {
	if _, err := directAuditExportEndpoint("https://user:secret@otel.example.com/v1/logs"); err == nil {
		t.Fatal("collector URL credentials were accepted")
	}
	if _, _, err := directAuditExportAuth([]string{"--bearer-env", "ASIRI_MISSING_TOKEN"}); err == nil {
		t.Fatal("missing bearer environment variable was accepted")
	}
}
