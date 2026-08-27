package cli

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/o-clan/asiri/cli/internal/asiri"
	"github.com/o-clan/asiri/cli/internal/store"
)

const directAuditExportBatchSize = 100

func (a App) auditPush(st *store.FileStore, args []string) int {
	if err := st.RequireInitialized(); err != nil {
		return a.fail(err)
	}
	workspaceArg, remaining, err := splitWorkspaceFlag(args, "audit push", true)
	if err != nil {
		return a.fail(err)
	}
	if err := rejectUnknownArgs(remaining, "--endpoint", "--bearer-env", "--header-name", "--header-env", "--limit", "--timeout"); err != nil {
		return a.fail(err)
	}
	workspaceSet, err := a.workspaceFilterSet(st, []string{workspaceArg}, "audit push")
	if err != nil {
		return a.fail(err)
	}
	endpoint, err := directAuditExportEndpoint(flagValue(remaining, "--endpoint", ""))
	if err != nil {
		return a.fail(err)
	}
	limit, err := positiveAuditExportInteger(flagValue(remaining, "--limit", "10000"), "--limit", 100000)
	if err != nil {
		return a.fail(err)
	}
	timeoutSeconds, err := positiveAuditExportInteger(flagValue(remaining, "--timeout", "10"), "--timeout", 300)
	if err != nil {
		return a.fail(err)
	}
	headerName, headerValue, err := directAuditExportAuth(remaining)
	if err != nil {
		return a.fail(err)
	}

	events := make([]asiri.AuditEvent, 0, minInt(limit, len(st.State.Audit)))
	for index := len(st.State.Audit) - 1; index >= 0 && len(events) < limit; index-- {
		event := st.State.Audit[index]
		if auditEventMatchesWorkspace(event, workspaceSet) {
			events = append(events, event)
		}
	}
	if len(events) == 0 {
		fmt.Fprintln(a.Out, "No local audit events matched this workspace.")
		return 0
	}

	client := &http.Client{
		Timeout: time.Duration(timeoutSeconds) * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	batches := 0
	for start := 0; start < len(events); start += directAuditExportBatchSize {
		end := start + directAuditExportBatchSize
		if end > len(events) {
			end = len(events)
		}
		if err := postDirectAuditExport(client, endpoint, workspaceArg, events[start:end], headerName, headerValue); err != nil {
			return a.fail(fmt.Errorf("audit export stopped after %d accepted event(s): %w", start, err))
		}
		batches++
	}
	fmt.Fprintf(a.Out, "Accepted %d audit event(s) in %d batch(es) via OTLP/HTTP protobuf with gzip. Delivery is at least once.\n", len(events), batches)
	return 0
}

func directAuditExportEndpoint(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", errors.New("audit push requires --endpoint <url>")
	}
	parsed, err := url.ParseRequestURI(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", errors.New("--endpoint must be an HTTP or HTTPS URL")
	}
	if parsed.User != nil {
		return "", errors.New("collector credentials must use --bearer-env or --header-env, not the URL")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("--endpoint must not include a query string or fragment")
	}
	if parsed.Path == "" || parsed.Path == "/" {
		parsed.Path = "/v1/logs"
	}
	return parsed.String(), nil
}

func positiveAuditExportInteger(raw, flag string, maximum int) (int, error) {
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 || value > maximum {
		return 0, fmt.Errorf("%s must be between 1 and %d", flag, maximum)
	}
	return value, nil
}

func directAuditExportAuth(args []string) (string, string, error) {
	bearerEnv := flagValue(args, "--bearer-env", "")
	headerName := strings.ToLower(strings.TrimSpace(flagValue(args, "--header-name", "")))
	headerEnv := flagValue(args, "--header-env", "")
	if bearerEnv != "" && (headerName != "" || headerEnv != "") {
		return "", "", errors.New("use either --bearer-env or --header-name with --header-env")
	}
	if (headerName == "") != (headerEnv == "") {
		return "", "", errors.New("--header-name and --header-env must be used together")
	}
	if bearerEnv != "" {
		value := strings.TrimSpace(os.Getenv(bearerEnv))
		if value == "" {
			return "", "", fmt.Errorf("environment variable %s is empty", bearerEnv)
		}
		return "Authorization", "Bearer " + value, nil
	}
	if headerName != "" {
		if !strings.HasPrefix(headerName, "x-") || len(headerName) > 62 {
			return "", "", errors.New("--header-name must start with x- and be at most 62 characters")
		}
		for _, char := range headerName {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return "", "", errors.New("--header-name contains an invalid character")
			}
		}
		value := strings.TrimSpace(os.Getenv(headerEnv))
		if value == "" {
			return "", "", fmt.Errorf("environment variable %s is empty", headerEnv)
		}
		return headerName, value, nil
	}
	return "", "", nil
}

func postDirectAuditExport(client *http.Client, endpoint, workspace string, events []asiri.AuditEvent, headerName, headerValue string) error {
	payload, err := gzipAuditExport(encodeDirectOtlpLogs(workspace, events))
	if err != nil {
		return err
	}
	request, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/x-protobuf")
	request.Header.Set("Content-Encoding", "gzip")
	request.Header.Set("User-Agent", "asiri-audit-export/1")
	if headerName != "" {
		request.Header.Set(headerName, headerValue)
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("collector request failed: %w", err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("collector returned HTTP %d", response.StatusCode)
	}
	return nil
}

func gzipAuditExport(payload []byte) ([]byte, error) {
	var output bytes.Buffer
	writer := gzip.NewWriter(&output)
	if _, err := writer.Write(payload); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func encodeDirectOtlpLogs(workspace string, events []asiri.AuditEvent) []byte {
	resourceAttributes := append([]byte{}, otlpMessageField(1, otlpKeyValue("service.name", "asiri"))...)
	resourceAttributes = append(resourceAttributes, otlpMessageField(1, otlpKeyValue("service.namespace", "audit"))...)
	resourceAttributes = append(resourceAttributes, otlpMessageField(1, otlpKeyValue("asiri.workspace", workspace))...)
	resource := otlpMessageField(1, resourceAttributes)
	scope := append(otlpStringField(1, "asiri.audit"), otlpStringField(2, "1")...)
	scopeLogs := otlpMessageField(1, scope)
	for _, event := range events {
		scopeLogs = append(scopeLogs, otlpMessageField(2, encodeDirectOtlpLogRecord(event))...)
	}
	resourceLogs := append(resource, otlpMessageField(2, scopeLogs)...)
	return otlpMessageField(1, resourceLogs)
}

func encodeDirectOtlpLogRecord(event asiri.AuditEvent) []byte {
	timestamp := uint64(event.CreatedAt.UnixNano())
	severity := uint64(9)
	severityText := "INFO"
	if event.Result == "denied" {
		severity = 13
		severityText = "WARN"
	} else if event.Result == "failed" {
		severity = 17
		severityText = "ERROR"
	}
	record := otlpFixed64Field(1, timestamp)
	record = append(record, otlpVarintField(2, severity)...)
	record = append(record, otlpStringField(3, severityText)...)
	record = append(record, otlpMessageField(5, otlpAnyString(fmt.Sprintf("Asiri %s %s", event.Action, event.Result)))...)
	eventID := event.ID
	if eventID == "" {
		eventID = event.Digest
	}
	if eventID == "" {
		eventID = store.AuditEventDigest(event)
	}
	attributes := [][2]string{
		{"asiri.audit.event_id", eventID},
		{"asiri.audit.actor", event.Actor},
		{"asiri.audit.action", event.Action},
		{"asiri.audit.result", event.Result},
	}
	if event.Digest != "" {
		attributes = append(attributes, [2]string{"asiri.audit.event_digest", event.Digest})
	}
	if event.Scope != "" {
		attributes = append(attributes, [2]string{"asiri.audit.scope", event.Scope})
	}
	if event.SecretNameHash != "" {
		attributes = append(attributes, [2]string{"asiri.audit.secret_name_hash", event.SecretNameHash})
	}
	if event.Reason != "" {
		attributes = append(attributes, [2]string{"asiri.audit.reason", event.Reason})
	}
	if len(event.Metadata) > 0 {
		if encoded, err := json.Marshal(event.Metadata); err == nil {
			attributes = append(attributes, [2]string{"asiri.audit.metadata", string(encoded)})
		}
	}
	for _, attribute := range attributes {
		record = append(record, otlpMessageField(6, otlpKeyValue(attribute[0], attribute[1]))...)
	}
	record = append(record, otlpFixed64Field(11, timestamp)...)
	return record
}

func otlpKeyValue(key, value string) []byte {
	return append(otlpStringField(1, key), otlpMessageField(2, otlpAnyString(value))...)
}

func otlpAnyString(value string) []byte {
	return otlpStringField(1, value)
}

func otlpStringField(field int, value string) []byte {
	return otlpMessageField(field, []byte(value))
}

func otlpMessageField(field int, value []byte) []byte {
	output := otlpUvarint(uint64(field<<3 | 2))
	output = append(output, otlpUvarint(uint64(len(value)))...)
	return append(output, value...)
}

func otlpVarintField(field int, value uint64) []byte {
	return append(otlpUvarint(uint64(field<<3)), otlpUvarint(value)...)
}

func otlpFixed64Field(field int, value uint64) []byte {
	output := otlpUvarint(uint64(field<<3 | 1))
	encoded := make([]byte, 8)
	binary.LittleEndian.PutUint64(encoded, value)
	return append(output, encoded...)
}

func otlpUvarint(value uint64) []byte {
	encoded := make([]byte, binary.MaxVarintLen64)
	length := binary.PutUvarint(encoded, value)
	return encoded[:length]
}

func minInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}
