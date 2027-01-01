package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/o-clan/asiri/cli/internal/store"
)

//go:embed drop.html
var dropPage string

var dropTemplate = template.Must(template.New("drop").Parse(dropPage))

const (
	dropMaxBytes = 1 << 20
	// A reload drops the page's connection for a moment; a closed window drops it for good.
	dropReloadGrace = 2 * time.Second
	dropHandover    = 5 * time.Second
	// Long enough to read the last status before the window goes away.
	dropFarewell = 1500 * time.Millisecond
)

var errNoDropWindow = errors.New("no browser window could be opened here; run `asiri add` in a terminal instead, which asks for the value without showing it")

type dropItem struct {
	ID     int    `json:"id"`
	Path   string `json:"-"`
	Folder string `json:"folder"`
	Name   string `json:"name"`
	State  string `json:"state"` // waiting, exists, unsynced, saved, kept
	Error  string `json:"error,omitempty"`
	Synced bool   `json:"-"`
}

type dropSession struct {
	app       App
	workspace string
	push      bool
	host      string
	token     string
	cookie    string

	mu      sync.Mutex
	items   []*dropItem
	opened  bool
	pages   int
	closing *time.Timer
	done    chan struct{}
	closed  chan struct{}
	ending  chan struct{}
	once    sync.Once
}

func (a App) drop(st *store.FileStore, args []string) int {
	if err := rejectServiceAccountLocalMutation(st); err != nil {
		return a.fail(err)
	}
	if err := st.RequireInitialized(); err != nil {
		return a.fail(err)
	}
	workspaceArg, remaining, err := splitWorkspaceFlag(args, "drop", true)
	if err != nil {
		return a.fail(err)
	}
	if err := rejectUnknownArgs(remaining, "--push"); err != nil {
		return a.fail(err)
	}
	paths := positionalArgs(remaining)
	if len(paths) == 0 {
		return a.fail(errors.New("drop requires at least one scope/name"))
	}
	target, err := a.workspacePathTarget(st, workspaceArg, "drop")
	if err != nil {
		return a.fail(err)
	}
	if _, ok := st.LocalWorkspace(target.Slug); !ok {
		return a.fail(fmt.Errorf("workspace %s is not on this machine; run `asiri pull --workspace %s`, or create it with `asiri workspace create %s`", target.Slug, target.Slug, target.Slug))
	}
	session := &dropSession{app: a, workspace: target.Slug, push: hasFlag(remaining, "--push"), done: make(chan struct{}), closed: make(chan struct{}), ending: make(chan struct{})}
	remote := map[string]int{}
	if session.push {
		if remote, err = remoteSecretVersions(st, target.Slug); err != nil {
			return a.fail(err)
		}
	}
	seen := map[string]bool{}
	for _, path := range paths {
		fullPath, err := workspacePrefixedPath(target, path, "drop")
		if err != nil {
			return a.fail(err)
		}
		scope, name, err := store.ParseSecretPath(fullPath)
		if err != nil {
			return a.fail(err)
		}
		short := shortSecretPath(scope, name)
		if seen[short] {
			continue
		}
		seen[short] = true
		item := &dropItem{ID: len(session.items), Path: short, Name: name, Folder: strings.TrimSuffix(strings.TrimSuffix(short, name), "/"), State: "waiting"}
		local := 0
		if secret, err := st.SecretMetadata(fullPath); err == nil && activeVersion(secret) != nil {
			local = secret.ActiveVersion
			item.State = "exists"
		}
		latest := remote[store.SecretKey(scope, name)]
		if latest > local {
			return a.fail(fmt.Errorf("workspace %s has a newer %s than this machine; run `asiri pull --workspace %s` first", target.Slug, short, target.Slug))
		}
		item.Synced = local > 0 && latest == local
		session.items = append(session.items, item)
	}
	return session.run()
}

func remoteSecretVersions(st *store.FileStore, workspace string) (map[string]int, error) {
	if st.State.ControlPlane == nil {
		return nil, errors.New("--push needs a signed-in machine; run `asiri login`, or leave out --push to save on this machine only")
	}
	accessToken, err := ensureControlPlaneAccess(st.State.ControlPlane.Origin, st)
	if err != nil {
		return nil, err
	}
	secrets, err := listVisibleRemoteSecrets(st, st.State.ControlPlane.Origin, accessToken, workspace, false)
	if err != nil {
		return nil, err
	}
	versions := map[string]int{}
	for _, secret := range secrets {
		if secret.Status == "active" {
			key := store.SecretKey(secret.Scope, secret.Name)
			versions[key] = maxInt(versions[key], secret.Version)
		}
	}
	return versions, nil
}

func (s *dropSession) run() int {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return s.app.fail(err)
	}
	s.host = listener.Addr().String()
	s.token, s.cookie = randomHex(), randomHex()
	server := &http.Server{Handler: http.HandlerFunc(s.serve), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	failed, closeWindow, err := openDropWindow("http://"+s.host+"/open/"+s.token, len(s.items))
	if err != nil {
		return s.app.fail(err)
	}
	defer func() {
		close(s.ending)
		time.Sleep(200 * time.Millisecond) // lets the page hear it before the server stops
		closeWindow()
	}()
	fmt.Fprintf(s.app.Out, "Drop window open for %d secret(s) in workspace %s. Waiting...\n", len(s.items), s.workspace)

	for waiting := true; waiting; {
		select {
		case <-s.done:
			time.Sleep(dropFarewell)
			return 0
		case <-failed:
			failed = nil
			if !s.wasOpened() {
				// From an elevated Windows terminal the browser hands over to a second process and exits.
				time.Sleep(dropHandover)
				if !s.wasOpened() {
					return s.app.fail(errNoDropWindow)
				}
			}
		case <-s.closed:
			waiting = false
		case <-ctx.Done():
			waiting = false
		}
	}
	// A save in progress finishes first; a second Ctrl-C now ends the process if it is stuck.
	stop()
	s.mu.Lock()
	defer s.mu.Unlock()
	missing := []string{}
	for _, item := range s.items {
		switch item.State {
		case "waiting":
			missing = append(missing, item.Path+" (not provided)")
		case "exists":
			missing = append(missing, item.Path+" (existing value left unchanged)")
		case "unsynced":
			missing = append(missing, item.Path+" (saved on this machine, not synced)")
		}
	}
	if len(missing) == 0 {
		return 0
	}
	return s.app.fail(fmt.Errorf("drop window closed before it was finished: %s", strings.Join(missing, ", ")))
}

func (s *dropSession) wasOpened() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.opened
}

func (s *dropSession) serve(w http.ResponseWriter, r *http.Request) {
	header := w.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("X-Content-Type-Options", "nosniff")
	// Other sites can reach loopback through a name they control or by posting to it.
	if r.Host != s.host || (r.Method != http.MethodGet && r.Header.Get("Origin") != "http://"+s.host) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/open/") {
		s.open(w, r)
		return
	}
	cookie, err := r.Cookie(s.cookieName())
	if err != nil || !sameToken(cookie.Value, s.cookie) {
		http.Error(w, "This link has already been used. Run asiri drop again.", http.StatusForbidden)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/":
		s.page(w)
	case r.Method == http.MethodGet && r.URL.Path == "/live":
		s.live(w, r)
	case r.Method == http.MethodPost:
		s.act(w, r)
	default:
		http.NotFound(w, r)
	}
}

// open trades the link for a cookie once, so a copy of the link is useless afterwards.
func (s *dropSession) open(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	used := s.opened
	valid := sameToken(strings.TrimPrefix(r.URL.Path, "/open/"), s.token)
	s.opened = s.opened || valid
	s.mu.Unlock()
	if used || !valid {
		http.Error(w, "This link has already been used. Run asiri drop again.", http.StatusForbidden)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Value: s.cookie, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// Browsers share cookies between ports, so two open drops need different names.
func (s *dropSession) cookieName() string {
	return "asiri_drop_" + s.host[strings.LastIndex(s.host, ":")+1:]
}

func (s *dropSession) page(w http.ResponseWriter) {
	nonce := randomHex()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = dropTemplate.Execute(w, map[string]any{"Nonce": nonce, "Workspace": s.workspace, "Push": s.push, "Items": s.items, "MaxBytes": dropMaxBytes})
}

// live stays connected while the page is open, which is how a closed window is noticed.
func (s *dropSession) live(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	// Reconnect well inside the grace period, for example after the laptop wakes.
	fmt.Fprint(w, "retry: 500\n\n")
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	s.mu.Lock()
	s.pages++
	if s.closing != nil {
		s.closing.Stop()
	}
	s.mu.Unlock()
	select {
	case <-r.Context().Done():
	case <-s.ending:
		fmt.Fprint(w, "event: end\ndata:\n\n")
	}
	s.mu.Lock()
	s.pages--
	if s.pages == 0 {
		s.closing = time.AfterFunc(dropReloadGrace, func() { s.once.Do(func() { close(s.closed) }) })
	}
	s.mu.Unlock()
}

// act handles POST /save/<id>, /keep/<id> and /sync/<id>.
func (s *dropSession) act(w http.ResponseWriter, r *http.Request) {
	action, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	id, err := strconv.Atoi(rest)
	if err != nil || id < 0 || id >= len(s.items) {
		http.NotFound(w, r)
		return
	}
	var value []byte
	if action == "save" {
		if value, err = io.ReadAll(http.MaxBytesReader(w, r.Body, dropMaxBytes)); err != nil {
			http.Error(w, "could not read the value", http.StatusBadRequest)
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	item := s.items[id]
	item.Error = ""
	switch action {
	case "keep":
		if s.push && !item.Synced {
			s.sync(item)
			break
		}
		item.State = "kept"
		fmt.Fprintf(s.app.Out, "✓ %s kept as it was\n", item.Path)
	case "save":
		// The store may have changed since the window opened, so this goes through the normal locked command.
		if message := s.command(value, "add", "--workspace", s.workspace, item.Path, "--stdin"); message != "" {
			item.Error = message
			fmt.Fprintf(s.app.Err, "asiri: %s not saved: %s\n", item.Path, message)
			break
		}
		if s.push {
			s.sync(item)
			break
		}
		item.State = "saved"
		fmt.Fprintf(s.app.Out, "✓ %s saved\n", item.Path)
	case "sync":
		s.sync(item)
	default:
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(item)
	for _, item := range s.items {
		if item.State != "saved" && item.State != "kept" {
			return
		}
	}
	s.once.Do(func() { close(s.done) })
}

func (s *dropSession) sync(item *dropItem) {
	item.State = "unsynced"
	if message := s.command(nil, "push", "--workspace", s.workspace, "--secret", item.Path); message != "" {
		item.Error = "Saved on this machine, but it didn't sync."
		fmt.Fprintf(s.app.Err, "asiri: %s saved on this machine but not synced: %s\n", item.Path, message)
		return
	}
	item.State = "saved"
	fmt.Fprintf(s.app.Out, "✓ %s saved and synced\n", item.Path)
}

// command runs another Asiri command in this process and returns its error text. Its normal
// output is dropped because `add` prints a masked form of the value.
func (s *dropSession) command(input []byte, args ...string) string {
	var failure bytes.Buffer
	if (App{Out: io.Discard, Err: &failure, In: bytes.NewReader(input)}).Run(args) == 0 {
		return ""
	}
	return strings.TrimPrefix(strings.TrimSpace(failure.String()), "asiri: ")
}

func sameToken(got, want string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func randomHex() string {
	value := make([]byte, 24)
	if _, err := rand.Read(value); err != nil {
		panic(err)
	}
	return hex.EncodeToString(value)
}

// openDropWindow prefers a small Chromium window with a throwaway profile, so the person's
// extensions are not loaded beside the secret. Otherwise the page opens in the default browser.
// The channel closes if the browser stops, which before the page loads means there is no screen.
func openDropWindow(link string, items int) (<-chan struct{}, func(), error) {
	exited := make(chan struct{})
	if browser := findChromium(); browser != "" {
		profile, err := os.MkdirTemp("", "asiri-drop-")
		if err != nil {
			return nil, nil, err
		}
		height := 114 + 92*items
		if height > 760 {
			height = 760
		}
		command := exec.Command(browser, "--app="+link, "--user-data-dir="+profile, fmt.Sprintf("--window-size=420,%d", height),
			"--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-sync", "--disable-background-mode")
		if err := command.Start(); err != nil {
			_ = os.RemoveAll(profile)
			return nil, nil, err
		}
		go func() { _ = command.Wait(); close(exited) }()
		return exited, func() {
			// Windows has no polite stop signal, and there the browser can be a process we never
			// started, so the page closing itself is what ends it.
			if runtime.GOOS != "windows" {
				_ = command.Process.Signal(syscall.SIGTERM)
			}
			select {
			case <-exited:
			case <-time.After(5 * time.Second):
				_ = command.Process.Kill()
			}
			// Helper processes can hold files for a moment after the window goes.
			for stop := time.Now().Add(5 * time.Second); os.RemoveAll(profile) != nil && time.Now().Before(stop); {
				time.Sleep(100 * time.Millisecond)
			}
		}, nil
	}
	opener := []string{"xdg-open"}
	switch runtime.GOOS {
	case "darwin":
		opener = []string{"open"}
	case "windows":
		opener = []string{"rundll32", "url.dll,FileProtocolHandler"}
	}
	command := exec.Command(opener[0], append(opener[1:], link)...)
	if err := command.Start(); err != nil {
		return nil, nil, errNoDropWindow
	}
	// The opener can be the browser itself, so this may not return until the person quits it.
	go func() {
		if command.Wait() != nil {
			close(exited)
		}
	}()
	return exited, func() {}, nil
}

func findChromium() string {
	var candidates []string
	switch runtime.GOOS {
	case "darwin":
		home, _ := os.UserHomeDir()
		for _, root := range []string{"/Applications", filepath.Join(home, "Applications")} {
			for _, name := range []string{"Google Chrome", "Microsoft Edge", "Brave Browser", "Chromium"} {
				candidates = append(candidates, filepath.Join(root, name+".app", "Contents", "MacOS", name))
			}
		}
	case "windows":
		for _, app := range []string{`Google\Chrome\Application\chrome.exe`, `Microsoft\Edge\Application\msedge.exe`, `BraveSoftware\Brave-Browser\Application\brave.exe`} {
			for _, root := range []string{"ProgramFiles", "ProgramFiles(x86)", "LocalAppData"} {
				if dir := os.Getenv(root); dir != "" {
					candidates = append(candidates, filepath.Join(dir, app))
				}
			}
		}
	default:
		for _, name := range []string{"google-chrome", "google-chrome-stable", "microsoft-edge", "brave-browser", "chromium", "chromium-browser"} {
			if path, err := exec.LookPath(name); err == nil {
				return path
			}
		}
	}
	for _, path := range candidates {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return ""
}
