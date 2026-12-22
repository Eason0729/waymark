package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/cloudflare/cloudflared/connection"
	cfdcrypto "github.com/cloudflare/cloudflared/crypto"
	"github.com/google/uuid"
	"github.com/rs/zerolog"
)

func TestStopWaitsForFinalCallback(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	run := launch(func(ctx context.Context, _ statusFunc) error {
		<-ctx.Done()
		return nil
	}, func(status, _ uint32) {
		if status == statusStopped {
			close(entered)
			<-release
		}
	})
	run.cancel()
	<-entered
	select {
	case <-run.done:
		t.Fatal("completion preceded the callback's return")
	default:
	}
	close(release)
	select {
	case <-run.done:
	case <-time.After(time.Second):
		t.Fatal("completion did not follow callback return")
	}
}

func TestShutdownSignalsGraceBeforeCancellingTunnel(t *testing.T) {
	parent, stop := context.WithCancel(context.Background())
	daemon, stopDaemon := context.WithCancel(context.WithoutCancel(parent))
	defer stopDaemon()
	grace := 25 * time.Millisecond
	graceful := requestGracefulShutdown(parent, daemon, stopDaemon, grace)
	started := time.Now()
	stop()
	select {
	case <-graceful:
	case <-time.After(time.Second):
		t.Fatal("the supervisor did not receive the graceful shutdown signal")
	}
	select {
	case <-daemon.Done():
		if time.Since(started) < grace {
			t.Fatal("the daemon cancelled before the grace period elapsed")
		}
	case <-time.After(time.Second):
		t.Fatal("the daemon did not cancel after the grace period")
	}
}

func TestPanicBecomesTerminalFailure(t *testing.T) {
	var mutex sync.Mutex
	var last uint32
	run := launch(func(context.Context, statusFunc) error {
		panic("injected connector failure")
	}, func(status, _ uint32) {
		mutex.Lock()
		last = status
		mutex.Unlock()
	})
	<-run.done
	mutex.Lock()
	defer mutex.Unlock()
	if run.err == nil || last != statusFailed {
		t.Fatal("panic did not reach the terminal result and status")
	}
}

func TestRejectsMalformedCredentialAndOrigin(t *testing.T) {
	if _, err := parseConfig("invalid", "http://127.0.0.1:8080"); err == nil {
		t.Fatal("invalid credential accepted")
	}
}

func TestHTTPIngressConfiguration(t *testing.T) {
	credential := connection.TunnelToken{
		AccountTag:   "fixture-account",
		TunnelSecret: []byte("fixture-secret"),
		TunnelID:     uuid.MustParse("9c0a7922-53da-4a1f-9865-937a6bc93398"),
	}
	encoded, err := json.Marshal(credential)
	if err != nil {
		t.Fatal(err)
	}
	token := base64.StdEncoding.EncodeToString(encoded)
	for _, service := range []string{"http://127.0.0.1:8080", "https://localhost:8443", "unix:/data/core.sock"} {
		if _, err := parseConfig(token, service); err != nil {
			t.Errorf("valid service %q: %v", service, err)
		}
	}
	for _, service := range []string{
		"tcp://localhost:8080",
		"http://localhost:8080/path",
		"http://user:password@localhost:8080",
		"https://localhost/?query=yes",
		"https://localhost/?",
		"unix://host/data/core.sock",
		"unix:/",
		"unix:relative.sock",
	} {
		if _, err := parseConfig(token, service); err == nil {
			t.Errorf("invalid service %q was accepted", service)
		}
	}
}

func TestObserverCloseWaitsForCallback(t *testing.T) {
	log := zerolog.Nop()
	observer := connection.NewObserver(&log)
	entered := make(chan struct{})
	release := make(chan struct{})
	observer.RegisterSink(connection.EventSinkFunc(func(connection.Event) {
		close(entered)
		<-release
	}))
	// The patch acknowledges registration before producers can emit events.
	observer.SendDisconnect(0)
	select {
	case <-entered:
	case <-time.After(time.Second):
		observer.Close()
		t.Fatal("observer did not dispatch the event")
	}
	closed := make(chan struct{})
	go func() { observer.Close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("observer released an active callback")
	default:
	}
	close(release)
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("observer Close did not complete")
	}
	observer.Close() // Idempotent; no remaining dispatcher can invoke the sink.
}

func TestTLSFallbackWarningAllowsAndReportsClassicalConnections(t *testing.T) {
	type notice struct {
		status uint32
		detail uint32
	}
	var notices []notice
	notifier := &guardedNotifier{
		notify: func(status, detail uint32) {
			notices = append(notices, notice{status: status, detail: detail})
		},
	}
	cfg := &tls.Config{}
	attachTLSFallbackWarning(cfg, notifier.send)

	// Post-quantum TLS 1.3 handshakes do not warn.
	for _, curve := range []tls.CurveID{tls.X25519MLKEM768, cfdcrypto.P256Kyber768Draft00} {
		if err := cfg.VerifyConnection(tls.ConnectionState{
			Version: tls.VersionTLS13,
			CurveID: curve,
		}); err != nil {
			t.Fatalf("unexpected error for PQ curve %v: %v", curve, err)
		}
	}
	if len(notices) != 0 {
		t.Fatalf("unexpected fallback notices for PQ handshakes: %v", notices)
	}

	// Classical fallback is allowed and reported.
	if err := cfg.VerifyConnection(tls.ConnectionState{
		Version: tls.VersionTLS13,
		CurveID: tls.CurveP256,
	}); err != nil {
		t.Fatalf("classical fallback should be allowed: %v", err)
	}
	if err := cfg.VerifyConnection(tls.ConnectionState{
		Version: tls.VersionTLS12,
		CurveID: tls.X25519,
	}); err != nil {
		t.Fatalf("TLS 1.2 fallback should be allowed: %v", err)
	}
	expected := []notice{
		{status: statusTLSFallback, detail: packTLSFallback(tls.VersionTLS13, tls.CurveP256)},
		{status: statusTLSFallback, detail: packTLSFallback(tls.VersionTLS12, tls.X25519)},
	}
	if len(notices) != len(expected) || notices[0] != expected[0] || notices[1] != expected[1] {
		t.Fatalf("got notices %v, want %v", notices, expected)
	}

	// Closing the notifier stops further callbacks.
	notifier.close()
	if err := cfg.VerifyConnection(tls.ConnectionState{
		Version: tls.VersionTLS13,
		CurveID: tls.CurveP256,
	}); err != nil {
		t.Fatalf("closed notifier should still allow fallback: %v", err)
	}
	if len(notices) != len(expected) {
		t.Fatalf("closed notifier still emitted a callback: %v", notices)
	}

	// Existing VerifyConnection failures are preserved without emitting fallback warnings.
	sentinel := errors.New("verify failed")
	called := false
	strictCfg := &tls.Config{
		VerifyConnection: func(tls.ConnectionState) error { return sentinel },
	}
	attachTLSFallbackWarning(strictCfg, func(uint32, uint32) { called = true })
	if !errors.Is(strictCfg.VerifyConnection(tls.ConnectionState{
		Version: tls.VersionTLS13,
		CurveID: tls.CurveP256,
	}), sentinel) {
		t.Fatal("existing VerifyConnection error was not preserved")
	}
	if called {
		t.Fatal("fallback warning fired despite VerifyConnection failure")
	}
}

func TestTunnelProtocolUsesHTTP2WithoutFallback(t *testing.T) {
	log := zerolog.Nop()
	selector, err := connection.NewProtocolSelector(tunnelProtocol, &log)
	if err != nil {
		t.Fatalf("NewProtocolSelector(%q): %v", tunnelProtocol, err)
	}
	if selector.Current() != connection.HTTP2 {
		t.Fatalf("got protocol %v, want %v", selector.Current(), connection.HTTP2)
	}
	if _, hasFallback := selector.Fallback(); hasFallback {
		t.Fatal("expected HTTP/2 protocol without fallback")
	}
}

func TestGuardedLogWriterFiltersAndStopsOnClose(t *testing.T) {
	type record struct {
		level uint32
		text  string
	}
	var records []record
	writer := &guardedLogWriter{
		emit: func(level uint32, message []byte) {
			records = append(records, record{level: level, text: string(message)})
		},
	}
	logger := zerolog.New(writer).Level(toZerologLevel(logInfo))
	logger.Debug().Msg("hidden-debug")
	logger.Info().Msg("visible-info")
	logger.Warn().Msg("visible-warn")
	logger.Error().Msg("visible-error")
	writer.close()
	logger.Error().Msg("after-close")

	if len(records) != 3 {
		t.Fatalf("got %d log records (%v), want 3", len(records), records)
	}
	if records[0].level != logInfo || records[1].level != logWarn || records[2].level != logError {
		t.Fatalf("unexpected log levels: %v", records)
	}
	if toZerologLevel(logInfo+1) != zerolog.Disabled {
		t.Fatal("levels above info must stay disabled")
	}
}

func TestHTTP2WebsocketOverUnixOrigin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	t.Chdir(t.TempDir())
	const sockPath = "origin.sock"
	listener, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer listener.Close()

	var observedHost string
	var observedUpgrade string
	serverDone := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverDone <- acceptErr
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		req, readErr := http.ReadRequest(reader)
		if readErr != nil {
			serverDone <- readErr
			return
		}
		observedHost = req.Host
		observedUpgrade = req.Header.Get("Upgrade")
		_, writeErr := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		if writeErr != nil {
			serverDone <- writeErr
			return
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(reader, buf); err != nil {
			serverDone <- err
			return
		}
		_, writeErr = conn.Write(buf)
		serverDone <- writeErr
	}()

	log := zerolog.Nop()
	observer := connection.NewObserver(&log)
	defer observer.Close()

	orch, _, err := newOrchestrator(ctx, "unix:"+sockPath, &log)
	if err != nil {
		t.Fatalf("newOrchestrator: %v", err)
	}
	h2 := connection.NewHTTP2Connection(nil, orch, nil, observer, 0, nil, &log)

	bodyReader, bodyWriter := io.Pipe()
	serverErrCh := make(chan error, 1)
	go func() {
		_, _ = io.WriteString(bodyWriter, "ping")
		err := <-serverDone
		_ = bodyWriter.Close()
		serverErrCh <- err
	}()

	req := (&http.Request{
		Method: http.MethodGet,
		Host:   "dashboard.example.test",
		URL:    &url.URL{Path: "/interconnect"},
		Header: http.Header{
			connection.InternalUpgradeHeader: []string{connection.WebsocketUpgrade},
		},
		Body: bodyReader,
	}).WithContext(ctx)
	rec := httptest.NewRecorder()
	h2.ServeHTTP(rec, req)

	if err := <-serverErrCh; err != nil {
		t.Fatalf("unix origin server error: %v", err)
	}

	if rec.Code != http.StatusOK {
		t.Fatalf("got HTTP/2 response status %d, want %d", rec.Code, http.StatusOK)
	}
	if rec.Body.String() != "ping" {
		t.Fatalf("got tunneled websocket payload %q, want %q", rec.Body.String(), "ping")
	}
	if observedHost != "dashboard.example.test" {
		t.Fatalf("origin saw Host %q, want %q", observedHost, "dashboard.example.test")
	}
	if observedUpgrade != "websocket" {
		t.Fatalf("origin saw Upgrade %q, want %q", observedUpgrade, "websocket")
	}
}
