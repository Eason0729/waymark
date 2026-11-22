package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/cloudflare/cloudflared/connection"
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
