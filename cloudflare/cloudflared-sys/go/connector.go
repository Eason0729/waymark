package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/cloudflare/cloudflared/client"
	"github.com/cloudflare/cloudflared/config"
	"github.com/cloudflare/cloudflared/connection"
	cfdcrypto "github.com/cloudflare/cloudflared/crypto"
	"github.com/cloudflare/cloudflared/edgediscovery/allregions"
	"github.com/cloudflare/cloudflared/features"
	"github.com/cloudflare/cloudflared/ingress"
	"github.com/cloudflare/cloudflared/ingress/origins"
	"github.com/cloudflare/cloudflared/orchestration"
	"github.com/cloudflare/cloudflared/signal"
	"github.com/cloudflare/cloudflared/supervisor"
	"github.com/cloudflare/cloudflared/tlsconfig"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"
)

const reportedVersion = "2026.10.3"
const gracePeriod = 3 * time.Second

// Waymark only proxies HTTP and WebSockets; HTTP/2 over TCP avoids UDP/QUIC policing while
// keeping 4 HA connections and post-quantum TLS 1.3.
const tunnelProtocol = "http2"

// connectorConfig holds decoded tunnel credentials and the local ingress service value.
type connectorConfig struct {
	credentials connection.Credentials
	service     string
}

// connectorFailure exposes a non-sensitive stage without leaking credentials or URLs.
type connectorFailure struct {
	stage uint32
	err   error
}

// These values mirror the public C ABI failure-stage constants.
const (
	failureFeatures uint32 = iota + 1
	failureClientConfig
	failureIngress
	failureOrchestrator
	failureProtocol
	failureTLS
	failureTunnel
)

func (e *connectorFailure) Error() string { return e.err.Error() }
func (e *connectorFailure) Unwrap() error { return e.err }

func failure(stage uint32, err error) error { return &connectorFailure{stage: stage, err: err} }

func parseConfig(token, service string) (connectorConfig, error) {
	var tunnelToken connection.TunnelToken
	decoded, err := base64.StdEncoding.DecodeString(token)
	if err != nil || json.Unmarshal(decoded, &tunnelToken) != nil || tunnelToken.AccountTag == "" ||
		len(tunnelToken.TunnelSecret) == 0 || tunnelToken.TunnelID == uuid.Nil {
		return connectorConfig{}, errors.New("invalid tunnel credential")
	}
	u, err := url.Parse(service)
	if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		!((u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && (u.Path == "" || u.Path == "/") ||
			u.Scheme == "unix" && u.Host == "" && strings.HasPrefix(u.Path, "/") && u.Path != "/") {
		return connectorConfig{}, errors.New("invalid local ingress")
	}
	return connectorConfig{credentials: tunnelToken.Credentials(), service: service}, nil
}

const (
	logOff uint32 = iota
	logError
	logWarn
	logInfo
)

type logFunc func(level uint32, message []byte)

type guardedLogWriter struct {
	mu     sync.RWMutex
	closed bool
	emit   logFunc
}

func (w *guardedLogWriter) Write(p []byte) (int, error) {
	return w.WriteLevel(zerolog.InfoLevel, p)
}

func (w *guardedLogWriter) WriteLevel(level zerolog.Level, p []byte) (int, error) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if !w.closed && w.emit != nil {
		w.emit(mapZerologLevel(level), bytes.TrimRight(p, "\r\n"))
	}
	return len(p), nil
}

func (w *guardedLogWriter) close() {
	w.mu.Lock()
	w.closed = true
	w.mu.Unlock()
}

func mapZerologLevel(level zerolog.Level) uint32 {
	switch level {
	case zerolog.ErrorLevel, zerolog.FatalLevel, zerolog.PanicLevel:
		return logError
	case zerolog.WarnLevel:
		return logWarn
	default:
		return logInfo
	}
}

// Cap at info: upstream cloudflared logs raw HTTP request headers (including cookies) at debug.
func toZerologLevel(maxLevel uint32) zerolog.Level {
	switch maxLevel {
	case logError:
		return zerolog.ErrorLevel
	case logWarn:
		return zerolog.WarnLevel
	case logInfo:
		return zerolog.InfoLevel
	default:
		return zerolog.Disabled
	}
}

// runConnector uses the daemon API, without CLI signal handlers, metrics listeners or updates.
func runConnector(parent context.Context, cfg connectorConfig, notify statusFunc, emitLog logFunc, maxLogLevel uint32) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	if ctx.Err() != nil {
		return nil
	}
	var log zerolog.Logger
	if emitLog != nil && maxLogLevel != logOff {
		writer := &guardedLogWriter{emit: emitLog}
		defer writer.close()
		log = zerolog.New(writer).Level(toZerologLevel(maxLogLevel))
	} else {
		log = zerolog.Nop()
	}
	observer := connection.NewObserver(&log)
	// The committed observer patch adds Close so callback storage can be released safely.
	defer observer.Close()
	connected := make(map[uint8]bool)
	observer.RegisterSink(connection.EventSinkFunc(func(event connection.Event) {
		switch event.EventType {
		case connection.Connected:
			connected[event.Index] = true
		case connection.Disconnected, connection.Reconnecting, connection.Unregistering:
			delete(connected, event.Index)
		default:
			return
		}
		status := statusDisconnected
		if len(connected) != 0 {
			status = statusConnected
		}
		notify(status, uint32(len(connected)))
	}))
	selector, err := features.NewFeatureSelector(ctx, cfg.credentials.AccountTag, nil, false, &log)
	if ctx.Err() != nil {
		return nil
	}
	if err != nil {
		return failure(failureFeatures, err)
	}
	clientConfig, err := client.NewConfig(reportedVersion, runtime.GOOS+"_"+runtime.GOARCH, selector)
	if err != nil {
		return failure(failureClientConfig, err)
	}
	daemonCtx, stopDaemon := context.WithCancel(context.WithoutCancel(ctx))
	defer stopDaemon()
	orchestrator, dialer, err := newOrchestrator(daemonCtx, cfg.service, &log)
	if ctx.Err() != nil {
		return nil
	}
	if err != nil {
		return err
	}
	dns := origins.NewDNSResolverService(origins.NewDNSDialer(), &log, origins.NewMetrics(prometheus.NewRegistry()))
	protocol, err := connection.NewProtocolSelector(tunnelProtocol, &log)
	if err != nil {
		return failure(failureProtocol, err)
	}
	tlsFallback := &guardedNotifier{notify: notify}
	defer tlsFallback.close()
	tlsConfigs := make(map[connection.Protocol]*tls.Config)
	for _, p := range connection.ProtocolList {
		settings := p.TLSSettings()
		tlsConfig, err := tlsconfig.CreateTunnelConfig("", settings.ServerName)
		if err != nil {
			return failure(failureTLS, err)
		}
		tlsConfig.NextProtos = settings.NextProtos
		attachTLSFallbackWarning(tlsConfig, tlsFallback.send)
		tlsConfigs[p] = tlsConfig
	}
	region := cfg.credentials.Endpoint
	tunnelConfig := &supervisor.TunnelConfig{
		ClientConfig: clientConfig, GracePeriod: gracePeriod, Region: region,
		EdgeIPVersion: allregions.Auto, HAConnections: 4, Log: &log, Observer: observer,
		ReportedVersion: reportedVersion, Retries: 5, MaxEdgeAddrRetries: 8,
		NamedTunnel:      &connection.TunnelProperties{Credentials: cfg.credentials},
		ProtocolSelector: protocol, EdgeTLSConfigs: tlsConfigs,
		RPCTimeout: 5 * time.Second, WriteStreamTimeout: 30 * time.Second,
		NoPrechecks: true, OriginDNSService: dns, OriginDialerService: dialer,
	}
	gracefulShutdown := requestGracefulShutdown(ctx, daemonCtx, stopDaemon, gracePeriod)
	err = supervisor.StartTunnelDaemon(daemonCtx, tunnelConfig, orchestrator, signal.New(make(chan struct{})), gracefulShutdown)
	if ctx.Err() != nil {
		return nil
	}
	if err != nil {
		return failure(failureTunnel, err)
	}
	return nil
}

func requestGracefulShutdown(parent, daemon context.Context, stopDaemon context.CancelFunc, grace time.Duration) <-chan struct{} {
	gracefulShutdown := make(chan struct{})
	go func() {
		select {
		case <-parent.Done():
			close(gracefulShutdown)
			deadline := time.NewTimer(grace)
			defer deadline.Stop()
			select {
			case <-deadline.C:
				stopDaemon()
			case <-daemon.Done():
			}
		case <-daemon.Done():
		}
	}()
	return gracefulShutdown
}

func newOrchestrator(ctx context.Context, service string, log *zerolog.Logger) (*orchestration.Orchestrator, *ingress.OriginDialerService, error) {
	rules, err := ingress.ParseIngress(&config.Configuration{
		Ingress: []config.UnvalidatedIngressRule{{Service: service}},
	})
	if err != nil {
		return nil, nil, failure(failureIngress, err)
	}
	warp := ingress.NewWarpRoutingConfig(&config.WarpRoutingConfig{})
	dialer := ingress.NewOriginDialer(ingress.OriginConfig{DefaultDialer: ingress.NewDialer(warp), TCPWriteTimeout: 30 * time.Second}, log)
	// Every request enters this process's proxy, including after remote configuration updates.
	orchestrator, err := orchestration.NewOrchestrator(ctx, &orchestration.Config{
		Ingress: &rules, WarpRouting: warp, OriginDialerService: dialer,
	}, nil, rules.Rules, log)
	if err != nil {
		return nil, nil, failure(failureOrchestrator, err)
	}
	return orchestrator, dialer, nil
}

type guardedNotifier struct {
	mu     sync.RWMutex
	closed bool
	notify statusFunc
}

func (g *guardedNotifier) send(status, detail uint32) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if !g.closed {
		g.notify(status, detail)
	}
}

func (g *guardedNotifier) close() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
}

func isPostQuantumCurve(id tls.CurveID) bool {
	return id == tls.X25519MLKEM768 || id == cfdcrypto.P256Kyber768Draft00
}

func packTLSFallback(version uint16, curve tls.CurveID) uint32 {
	return (uint32(version) << 16) | uint32(curve)
}

func attachTLSFallbackWarning(tlsConfig *tls.Config, notify statusFunc) {
	previous := tlsConfig.VerifyConnection
	tlsConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		if previous != nil {
			if err := previous(cs); err != nil {
				return err
			}
		}
		if cs.Version < tls.VersionTLS13 || !isPostQuantumCurve(cs.CurveID) {
			notify(statusTLSFallback, packTLSFallback(cs.Version, cs.CurveID))
		}
		return nil
	}
}
