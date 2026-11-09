package main

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/cloudflare/cloudflared/tracing"
	"github.com/rs/zerolog"
)

type responseWriter struct {
	*httptest.ResponseRecorder
}

func (w responseWriter) WriteRespHeaders(status int, headers http.Header) error {
	for name, values := range headers {
		w.Header()[name] = values
	}
	w.WriteHeader(status)
	return nil
}

func (w responseWriter) AddTrailer(name, value string) { w.Header().Add(name, value) }
func (responseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return nil, nil, errors.New("upgrade not requested by this test")
}

func TestRemoteConfigurationRetainsTheLocalProxy(t *testing.T) {
	for _, network := range []string{"tcp", "unix"} {
		t.Run(network, func(t *testing.T) {
			t.Parallel()
			local := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				_, _ = w.Write([]byte(request.Host + request.URL.RequestURI()))
			}))
			var service string
			if network == "unix" {
				// Keep Unix socket names short and all scratch files within the workspace target.
				root, err := filepath.Abs("../../../target/cloudflared-unix")
				if err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(root, 0700); err != nil {
					t.Fatal(err)
				}
				directory, err := os.MkdirTemp(root, "origin-")
				if err != nil {
					t.Fatal(err)
				}
				defer os.RemoveAll(directory)
				socket := filepath.Join(directory, "origin.sock")
				local.Listener.Close()
				local.Listener, err = net.Listen("unix", socket)
				if err != nil {
					t.Fatal(err)
				}
				service = "unix:" + socket
			}
			local.Start()
			defer local.Close()
			if service == "" {
				service = local.URL
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			log := zerolog.Nop()
			orchestrator, _, err := newOrchestrator(ctx, service, &log)
			if err != nil {
				t.Fatal(err)
			}
			for version := int32(0); version < 3; version++ {
				if version > 0 {
					result := orchestrator.UpdateConfig(version, []byte(`{"ingress":[{"hostname":"app.example.test","service":"http_status:418"},{"service":"http_status:404"}]}`))
					if result.Err != nil {
						t.Fatal(result.Err)
					}
				}
				proxy, err := orchestrator.GetOriginProxy()
				if err != nil {
					t.Fatal(err)
				}
				request := httptest.NewRequest(http.MethodGet, "https://app.example.test/arbitrary/path?value=1", nil)
				response := responseWriter{httptest.NewRecorder()}
				if err := proxy.ProxyHTTP(response, tracing.NewTracedHTTPRequest(request, 0, &log), false); err != nil {
					t.Fatal(err)
				}
				if response.Code != http.StatusOK || response.Body.String() != "app.example.test/arbitrary/path?value=1" {
					t.Fatalf("local proxy was replaced at version %d: %d %s", version, response.Code, response.Body.String())
				}
			}
		})
	}
}
