package main

import (
	"context"
	"errors"
)

// statusFunc receives connector observations and the established provider-connection count.
type statusFunc func(status, connections uint32)

const (
	statusConnecting uint32 = iota
	statusConnected
	statusDisconnected
	statusStopped
	statusFailed
	statusTLSFallback
)

// connectorRun owns cancellation and completion for one native connector execution.
// Closing done publishes err after the runner and its final status callback return.
type connectorRun struct {
	cancel context.CancelFunc
	done   chan struct{}
	err    error // Published by closing done; read only after receiving done.
}

// launch publishes completion only after the runner and its final callback return.
func launch(runner func(context.Context, statusFunc) error, notify statusFunc) *connectorRun {
	ctx, cancel := context.WithCancel(context.Background())
	run := &connectorRun{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(run.done)
		defer cancel()
		defer func() {
			if recover() != nil {
				run.err = errors.New("embedded connector panic")
			}
			if run.err != nil {
				notify(statusFailed, 0)
			} else {
				notify(statusStopped, 0)
			}
		}()
		notify(statusConnecting, 0)
		run.err = runner(ctx, notify)
	}()
	return run
}
