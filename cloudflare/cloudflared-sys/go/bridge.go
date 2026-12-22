package main

/*
#cgo CFLAGS: -I../include
#include <stdlib.h>
#include "waymark_cloudflared.h"
static inline void wm_invoke(wm_status_callback cb, uintptr_t context, uint32_t status, uint32_t count) {
    if (cb) cb(context, status, count);
}
static inline void wm_invoke_log(wm_log_callback cb, uintptr_t context, uint32_t level, const char *message, size_t len) {
    if (cb) cb(context, level, message, len);
}
*/
import "C"

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
)

var handles sync.Map
var nextHandle atomic.Uint64

//export wm_tunnel_start
func wm_tunnel_start(token, service *C.char, callback C.wm_status_callback, logCallback C.wm_log_callback, maxLogLevel C.uint32_t, userdata C.uintptr_t, handle *C.uint64_t) C.int32_t {
	if token == nil || service == nil || handle == nil {
		return C.WM_INVALID_ARGUMENT
	}
	cfg, err := parseConfig(C.GoString(token), C.GoString(service))
	if err != nil {
		return C.WM_INVALID_ARGUMENT
	}
	var emitLog logFunc
	if logCallback != nil && uint32(maxLogLevel) != logOff {
		emitLog = func(level uint32, message []byte) {
			if len(message) == 0 {
				return
			}
			buf := C.CBytes(message)
			defer C.free(buf)
			C.wm_invoke_log(logCallback, userdata, C.uint32_t(level), (*C.char)(buf), C.size_t(len(message)))
		}
	}
	run := launch(func(ctx context.Context, notify statusFunc) error {
		return runConnector(ctx, cfg, notify, emitLog, uint32(maxLogLevel))
	}, func(status, connections uint32) {
		C.wm_invoke(callback, userdata, C.uint32_t(status), C.uint32_t(connections))
	})
	id := nextHandle.Add(1)
	handles.Store(id, run)
	*handle = C.uint64_t(id)
	return C.WM_OK
}

//export wm_tunnel_failure_stage
func wm_tunnel_failure_stage(handle C.uint64_t) C.uint32_t {
	value, ok := handles.Load(uint64(handle))
	if !ok {
		return C.WM_FAILURE_UNKNOWN
	}
	run := value.(*connectorRun)
	select {
	case <-run.done:
		var failure *connectorFailure
		if errors.As(run.err, &failure) {
			return C.uint32_t(failure.stage)
		}
	default:
	}
	return C.WM_FAILURE_UNKNOWN
}

//export wm_tunnel_stop
func wm_tunnel_stop(handle C.uint64_t) C.int32_t {
	value, ok := handles.Load(uint64(handle))
	if !ok {
		return C.WM_UNKNOWN_HANDLE
	}
	value.(*connectorRun).cancel()
	return C.WM_OK
}

//export wm_tunnel_wait
func wm_tunnel_wait(handle C.uint64_t) C.int32_t {
	value, ok := handles.Load(uint64(handle))
	if !ok {
		return C.WM_UNKNOWN_HANDLE
	}
	run := value.(*connectorRun)
	<-run.done
	if run.err != nil {
		return C.WM_CONNECTOR_FAILED
	}
	return C.WM_OK
}

//export wm_tunnel_release
func wm_tunnel_release(handle C.uint64_t) C.int32_t {
	value, ok := handles.Load(uint64(handle))
	if !ok {
		return C.WM_UNKNOWN_HANDLE
	}
	select {
	case <-value.(*connectorRun).done:
		if _, loaded := handles.LoadAndDelete(uint64(handle)); !loaded {
			return C.WM_UNKNOWN_HANDLE
		}
		return C.WM_OK
	default:
		return C.WM_STILL_RUNNING
	}
}

func main() {}
