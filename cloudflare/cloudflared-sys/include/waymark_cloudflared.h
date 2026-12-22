#ifndef WAYMARK_CLOUDFLARED_H
#define WAYMARK_CLOUDFLARED_H
#include <stddef.h>
#include <stdint.h>

#define WM_OK 0
#define WM_INVALID_ARGUMENT 1
#define WM_UNKNOWN_HANDLE 2
#define WM_CONNECTOR_FAILED 3
#define WM_STILL_RUNNING 4

#define WM_FAILURE_UNKNOWN 0
#define WM_FAILURE_FEATURES 1
#define WM_FAILURE_CLIENT_CONFIG 2
#define WM_FAILURE_INGRESS 3
#define WM_FAILURE_ORCHESTRATOR 4
#define WM_FAILURE_PROTOCOL 5
#define WM_FAILURE_TLS 6
#define WM_FAILURE_TUNNEL 7

#define WM_CONNECTING 0
#define WM_CONNECTED 1
#define WM_DISCONNECTED 2
#define WM_STOPPED 3
#define WM_FAILED 4
#define WM_TLS_FALLBACK 5

#define WM_LOG_OFF 0
#define WM_LOG_ERROR 1
#define WM_LOG_WARN 2
#define WM_LOG_INFO 3

/** Receives connector status and a status-specific value (established provider-connection count,
 * or (tls_version << 16) | curve_id when status is WM_TLS_FALLBACK).
 * Context storage remains owned by the caller until wm_tunnel_wait returns. */
typedef void (*wm_status_callback)(uintptr_t context, uint32_t status, uint32_t connections);

/** Receives connector log records at or below max_log_level.
 * `message` is valid only for the duration of the callback. */
typedef void (*wm_log_callback)(uintptr_t context, uint32_t level, const char *message, size_t len);

/** Strings are copied before return. Start does not imply network readiness.
 * Callback data must remain alive until wait returns. Callbacks must not block,
 * unwind, or call wait/release. They can run before start returns.
 * No callback runs after wait returns, including a failed connector result. */
int32_t wm_tunnel_start(char *token, char *service,
                       wm_status_callback callback, wm_log_callback log_callback,
                       uint32_t max_log_level, uintptr_t context, uint64_t *handle);
/** Stop is idempotent while the handle exists. It requests cancellation. */
int32_t wm_tunnel_stop(uint64_t handle);
/** Wait blocks for completion and callback quiescence. */
int32_t wm_tunnel_wait(uint64_t handle);
/** After wait, return a non-sensitive failure stage before releasing the handle. */
uint32_t wm_tunnel_failure_stage(uint64_t handle);
/** Release rejects a running connector. A handle must be released only once. */
int32_t wm_tunnel_release(uint64_t handle);
#endif
