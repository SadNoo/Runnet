/*
 * runnet core C ABI (crates/runnet-ffi). Keep in sync with crates/runnet-ffi/src/lib.rs.
 *
 * Strings in: NUL-terminated UTF-8. Strings returned by the library must be
 * released with runnet_string_free(). No function throws or aborts.
 */
#ifndef RUNNET_FFI_H
#define RUNNET_FFI_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque handle of a running core. */
typedef struct RunnetInstance RunnetInstance;

/* level: 0 error, 1 warn, 2 info, 3 debug, 4 trace. Called on core threads. */
typedef void (*RunnetLogCallback)(void *ctx, int level, const char *message);

/* Receive log lines (e.g. forward to os_log). Call before runnet_start. NULL stops logging. */
void runnet_set_log_callback(RunnetLogCallback callback, void *ctx);

/* 0 if the config is valid (every node buildable), else -1 with a message in err_buf. */
int runnet_check_config(const char *config_yaml, char *err_buf, size_t err_len);

/*
 * JSON describing the tunnel for NEPacketTunnelNetworkSettings:
 * {"enabled", "address", "netmask", "dns", "mtu", "auto_route",
 *  "include_routes_v4": [[addr, mask]...], "exclude_routes_v4": [[addr, mask]...],
 *  "exclude_routes_v6": [[addr, prefix]...], "api": "127.0.0.1:9090" | null,
 *  "api_secret": "..." | null}
 * or {"error": "..."}. Free with runnet_string_free.
 */
char *runnet_tun_settings_json(const char *config_yaml);

/*
 * Convert a config between formats. from / to: "clash", "surge", "sing-box",
 * "links", "runnet"; from NULL or "" = detect. With base_yaml (our config) the
 * result is base_yaml with nodes, groups, rules and rule sets from input
 * (to is ignored). Returns JSON {"output": "...", "warnings": [...]} or
 * {"error": "..."}. Free with runnet_string_free.
 */
char *runnet_convert_json(const char *input, const char *from, const char *to, const char *base_yaml);

/*
 * Start the core. tun_fd: utun fd, or -1 to find the Network Extension's utun
 * automatically (only used when the config enables tun). interface: physical
 * interface for outgoing sockets ("en0") or NULL. NULL on failure, with a
 * message in err_buf.
 */
RunnetInstance *runnet_start(const char *config_yaml, int tun_fd, const char *interface, char *err_buf, size_t err_len);

/* Stop the core and free the handle. NULL is ignored. */
void runnet_stop(RunnetInstance *instance);

/* Directory for downloaded rule sets / GeoIP data and relative config paths. Call before runnet_start. */
void runnet_set_data_dir(const char *path);

/* Interface for new outgoing sockets; call on network changes. NULL or "" clears it. */
void runnet_set_interface(const char *name);

/* Library version, e.g. "0.1.0". Free with runnet_string_free. */
char *runnet_version(void);

void runnet_string_free(char *s);

#ifdef __cplusplus
}
#endif

#endif /* RUNNET_FFI_H */
