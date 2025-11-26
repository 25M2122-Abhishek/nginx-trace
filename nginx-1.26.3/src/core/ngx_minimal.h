#ifndef NGX_MINIMAL_H
#define NGX_MINIMAL_H

#include <stdint.h>
#include <string.h>

/*
 * req_state_t — minimal request telemetry struct
 * Must match exactly between NGINX and BPF program.
 */
struct req_state_t {
    __u64 req_id;          // unique request ID
    __u64 ts_conn_start;   // connection start time
    __u32 pid;             // worker process ID
    __u64 ts_start;        // request start
    __u64 ts_headers;      // request headers read
    __u64 ts_uri;          // timestamp when URI parsed
    __u64 ts_handler;      // request handler time
    __u64 ts_end;          // finalized
    __u64 ts_conn_end;     // connection end time
    __u32 status;          // status code
    __u64 bytes_sent;      // bytes in response body

    char uri[64];          // truncated URI
    char method[16];       // HTTP method
    char host[128];        // Host 
    char args[64];         // truncated Args

    __u8 is_connection_closed; 

    const char *uri_ptr;
    size_t uri_len;

    const char *args_ptr;
    size_t args_len;

    const char *method_ptr;
    size_t method_len;

    const char *host_ptr;
    size_t host_len;
};

/*
 * Empty function used only as uprobe hook
 */
__attribute__((noinline))
void ulog_func(int mode, int event, struct req_state_t *req)
{
    (void)mode;
    (void)event;
    (void)req;
}

/* -------------------------------------------------------
 * Common safe bounded string copy
 * ------------------------------------------------------- */
static inline void copy_to_buf(char *dst,
                               const char *src,
                               size_t src_len,
                               size_t dst_size)
{
    if (!src) {
        dst[0] = '\0';
        return;
    }

    size_t n = (src_len < dst_size - 1) ? src_len : dst_size - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}


#define COPY_STR(s) (s).data, (s).len

/* -------------------------------------------------------
 * Universal ULOG macro
 * ------------------------------------------------------- */
// #if ULOG_ENABLE

#define ULOG(mode, event, ...)                                              \
    do {                                                                    \
        struct req_state_t __req = { __VA_ARGS__ };                         \
                                                                            \
        /* Copy URI if provided */                                          \
        copy_to_buf(__req.uri,                                              \
                    __req.uri_ptr,                                          \
                    __req.uri_len,                                          \
                    sizeof(__req.uri));                                     \
                                                                          \
        /* Copy ARGS if provided */                                         \
        copy_to_buf(__req.args,                                             \
                    __req.args_ptr,                                         \
                    __req.args_len,                                         \
                    sizeof(__req.args));                                    \
                                                                            \
        /* Copy METHOD if provided */                                       \
        copy_to_buf(__req.method,                                           \
                    __req.method_ptr,                                       \
                    __req.method_len,                                       \
                    sizeof(__req.method));                                  \
                                                                            \
        /* Copy HOST if provided */                                         \
        copy_to_buf(__req.host,                                             \
                    __req.host_ptr,                                         \
                    __req.host_len,                                         \
                    sizeof(__req.host));                                    \
                                                                            \
        ulog_func((mode), (event), &__req);                                 \
    } while (0)

// #else

// #define ULOG(mode, event, ...) do { } while (0)

// #endif

/* -------------------------------------------------------
 * ULOG Event IDs
 * ------------------------------------------------------- */
#define ULOG_CONN_START      1
#define ULOG_REQ_START       2
#define ULOG_REQ_HEADERS     3
#define ULOG_REQ_URI         4
#define ULOG_REQ_HANDLER     5
#define ULOG_REQ_END         6
#define ULOG_CONN_END        7

#define MODE_HTTP 1 // HTTP ULOG mode

#endif /* NGX_MINIMAL_H */
