// SPDX-License-Identifier: GPL-2.0
#define BPF_NO_GLOBAL_DATA
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

/*
 * Goal:
 *   Trace NGINX HTTP request lifecycle:
 *     - Entry: ngx_http_init_connection()
 *     - Exit:  ngx_http_finalize_request()
 *
 *   On entry: record timestamp and URI.
 *   On exit:  record duration + HTTP status.
 */

// --- Per-request tracking structure ---
struct req_info {
    u64 start_ts;
    u64 end_ts;
    u64 duration_ns;
    u32 pid;
    u32 status;
    char uri[128];
};

// --- Map: store active requests (key = pointer to ngx_http_request_t) ---
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, u64);    // request pointer
    __type(value, struct req_info);
} reqs SEC(".maps");

// --- Ring buffer to send completed requests to user space ---
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20); // 1 MB
} events SEC(".maps");

// --- Hardcoded field offsets (for your nginx-1.26.3 build) ---
// You can refine later via show_offsets or gdb if needed.
#define OFFSET_URI      0x50    // offsetof(ngx_http_request_t, uri)
#define OFFSET_HEADERS_OUT 0x1E0 // offsetof(ngx_http_request_t, headers_out)
#define OFFSET_STATUS   0x10    // offsetof(ngx_http_headers_out_t, status)
#define OFFSET_URI_LEN  0x0     // offsetof(ngx_str_t, len)
#define OFFSET_URI_DATA 0x8     // offsetof(ngx_str_t, data)

// Helper: read user-space field using base + offset
static __always_inline int read_user_field(void *dst, const void *src, size_t sz)
{
    return bpf_probe_read_user(dst, sz, src);
}

// Entry probe: ngx_http_init_connection
SEC("uprobe/ngx_http_init_connection")
int BPF_KPROBE(handle_http_entry, void *r)
{
    struct req_info info = {};
    u64 ts = bpf_ktime_get_ns();
    u64 key = (u64)r;

    info.start_ts = ts;
    info.pid = bpf_get_current_pid_tgid() >> 32;

    // Read URI
    void *uri_ptr = NULL;
    u64 uri_len = 0;
    char *uri_data = NULL;

    // uri field = r + OFFSET_URI
    uri_ptr = (char *)r + OFFSET_URI;

    // Read len
    read_user_field(&uri_len, uri_ptr + OFFSET_URI_LEN, sizeof(uri_len));
    uri_len = uri_len > sizeof(info.uri) - 1 ? sizeof(info.uri) - 1 : uri_len;

    // Read data pointer
    read_user_field(&uri_data, uri_ptr + OFFSET_URI_DATA, sizeof(uri_data));
    if (uri_data)
        bpf_probe_read_user(info.uri, uri_len, uri_data);
    info.uri[uri_len] = '\0';

    bpf_map_update_elem(&reqs, &key, &info, BPF_ANY);
    bpf_printk("HTTP start: pid=%d uri=%s\n", info.pid, info.uri);
    return 0;
}

// Exit probe: ngx_http_finalize_request
SEC("uprobe/ngx_http_finalize_request")
int BPF_KPROBE(handle_http_exit, void *r)
{
    u64 key = (u64)r;
    struct req_info *info = bpf_map_lookup_elem(&reqs, &key);
    if (!info)
        return 0;

    // Calculate duration
    u64 now = bpf_ktime_get_ns();
    info->end_ts = now;
    info->duration_ns = now - info->start_ts;

    // Read status
    void *headers_out = (char *)r + OFFSET_HEADERS_OUT;
    void *status_ptr = (char *)headers_out + OFFSET_STATUS;
    u32 status = 0;
    read_user_field(&status, status_ptr, sizeof(status));
    info->status = status;

    // Push to ringbuf
    struct req_info *e = bpf_ringbuf_reserve(&events, sizeof(*info), 0);
    if (!e)
        return 0;
    *e = *info;
    bpf_ringbuf_submit(e, 0);

    // Cleanup
    bpf_map_delete_elem(&reqs, &key);

    bpf_printk("HTTP end: pid=%d uri=%s status=%d\n", info->pid, info->uri, info->status);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
