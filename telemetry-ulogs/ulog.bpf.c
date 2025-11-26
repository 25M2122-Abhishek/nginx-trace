#define BPF_NO_GLOBAL_DATA
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "ngx_minimal.h"

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);  // 1MB buffer size
} events SEC(".maps");

struct req_key_t {
    __u32 pid;
    __u64 req_id;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct req_key_t);
    __type(value, struct req_state_t);
} req_map SEC(".maps");

SEC("uprobe/ulog")
int do_uprobe_trace(struct pt_regs *ctx)
{
    
    __u64 mode = PT_REGS_PARM1(ctx);
    if (mode == MODE_HTTP){
        struct req_state_t *cptr = (struct req_state_t *)PT_REGS_PARM3(ctx);
        struct req_state_t conn = {};
        struct req_state_t *existing, *e;
        struct req_key_t key = {};

        if (bpf_probe_read_user(&conn, sizeof(conn), cptr) != 0)
            return 0;

        // Build the key
        key.pid = bpf_get_current_pid_tgid() >> 32;
        key.req_id = conn.req_id;

        // Try to find an existing record
        existing = bpf_map_lookup_elem(&req_map, &key);

        if (!existing) {
            conn.pid = key.pid;
            // No existing record → insert a new one
            bpf_map_update_elem(&req_map, &key, &conn, BPF_ANY);
            return 0;
        }

        // Merge logic: update only non-zero or non-empty fields
        if (conn.ts_start) existing->ts_start = conn.ts_start;
        if (conn.ts_end) existing->ts_end = conn.ts_end;
        if (conn.ts_headers) existing->ts_headers = conn.ts_headers;
        if (conn.ts_conn_start) existing->ts_conn_start = conn.ts_conn_start;
        if (conn.ts_conn_end) existing->ts_conn_end = conn.ts_conn_end;
        if (conn.ts_handler) existing->ts_handler = conn.ts_handler;
        if (conn.status) existing->status = conn.status;
        if (conn.bytes_sent) existing->bytes_sent = conn.bytes_sent;
        if (conn.ts_uri) existing->ts_uri = conn.ts_uri;
        existing->pid = key.pid;

        // Copy strings only if they’re non-empty
        if (conn.uri[0] != '\0')
            __builtin_memcpy(existing->uri, conn.uri, sizeof(conn.uri));

        if (conn.method[0] != '\0')
            __builtin_memcpy(existing->method, conn.method, sizeof(conn.method));

        if (conn.host[0] != '\0')
            __builtin_memcpy(existing->host, conn.host, sizeof(conn.host));

        if (conn.args[0] != '\0')
            __builtin_memcpy(existing->args, conn.args, sizeof(conn.args));

        // Check if this is the final log (connection closed)
        if (conn.is_connection_closed == 1) {
            // Reserve space in ring buffer
            e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
            if (e) {
                __builtin_memcpy(e, existing, sizeof(*e));
                bpf_ringbuf_submit(e, 0);
            }
            // Remove entry from map
            bpf_map_delete_elem(&req_map, &key);
        } else {
            // Update map with merged structure
            bpf_map_update_elem(&req_map, &key, existing, BPF_ANY);
        }
    }

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
