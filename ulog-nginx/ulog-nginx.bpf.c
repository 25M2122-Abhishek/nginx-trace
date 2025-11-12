#define BPF_NO_GLOBAL_DATA
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "ngx_minimal.h"

struct event {
	__u32 pid;
	char msg[64];
	__u64 number;
	__u64 start_time;   /* connection->start_time */
	__u64 requests;     /* connection->requests */
	__u32 fd;          /* connection fd (int) */
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);  // 1MB buffer size
} events SEC(".maps");

SEC("uprobe/ulog")
int do_uprobe_trace(struct pt_regs *ctx)
{
	struct event *e;
	void *cptr = (void *)PT_REGS_PARM1(ctx);
	struct ngx_connection_min conn = {};

	/* Reserve space in the ring buffer */
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		return 0;
	}

	if (bpf_probe_read_user(&conn, sizeof(conn), cptr) != 0) {
		/* failed to read user memory; discard event */
		bpf_ringbuf_discard(e, 0);
		return 0;
	}

	/* Fill event data from the local copy */
	e->pid = bpf_get_current_pid_tgid() >> 32;
	/* copy a small constant message into the ringbuf event (kernel-side copy) */
	bpf_probe_read_user_str(e->msg, sizeof(e->msg), "ulog called");
	e->number = conn.number;
	e->start_time = conn.start_time;
	e->requests = conn.requests;
	e->fd = conn.fd;

	/* Submit event to ring buffer */
	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
