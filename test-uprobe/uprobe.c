// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
#include <signal.h>
#include <stdio.h>
#include <time.h>
#include <stdint.h>
#include <sys/resource.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <unistd.h>
#include <stdlib.h>
#include "uprobe.skel.h"
#include <inttypes.h>

#define warn(...) fprintf(stderr, __VA_ARGS__)

static volatile bool exiting = false;
static void sig_handler(int sig) { exiting = true; }

/* Event structure must match struct req_info in BPF code */
struct req_info {
    uint64_t start_ts;
    uint64_t end_ts;
    uint64_t duration_ns;
    uint32_t pid;
    uint32_t status;
    char uri[128];
};

/* Ring buffer handler */
static int handle_event(void *ctx, void *data, size_t data_sz)
{
    struct req_info *e = data;
    double dur_ms = (double)e->duration_ns / 1e6;
    printf("PID: %u | Status: %u | Duration: %.3f ms | URI: %s\n",
           e->pid, e->status, dur_ms, e->uri);
    return 0;
}

int main(int argc, char **argv)
{
    struct uprobe_bpf *skel;
    struct ring_buffer *rb = NULL;
    struct bpf_link *link_entry = NULL, *link_exit = NULL;
    int err;
    pid_t pid = -1;

    const char *target_path = "/usr/local/nginx-debug/sbin/nginx";

    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    if (argc == 2)
        pid = atoi(argv[1]);

    // --- Open and load skeleton ---
    skel = uprobe_bpf__open();
    if (!skel) {
        warn("Failed to open BPF skeleton\n");
        return 1;
    }

    err = uprobe_bpf__load(skel);
    if (err) {
        warn("Failed to load BPF skeleton: %d\n", err);
        goto cleanup;
    }

    // --- Attach entry probe ---
    LIBBPF_OPTS(bpf_uprobe_opts, entry_opts, .func_name = "ngx_http_init_connection", .retprobe = false);
    link_entry = bpf_program__attach_uprobe_opts(skel->progs.handle_http_entry, pid, target_path, 0, &entry_opts);
    if (!link_entry) {
        warn("Failed to attach entry probe\n");
        goto cleanup;
    }

    // --- Attach exit probe ---
    LIBBPF_OPTS(bpf_uprobe_opts, exit_opts, .func_name = "ngx_http_finalize_request", .retprobe = false);
    link_exit = bpf_program__attach_uprobe_opts(skel->progs.handle_http_exit, pid, target_path, 0, &exit_opts);
    if (!link_exit) {
        warn("Failed to attach exit probe\n");
        goto cleanup;
    }

    printf("Attached probes to %s\n", target_path);

    // --- Create ring buffer ---
    rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
    if (!rb) {
        warn("Failed to create ring buffer\n");
        goto cleanup;
    }

    printf("Listening for HTTP events...\n");
    while (!exiting) {
        err = ring_buffer__poll(rb, 100);
        if (err == -EINTR)
            break;
    }

cleanup:
    if (link_entry) bpf_link__destroy(link_entry);
    if (link_exit) bpf_link__destroy(link_exit);
    ring_buffer__free(rb);
    uprobe_bpf__destroy(skel);
    return 0;
}
