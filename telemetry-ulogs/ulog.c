#include <signal.h>
#include <stdio.h>
#include <time.h>
#include <stdint.h>
#include <sys/resource.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <unistd.h>
#include <stdlib.h>
#include "ulog.skel.h"
#include <inttypes.h>
#include "ngx_minimal.h"

#define warn(...) fprintf(stderr, __VA_ARGS__)

static int libbpf_print_fn(enum libbpf_print_level level, const char *format,
						   va_list args)
{
	return vfprintf(stderr, format, args);
}

static volatile bool exiting = false;

static void sig_handler(int sig)
{
	exiting = true;
}

static FILE *logf = NULL;

// helpers to get formatted timestamp
static void get_timestamp(char *buf, size_t size, int for_filename)
{
	time_t now = time(NULL);
	struct tm *tm_info = localtime(&now);
	if (for_filename)
		strftime(buf, size, "%Y%m%d_%H%M%S", tm_info);
	else
		strftime(buf, size, "%Y-%m-%d %H:%M:%S", tm_info);
}

// Ring buffer callback function
static int handle_event(void *ctx, void *data, size_t data_sz)
{
    struct req_state_t *e = data;

	printf(
		"\n"
		"----------------------------------------\n"
		" PID           : %d\n"
		" ReqID         : %llu\n"
		" Method        : %s\n"
		" URI           : %s\n"
		" Host          : %s\n"
		" Args 		: %s\n"
		"----------------------------------------\n"
		" Conn Start    : %llu ms\n"
		" Request Start : %llu ms\n"
		" Headers Read  : %llu ms\n"
		" Handler Time  : %llu ms\n"
		" Request End   : %llu ms\n"
		" Conn End      : %llu ms\n"
		"----------------------------------------\n"
		" Total Latency : %llu ms\n"
		" Status        : %d\n"
		" Bytes Sent    : %llu\n"
		"----------------------------------------\n\n",
		e->pid, e->req_id, e->method, e->uri, e->host, e->args,
		e->ts_conn_start, e->ts_headers, e->ts_handler,
		e->ts_start, e->ts_end, e->ts_conn_end,
		(e->ts_conn_end - e->ts_conn_start), e->status, e->bytes_sent
	);

	if (logf)
	{
		char tsbuf[64];
		get_timestamp(tsbuf, sizeof(tsbuf), 0); // human-readable timestamp

		// Write a single CSV line
		// Format: timestamp,pid,req_id,method,uri,arg,host,status,bytes_sent,conn_start,req_start,header_read,handler_time,req_end,conn_end,total_latency
		fprintf(logf,
				"%s,%u,%llu,%s,%s,%s,%s,%u,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu\n",
				tsbuf,
				e->pid,
				e->req_id,
				e->method,
				e->uri,
				e->args,
				e->host,
				e->status,
				e->bytes_sent,
				e->ts_conn_start,
				e->ts_start,
				e->ts_headers,
				e->ts_handler,
				e->ts_end,
				e->ts_conn_end,
				(e->ts_conn_end - e->ts_conn_start)
			);

		fflush(logf); // flush to disk each event (safe but slightly slower)
	}
	
	return 0;
}

int main(int argc, char **argv)
{
	struct ulog_bpf *skel = NULL;
	struct ring_buffer *rb = NULL;
	int err = 0;
	const char *target_path = "/usr/local/nginx-debug/sbin/nginx";
	// const char *target_path = "/usr/local/nginx-prod/sbin/nginx";
	const char *target_symbol = "ulog_func";
	pid_t pid = -1;


	char filename[256], tsbuf[64];
	get_timestamp(tsbuf, sizeof(tsbuf), 1); // for filename version
	snprintf(filename, sizeof(filename), "./log-files/ulog_collector_%s.csv", tsbuf);

	// Open log file for appending
	logf = fopen(filename, "a");
	if (!logf)
	{
		perror("Failed to open log file");
		return 1;
	}

	// Write CSV header
	fprintf(logf, "timestamp,pid,req_id,method,uri,arg,host,status,bytes_sent,conn_start,req_start,header_read,handler_time,req_end,conn_end,total_latency\n");
	fflush(logf);

	printf("Logging to: %s\n", filename);

	/* Set up libbpf errors and debug info callback */
	libbpf_set_print(libbpf_print_fn);

	/* Cleaner handling of Ctrl-C */
	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);

	if (argc == 2)
	{
		pid = atoi(argv[1]);
		printf("Attached pid : %d\n", pid);
	}

	/* Open BPF application (skeleton) */
	skel = ulog_bpf__open();
	if (!skel)
	{
		fprintf(stderr, "Failed to open BPF skeleton\n");
		return 1;
	}

	/* Load & verify BPF programs */
	err = ulog_bpf__load(skel);
	if (err)
	{
		fprintf(stderr, "Failed to load and verify BPF skeleton: %d\n", err);
		goto cleanup;
	}

	/* Explicit attach */
	LIBBPF_OPTS(bpf_uprobe_opts, attach_opts, .func_name = target_symbol,
				.retprobe = false);

	struct bpf_link *link  = bpf_program__attach_uprobe_opts(
		skel->progs.do_uprobe_trace, pid, target_path, 0, &attach_opts);
	if (!link)
	{
		fprintf(stderr, "Failed to attach uprobe to %s:%s\n", target_path, target_symbol);
		err = -1;
		goto cleanup;
	}

	printf("Attached uprobe to %s:%s\n", target_path, target_symbol);
	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
	if (!rb)
	{
		err = -1;
		fprintf(stderr, "Failed to create ring buffer\n");
		goto cleanup;
	}

	printf("Listening for events...\n");

	while (!exiting)
	{
		err = ring_buffer__poll(rb, 100 /* timeout, ms */);
		/* Ctrl-C will cause -EINTR */
		if (err == -EINTR)
			break;
		if (err < 0)
		{
			fprintf(stderr, "Error polling ring buffer: %d\n", err);
			break;
		}
		/* if err == 0, timeout occurred */
	}

cleanup:
	if (link)
		bpf_link__destroy(link);
	ulog_bpf__destroy(skel);
	ring_buffer__free(rb);

	if (logf)
	{
		fclose(logf);
		printf("Log file closed: %s\n", filename);
	}

	return err < 0 ? -err : 0;
}
