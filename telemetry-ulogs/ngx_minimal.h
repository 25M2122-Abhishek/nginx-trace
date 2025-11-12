#ifndef NGX_MINIMAL_H
#define NGX_MINIMAL_H

struct req_state_t {
    __u64 req_id;         // unique request ID
    __u64 ts_conn_start; // connection start time
    __u32 pid;            // worker process ID
    __u64 ts_start;       // request start
    __u64 ts_headers;    // request headers read
    __u64 ts_uri;         // timestamp when URI parsed
    __u64 ts_handler;     // request handler time
    __u64 ts_end;         // finalized
    __u64 ts_conn_end;     // connection end time
    __u32 status;         // status code
    __u64 bytes_sent;     // bytes in response body
    char uri[64];         // truncated URI
    char method[16];       // HTTP method
    char host[128];         // Host 
    char args[64];         // truncated Args
    __u8 is_connection_closed; 
};

#endif /* NGX_MINIMAL_H */






























// struct req_state_t {
//     __u64 req_id;         // unique request ID
//     __u32 pid;            // worker process ID
//     __u32 ngx_http_init_connection;
//     __u32 ngx_http_wait_request_handler;
//     __u32 ngx_http_create_request;
//     __u32 ngx_http_alloc_request;
//     __u32 ngx_http_process_request_line;
//     __u32 ngx_http_process_request_uri;
//     __u32 ngx_http_process_request_header;
//     __u32 ngx_http_read_request_header;
//     __u32 ngx_http_process_request;
//     __u32 ngx_http_validate_host;
//     __u32 ngx_http_request_handler;
//     __u32 ngx_http_finalize_request;
//     __u32 ngx_http_terminate_request;
//     __u32 ngx_http_terminate_handler;
//     __u32 ngx_http_finalize_connection;
//     __u32 ngx_http_close_request;
//     __u32 ngx_http_close_connection;
// };
