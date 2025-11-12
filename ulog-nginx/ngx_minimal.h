/* Minimal nginx connection subset for BPF reads
 * Keep it minimal and only include fields we actually need for telemetry.
 * Types use fixed-width kernel-style types to match BPF verifier expectations.
 */
#ifndef NGX_MINIMAL_H
#define NGX_MINIMAL_H

struct ngx_connection_min {
    __u8  pad0[24];      /* skip to fd */
    __u32 fd;            /* offset 24 */
    __u8  pad1[164];     /* skip to number (offset 192) */
    __u64 number;        /* offset 192 */
    __u64 start_time;    /* offset 200 */
    __u64 requests;      /* offset 208 */
};

#endif /* NGX_MINIMAL_H */


