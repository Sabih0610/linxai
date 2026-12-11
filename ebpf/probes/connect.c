/* ebpf/probes/connect.c */

/* Built with -DLINXAI_BASELINE this file is the probe as verified on the lab VM on 8 Dec 2026;
 * ebpf/daemon.py falls back to that build when the current one does not load. Everything
 * added on 11 Dec 2026 is inside the conditionals. */
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <uapi/linux/in.h>
#include <uapi/linux/in6.h>

struct connect_event_t {
    u8 protocol;
    u64 monotonic_ns;
    u64 start_ns;
    u32  pid;
    u32  uid;
    char comm[16];
    u32  dest_ip;
    u16  dest_port;
    u16  family;
    u8   dest_ip6[16];   /* AF_INET6 destination (13 Nov 2026) */
};

/* Ring buffer, not perf buffer (SQA 7 Dec 2026, requirement 44): a perf-buffer submit wakes
 * the reader for every event, which cost ~147 us per event in the nested-virtualization lab VM.
 * Events are submitted with BPF_RB_NO_WAKEUP and the sensor drains on a 50 ms timer. A full
 * ring is counted in connect_dropped and reported as kernel loss, never hidden. */
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
BPF_RINGBUF_OUTPUT(connect_events, 64);
BPF_PERCPU_ARRAY(connect_dropped, u64, 1);
static __always_inline void connect_drop(void) {
    int zero = 0;
    u64 *count = connect_dropped.lookup(&zero);
    if (count) (*count)++;
}

int trace_connect(struct pt_regs *ctx) {

    struct connect_event_t event = {};
    event.monotonic_ns = bpf_ktime_get_ns();
    struct task_struct *leader = ((struct task_struct *)bpf_get_current_task())->group_leader;
#ifdef LINXAI_BASELINE
    event.start_ns = leader->start_time;
#else
    event.start_ns = leader->start_boottime;   /* the clock of /proc/<pid>/stat (CS-02) */
#endif
    event.pid = bpf_get_current_pid_tgid() >> 32;
    event.uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    /* x64 syscall wrapper stores real args in nested pt_regs at ctx->di */
    struct pt_regs *inner = (struct pt_regs *)PT_REGS_PARM1(ctx);

    u64 addr_ptr = 0;
    bpf_probe_read_kernel(&addr_ptr, sizeof(addr_ptr), &inner->si);

    u16 family = 0;
    bpf_probe_read_user(&family, sizeof(family), (void *)addr_ptr);
    event.family = family;

    if (family == AF_INET) {
        struct sockaddr_in sin = {};
        bpf_probe_read_user(&sin, sizeof(sin), (void *)addr_ptr);
        event.dest_ip   = sin.sin_addr.s_addr;
        event.dest_port = __builtin_bswap16(sin.sin_port);
    } else if (family == AF_INET6) {
        struct sockaddr_in6 sin6 = {};
        bpf_probe_read_user(&sin6, sizeof(sin6), (void *)addr_ptr);
        event.dest_port = __builtin_bswap16(sin6.sin6_port);
        __builtin_memcpy(event.dest_ip6, &sin6.sin6_addr, sizeof(event.dest_ip6));
    }

    if (connect_events.ringbuf_output(&event, sizeof(event), BPF_RB_NO_WAKEUP) != 0) connect_drop();
    return 0;
}

/* A second, TCP-specific kernel hook supplies protocol provenance. */
int trace_tcp_connect(struct pt_regs *ctx, struct sock *sk, struct sockaddr *address, int addrlen) {
    struct connect_event_t event = {};
    struct sockaddr_in sin = {};
    if (addrlen < sizeof(sin)) return 0;
    bpf_probe_read_kernel(&sin, sizeof(sin), address);
    if (sin.sin_family != AF_INET) return 0;
    event.protocol = IPPROTO_TCP;
    event.monotonic_ns = bpf_ktime_get_ns();
    struct task_struct *leader = ((struct task_struct *)bpf_get_current_task())->group_leader;
#ifdef LINXAI_BASELINE
    event.start_ns = leader->start_time;
#else
    event.start_ns = leader->start_boottime;   /* the clock of /proc/<pid>/stat (CS-02) */
#endif
    event.pid = bpf_get_current_pid_tgid() >> 32;
    event.uid = bpf_get_current_uid_gid() & 0xffffffff;
    event.family = AF_INET;
    event.dest_ip = sin.sin_addr.s_addr;
    event.dest_port = __builtin_bswap16(sin.sin_port);
    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    if (connect_events.ringbuf_output(&event, sizeof(event), BPF_RB_NO_WAKEUP) != 0) connect_drop();
    return 0;
}

/* IPv6 counterpart: TCP provenance for AF_INET6 connections. A v4-mapped destination is
   handed to tcp_v4_connect by the kernel and also reported by the hook above. */
int trace_tcp_v6_connect(struct pt_regs *ctx, struct sock *sk, struct sockaddr *address, int addrlen) {
    struct connect_event_t event = {};
    struct sockaddr_in6 sin6 = {};
    if (addrlen < sizeof(sin6)) return 0;
    bpf_probe_read_kernel(&sin6, sizeof(sin6), address);
    if (sin6.sin6_family != AF_INET6) return 0;
    event.protocol = IPPROTO_TCP;
    event.monotonic_ns = bpf_ktime_get_ns();
    struct task_struct *leader = ((struct task_struct *)bpf_get_current_task())->group_leader;
#ifdef LINXAI_BASELINE
    event.start_ns = leader->start_time;
#else
    event.start_ns = leader->start_boottime;   /* the clock of /proc/<pid>/stat (CS-02) */
#endif
    event.pid = bpf_get_current_pid_tgid() >> 32;
    event.uid = bpf_get_current_uid_gid() & 0xffffffff;
    event.family = AF_INET6;
    event.dest_port = __builtin_bswap16(sin6.sin6_port);
    __builtin_memcpy(event.dest_ip6, &sin6.sin6_addr, sizeof(event.dest_ip6));
    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    if (connect_events.ringbuf_output(&event, sizeof(event), BPF_RB_NO_WAKEUP) != 0) connect_drop();
    return 0;
}

#ifndef LINXAI_BASELINE
#include <net/sock.h>      /* full struct sock: sk->sk_protocol (BCC 0.29.1, kernel 6.8: incomplete type otherwise) */
/* RB-03 / CS-12: datagram connects (UDP, ping, raw) get protocol provenance too, so user space
 * can tell a UDP connect from the system-call record of a TCP connect. Attached to
 * ip4_datagram_connect / ip6_datagram_connect (and the __ variants) where the kernel has them. */
int trace_dgram_connect(struct pt_regs *ctx, struct sock *sk, struct sockaddr *address, int addrlen) {
    struct connect_event_t event = {};
    struct sockaddr_in sin = {};
    if (addrlen < sizeof(sin)) return 0;
    bpf_probe_read_kernel(&sin, sizeof(sin), address);
    if (sin.sin_family != AF_INET) return 0;
    event.protocol = sk->sk_protocol;
    event.monotonic_ns = bpf_ktime_get_ns();
    struct task_struct *leader = ((struct task_struct *)bpf_get_current_task())->group_leader;
    event.start_ns = leader->start_boottime;
    event.pid = bpf_get_current_pid_tgid() >> 32;
    event.uid = bpf_get_current_uid_gid() & 0xffffffff;
    event.family = AF_INET;
    event.dest_ip = sin.sin_addr.s_addr;
    event.dest_port = __builtin_bswap16(sin.sin_port);
    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    if (connect_events.ringbuf_output(&event, sizeof(event), BPF_RB_NO_WAKEUP) != 0) connect_drop();
    return 0;
}

int trace_dgram_v6_connect(struct pt_regs *ctx, struct sock *sk, struct sockaddr *address, int addrlen) {
    struct connect_event_t event = {};
    struct sockaddr_in6 sin6 = {};
    if (addrlen < sizeof(sin6)) return 0;
    bpf_probe_read_kernel(&sin6, sizeof(sin6), address);
    if (sin6.sin6_family != AF_INET6) return 0;
    event.protocol = sk->sk_protocol;
    event.monotonic_ns = bpf_ktime_get_ns();
    struct task_struct *leader = ((struct task_struct *)bpf_get_current_task())->group_leader;
    event.start_ns = leader->start_boottime;
    event.pid = bpf_get_current_pid_tgid() >> 32;
    event.uid = bpf_get_current_uid_gid() & 0xffffffff;
    event.family = AF_INET6;
    event.dest_port = __builtin_bswap16(sin6.sin6_port);
    __builtin_memcpy(event.dest_ip6, &sin6.sin6_addr, sizeof(event.dest_ip6));
    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    if (connect_events.ringbuf_output(&event, sizeof(event), BPF_RB_NO_WAKEUP) != 0) connect_drop();
    return 0;
}
#endif
