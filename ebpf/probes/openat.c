/* ebpf/probes/openat.c */

/* Built with -DLINXAI_BASELINE this file is the probe as verified on the lab VM on 8 Dec 2026;
 * ebpf/daemon.py falls back to that build when the current one does not load. Everything
 * added on 11 Dec 2026 is inside the conditionals. */
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

struct openat_event_t {
    u64 monotonic_ns;
    u64 start_ns;
    u32  pid;
    u32  uid;
    char comm[16];
    char filename[128];
    int  flags;
#ifndef LINXAI_BASELINE
    int  dfd;       /* directory descriptor of openat/openat2; -100 (AT_FDCWD) for open. Fills the struct padding. */
#endif
};

#define FILENAME_LEN 128
#define MAX_MATCH_LEN 16

/* Ring buffer, not perf buffer (SQA 7 Dec 2026, requirement 44): a perf-buffer submit wakes
 * the reader for every event, which cost ~147 us per event in the nested-virtualization lab VM.
 * Events are submitted with BPF_RB_NO_WAKEUP and the sensor drains on a 50 ms timer. A full
 * ring is counted in openat_dropped and reported as kernel loss, never hidden. */
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
BPF_RINGBUF_OUTPUT(openat_events, 256);
BPF_PERCPU_ARRAY(openat_dropped, u64, 1);
static __always_inline void openat_drop(void) {
    int zero = 0;
    u64 *count = openat_dropped.lookup(&zero);
    if (count) (*count)++;
}

static __always_inline int starts_with_bytes(char *path, char *prefix, int prefix_len) {
#pragma unroll
    for (int i = 0; i < MAX_MATCH_LEN; i++) {
        if (i >= prefix_len) {
            return 1;
        }
        if (path[i] != prefix[i]) {
            return 0;
        }
    }
    return 1;
}

static __always_inline int starts_with_at(char *path, int offset, char *needle, int needle_len) {
#pragma unroll
    for (int i = 0; i < MAX_MATCH_LEN; i++) {
        if (i >= needle_len) {
            return 1;
        }
        if (offset + i >= FILENAME_LEN) {
            return 0;
        }
        if (path[offset + i] != needle[i]) {
            return 0;
        }
    }
    return 1;
}

static __always_inline int contains_bytes(char *path, char *needle, int needle_len) {
#pragma unroll
    for (int i = 0; i < FILENAME_LEN; i++) {
        if (path[i] == '\0') {
            return 0;
        }
        if (starts_with_at(path, i, needle, needle_len)) {
            return 1;
        }
    }
    return 0;
}

static __always_inline int is_sensitive_path(char *path) {
    char shadow[] = "/etc/shadow";
    char sudoers[] = "/etc/sudoers";
    char proc_keys[] = "/proc/keys";
    char id_rsa[] = "id_rsa";
    char authorized_keys[] = "authorized_keys";

    if (starts_with_bytes(path, shadow, 11)) {
        return 1;
    }
    if (starts_with_bytes(path, sudoers, 12)) {
        return 1;
    }
    if (starts_with_bytes(path, proc_keys, 10)) {
        return 1;
    }
    if (contains_bytes(path, id_rsa, 6)) {
        return 1;
    }
    if (contains_bytes(path, authorized_keys, 15)) {
        return 1;
    }
    return 0;
}

static __always_inline int should_skip_path(char *path) {
    char proc[] = "/proc";
    char sys[] = "/sys";
    char usr_lib[] = "/usr/lib";
    char usr_share[] = "/usr/share";
    char lib[] = "/lib";
    char snap[] = "/snap";
    char cache[] = "/.cache/";
    char locale[] = "/locale";

    if (starts_with_bytes(path, proc, 5)) {
#ifndef LINXAI_BASELINE
        /* CS-01: /proc/<pid>/root/... and /proc/<pid>/cwd/... name ordinary files; user space
         * resolves them. Everything else under /proc stays out, as before. */
        char via_root[] = "/root/";
        char via_cwd[] = "/cwd/";
        if (contains_bytes(path, via_root, 6) || contains_bytes(path, via_cwd, 5)) {
            return 0;
        }
#endif
        return 1;
    }
    if (starts_with_bytes(path, sys, 4)) {
        return 1;
    }
    if (starts_with_bytes(path, usr_lib, 8)) {
        return 1;
    }
    if (starts_with_bytes(path, usr_share, 10)) {
        return 1;
    }
    if (starts_with_bytes(path, lib, 4)) {
        return 1;
    }
    if (starts_with_bytes(path, snap, 5)) {
        return 1;
    }
    if (contains_bytes(path, cache, 8)) {
        return 1;
    }
    if (contains_bytes(path, locale, 7)) {
        return 1;
    }
    return 0;
}

#ifdef LINXAI_BASELINE
TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    struct openat_event_t event = {};
    event.monotonic_ns = bpf_ktime_get_ns();
    struct task_struct *leader = ((struct task_struct *)bpf_get_current_task())->group_leader;
    event.start_ns = leader->start_time;

    event.pid   = bpf_get_current_pid_tgid() >> 32;
    event.uid   = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    event.flags = args->flags;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    bpf_probe_read_user_str(&event.filename, sizeof(event.filename), args->filename);

    if (is_sensitive_path(event.filename)) {
        if (openat_events.ringbuf_output(&event, sizeof(event), BPF_RB_NO_WAKEUP) != 0) openat_drop();
        return 0;
    }

    if (should_skip_path(event.filename)) {
        return 0;
    }

    if (openat_events.ringbuf_output(&event, sizeof(event), BPF_RB_NO_WAKEUP) != 0) openat_drop();
    return 0;
}
#else
/* One body for the three ways to open by name (CS-03): openat, the older open, and openat2. */
static __always_inline int open_emit(const char *filename, int flags, int dfd) {
    struct openat_event_t event = {};
    event.monotonic_ns = bpf_ktime_get_ns();
    struct task_struct *leader = ((struct task_struct *)bpf_get_current_task())->group_leader;
    event.start_ns = leader->start_boottime;   /* the clock of /proc/<pid>/stat (CS-02) */

    event.pid   = bpf_get_current_pid_tgid() >> 32;
    event.uid   = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    event.flags = flags;
    event.dfd   = dfd;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    bpf_probe_read_user_str(&event.filename, sizeof(event.filename), filename);

    if (is_sensitive_path(event.filename)) {
        if (openat_events.ringbuf_output(&event, sizeof(event), BPF_RB_NO_WAKEUP) != 0) openat_drop();
        return 0;
    }

    if (should_skip_path(event.filename)) {
        return 0;
    }

    if (openat_events.ringbuf_output(&event, sizeof(event), BPF_RB_NO_WAKEUP) != 0) openat_drop();
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    return open_emit(args->filename, args->flags, args->dfd);
}

TRACEPOINT_PROBE(syscalls, sys_enter_open) {
    return open_emit(args->filename, args->flags, -100);
}

TRACEPOINT_PROBE(syscalls, sys_enter_openat2) {
    u64 how_flags = 0;                       /* struct open_how begins with u64 flags */
    bpf_probe_read_user(&how_flags, sizeof(how_flags), args->how);
    return open_emit(args->filename, (int)how_flags, args->dfd);
}
#endif
