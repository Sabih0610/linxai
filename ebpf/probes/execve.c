/* ebpf/probes/execve.c */

/* Built with -DLINXAI_BASELINE this file is the probe as verified on the lab VM on 8 Dec 2026;
 * ebpf/daemon.py falls back to that build when the current one does not load. Everything
 * added on 11 Dec 2026 is inside the conditionals. */
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

struct execve_event_t {
    u64 monotonic_ns;
    u64 start_ns;
    u32 pid;
    u32 ppid;
    u32 uid;
    char comm[16];
    char filename[128];
};

/* Ring buffer, not perf buffer (SQA 7 Dec 2026, requirement 44): a perf-buffer submit wakes
 * the reader for every event, which cost ~147 us per event in the nested-virtualization lab VM.
 * Events are submitted with BPF_RB_NO_WAKEUP and the sensor drains on a 50 ms timer. A full
 * ring is counted in execve_dropped and reported as kernel loss, never hidden. */
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
BPF_RINGBUF_OUTPUT(execve_events, 64);
BPF_PERCPU_ARRAY(execve_dropped, u64, 1);
static __always_inline void execve_drop(void) {
    int zero = 0;
    u64 *count = execve_dropped.lookup(&zero);
    if (count) (*count)++;
}

int trace_execve(struct pt_regs *ctx) {

    struct execve_event_t event = {};
    event.monotonic_ns = bpf_ktime_get_ns();
    struct task_struct *leader = ((struct task_struct *)bpf_get_current_task())->group_leader;
#ifdef LINXAI_BASELINE
    event.start_ns = leader->start_time;
#else
    event.start_ns = leader->start_boottime;   /* the clock of /proc/<pid>/stat (CS-02) */
#endif
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    event.pid  = bpf_get_current_pid_tgid() >> 32;
    event.ppid = task->real_parent->tgid;
    event.uid  = bpf_get_current_uid_gid() & 0xFFFFFFFF;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    /* x86_64 syscall wrapper: real arguments are in nested syscall registers. */
    struct pt_regs *inner = (struct pt_regs *)PT_REGS_PARM1(ctx);
    u64 filename_ptr = 0;
    bpf_probe_read_kernel(&filename_ptr, sizeof(filename_ptr), &inner->di);
    bpf_probe_read_user_str(&event.filename, sizeof(event.filename), (void *)filename_ptr);

    if (execve_events.ringbuf_output(&event, sizeof(event), BPF_RB_NO_WAKEUP) != 0) execve_drop();
    return 0;
}

#ifndef LINXAI_BASELINE
/* CS-03: execveat(dirfd, pathname, argv, envp, flags) reaches the same exec path (fexecve,
 * AT_EMPTY_PATH). The body is trace_execve with the pathname taken from the second argument. */
int trace_execveat(struct pt_regs *ctx) {

    struct execve_event_t event = {};
    event.monotonic_ns = bpf_ktime_get_ns();
    struct task_struct *leader = ((struct task_struct *)bpf_get_current_task())->group_leader;
    event.start_ns = leader->start_boottime;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    event.pid  = bpf_get_current_pid_tgid() >> 32;
    event.ppid = task->real_parent->tgid;
    event.uid  = bpf_get_current_uid_gid() & 0xFFFFFFFF;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    struct pt_regs *inner = (struct pt_regs *)PT_REGS_PARM1(ctx);
    u64 filename_ptr = 0;
    bpf_probe_read_kernel(&filename_ptr, sizeof(filename_ptr), &inner->si);
    bpf_probe_read_user_str(&event.filename, sizeof(event.filename), (void *)filename_ptr);

    if (execve_events.ringbuf_output(&event, sizeof(event), BPF_RB_NO_WAKEUP) != 0) execve_drop();
    return 0;
}
#endif
