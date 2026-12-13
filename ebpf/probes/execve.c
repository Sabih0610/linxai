/* ebpf/probes/execve.c */

/* Built with -DLINXAI_BASELINE this file is the probe as verified on the lab VM on 8 Dec 2026;
 * ebpf/daemon.py falls back to that build when the current one does not load. Everything
 * added on 11 Dec 2026 is inside the conditionals. */
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

#ifdef LINXAI_BASELINE
struct execve_event_t {
    u64 monotonic_ns;
    u64 start_ns;
    u32 pid;
    u32 ppid;
    u32 uid;
    char comm[16];
    char filename[128];
};
#else
/* 13 Dec 2026: the first ARGS_MAX arguments, ARG_LEN bytes each, are copied beside the file name. Both
 * sizes are constants and the copy below is unrolled, so there is no loop for the verifier to bound.
 * An argument that filled its slot was cut (bit i of argflags). The text is raw here, in a root-only
 * ring: ebpf/daemon.py masks it before it is stored, logged or sent anywhere. */
#define ARGS_MAX 6
/* 14 Dec 2026: ARG_LEN was 96, which cut `sh -c '<one-liner>'` before its pipe; 256 equals security.cmdline.MAX_ARG.
 * Only this constant (and ebpf/daemon.py ARG_BYTES) changed: same unrolled copy, same constant sizes, same per-CPU
 * map record (about 1.7 KB, not on the BPF stack). */
#define ARG_LEN 256
struct execve_event_t {
    u64 monotonic_ns;
    u64 start_ns;
    u32 pid;
    u32 ppid;
    u32 uid;
    char comm[16];
    char filename[128];
    u32 argc;                       /* arguments read, 0..ARGS_MAX */
    u32 argflags;                   /* bit i: argument i was cut; bit 31: more arguments than ARGS_MAX */
    u8 args[ARGS_MAX * ARG_LEN];    /* ARGS_MAX slots of ARG_LEN bytes, each NUL terminated */
};
#endif

/* Ring buffer, not perf buffer (SQA 7 Dec 2026, requirement 44): a perf-buffer submit wakes
 * the reader for every event, which cost ~147 us per event in the nested-virtualization lab VM.
 * Events are submitted with BPF_RB_NO_WAKEUP and the sensor drains on a 50 ms timer. A full
 * ring is counted in execve_dropped and reported as kernel loss, never hidden. */
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#ifdef LINXAI_BASELINE
BPF_RINGBUF_OUTPUT(execve_events, 64);
#else
BPF_RINGBUF_OUTPUT(execve_events, 256);   /* pages; was 128 for ~0.9 KB records, doubled for ~1.7 KB ones */
/* One scratch record per CPU: the record is larger than the 512-byte BPF stack. execve_args_on[0] is
 * set by the loader when the owner allows command-line capture; while it is 0 no argument is read. */
BPF_PERCPU_ARRAY(execve_scratch, struct execve_event_t, 1);
BPF_ARRAY(execve_args_on, u32, 1);
#endif
BPF_PERCPU_ARRAY(execve_dropped, u64, 1);
static __always_inline void execve_drop(void) {
    int zero = 0;
    u64 *count = execve_dropped.lookup(&zero);
    if (count) (*count)++;
}

#ifdef LINXAI_BASELINE
#else
/* Copies the arguments of the exec call being made. argv is the user-space pointer to the argument
 * vector. Six unrolled steps, each two helper calls; a failed read (page not resident) just ends the copy. */
static __always_inline void collect_args(struct execve_event_t *e, u64 argv_ptr) {
    int zero = 0;
    u32 count = 0, cut = 0;
    const char *const *argv = (const char *const *)argv_ptr;
    const char *arg = 0;
    u32 *on = execve_args_on.lookup(&zero);
    e->argc = 0;
    e->argflags = 0;
    if (!on || *on == 0 || argv == 0) return;
#define LINXAI_ARG(i) \
    if (bpf_probe_read_user(&arg, sizeof(arg), &argv[i]) != 0 || arg == 0) goto done; \
    if (bpf_probe_read_user_str(&e->args[(i) * ARG_LEN], ARG_LEN, arg) >= ARG_LEN) cut |= (1u << (i)); \
    count = (i) + 1;
    LINXAI_ARG(0)
    LINXAI_ARG(1)
    LINXAI_ARG(2)
    LINXAI_ARG(3)
    LINXAI_ARG(4)
    LINXAI_ARG(5)
    if (bpf_probe_read_user(&arg, sizeof(arg), &argv[ARGS_MAX]) == 0 && arg != 0) cut |= 0x80000000u;
done:
    e->argc = count;
    e->argflags = cut;
}
#endif
#ifdef LINXAI_BASELINE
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
#else
int trace_execve(struct pt_regs *ctx) {
    int zero = 0;
    struct execve_event_t *event = execve_scratch.lookup(&zero);
    if (!event) return 0;
    event->monotonic_ns = bpf_ktime_get_ns();
    struct task_struct *leader = ((struct task_struct *)bpf_get_current_task())->group_leader;
    event->start_ns = leader->start_boottime;   /* the clock of /proc/<pid>/stat (CS-02) */
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    event->pid  = bpf_get_current_pid_tgid() >> 32;
    event->ppid = task->real_parent->tgid;
    event->uid  = bpf_get_current_uid_gid() & 0xFFFFFFFF;

    bpf_get_current_comm(&event->comm, sizeof(event->comm));
    /* x86_64 syscall wrapper: real arguments are in nested syscall registers. */
    struct pt_regs *inner = (struct pt_regs *)PT_REGS_PARM1(ctx);
    u64 filename_ptr = 0, argv_ptr = 0;
    bpf_probe_read_kernel(&filename_ptr, sizeof(filename_ptr), &inner->di);
    bpf_probe_read_kernel(&argv_ptr, sizeof(argv_ptr), &inner->si);
    bpf_probe_read_user_str(&event->filename, sizeof(event->filename), (void *)filename_ptr);
    collect_args(event, argv_ptr);

    if (execve_events.ringbuf_output(event, sizeof(*event), BPF_RB_NO_WAKEUP) != 0) execve_drop();
    return 0;
}
#endif

#ifndef LINXAI_BASELINE
/* CS-03: execveat(dirfd, pathname, argv, envp, flags) reaches the same exec path (fexecve,
 * AT_EMPTY_PATH). The body is trace_execve with the pathname taken from the second argument. */
int trace_execveat(struct pt_regs *ctx) {
    int zero = 0;
    struct execve_event_t *event = execve_scratch.lookup(&zero);
    if (!event) return 0;
    event->monotonic_ns = bpf_ktime_get_ns();
    struct task_struct *leader = ((struct task_struct *)bpf_get_current_task())->group_leader;
    event->start_ns = leader->start_boottime;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    event->pid  = bpf_get_current_pid_tgid() >> 32;
    event->ppid = task->real_parent->tgid;
    event->uid  = bpf_get_current_uid_gid() & 0xFFFFFFFF;

    bpf_get_current_comm(&event->comm, sizeof(event->comm));
    struct pt_regs *inner = (struct pt_regs *)PT_REGS_PARM1(ctx);
    u64 filename_ptr = 0, argv_ptr = 0;
    bpf_probe_read_kernel(&filename_ptr, sizeof(filename_ptr), &inner->si);
    bpf_probe_read_kernel(&argv_ptr, sizeof(argv_ptr), &inner->dx);      /* execveat(dirfd, path, argv, envp, flags) */
    bpf_probe_read_user_str(&event->filename, sizeof(event->filename), (void *)filename_ptr);
    collect_args(event, argv_ptr);

    if (execve_events.ringbuf_output(event, sizeof(*event), BPF_RB_NO_WAKEUP) != 0) execve_drop();
    return 0;
}
#endif
