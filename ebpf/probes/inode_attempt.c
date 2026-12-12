/* ebpf/probes/inode_attempt.c - refused and permitted attempts on watched files, by inode identity (12 Dec 2026).
 *
 * Why a kprobe and not an LSM hook. Kernel 6.8 inode_permission() runs the ordinary permission
 * (DAC) check first and calls security_inode_permission() only if it passed, so an unprivileged
 * read of /etc/shadow, which DAC refuses, never reaches ANY LSM hook (lsm_inode.c, file_open and
 * path hooks all miss it; the VM run of 12 Dec showed exactly that). The entry of inode_permission
 * itself is reached before that check, and it is a real out-of-line function (a global `T` in
 * /proc/kallsyms on the lab VM; its static helper do_inode_permission is inlined and absent).
 *
 * The program gets an inode, not a path, so it reports by object identity: the sensor puts the
 * (device, inode) of the few watched files into `watched_inodes` and keeps it current (a file that
 * is replaced by rename has a new inode until the next refresh). A symlink, `cd`, `..`,
 * /proc/self/root, a hard link or a bind mount cannot hide the file from a check on its inode.
 * No string is handled in the kernel.
 *
 * Cost control: filters run cheapest first (mask bits, which are plain registers; then file type;
 * then the map lookup), and a per-CPU window limits the reports (RATE_MAX per RATE_WINDOW_NS), so
 * a process that hammers a watched file cannot flood the ring. Limited events are counted.
 *
 * OBSERVATION ONLY: a kprobe cannot change the result, and nothing here would. The map is filled by
 * the sensor, the only writer. Whole file is inside #ifndef LINXAI_BASELINE; ebpf/daemon.py treats
 * it as optional, attaches inode_permission and, only if that fails, generic_permission.
 */
#ifndef LINXAI_BASELINE
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/version.h>

#define MAY_WRITE_BIT 0x2
#define MAY_READ_BIT 0x4
#define S_IFMT_BITS 0170000
#define S_IFREG_BITS 0100000
#define RATE_WINDOW_NS 100000000ULL
#define RATE_MAX 64

struct inode_key_t {
    u64 ino;
    u32 dev;            /* kernel dev_t: (major << 20) | minor */
    u32 pad;
};

struct inode_event_t {
    u64 monotonic_ns;
    u64 start_ns;
    u32 pid;
    u32 ppid;
    u32 uid;
    u32 id;             /* the watched file's id, as given by the sensor */
    u32 mask;
    u32 pad;
    char comm[16];
};

struct rate_t {
    u64 window_ns;
    u64 count;
};

BPF_HASH(watched_inodes, struct inode_key_t, u32, 64);
BPF_RINGBUF_OUTPUT(attempt_events, 64);
BPF_PERCPU_ARRAY(attempt_dropped, u64, 1);
BPF_PERCPU_ARRAY(attempt_limited, u64, 1);
BPF_PERCPU_ARRAY(attempt_rate, struct rate_t, 1);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
int trace_inode_attempt(struct pt_regs *ctx, void *idmap, struct inode *inode, int mask) {
#else
int trace_inode_attempt(struct pt_regs *ctx, struct inode *inode, int mask) {
#endif
    if (!(mask & (MAY_READ_BIT | MAY_WRITE_BIT))) return 0;        /* path walks are MAY_EXEC only */
    umode_t mode = inode->i_mode;
    if ((mode & S_IFMT_BITS) != S_IFREG_BITS) return 0;
    struct inode_key_t key = {};
    key.ino = inode->i_ino;
    key.dev = inode->i_sb->s_dev;
    u32 *id = watched_inodes.lookup(&key);
    if (!id) return 0;

    int zero = 0;
    u64 now = bpf_ktime_get_ns();
    struct rate_t *rate = attempt_rate.lookup(&zero);
    if (rate) {
        if (now - rate->window_ns > RATE_WINDOW_NS) {
            rate->window_ns = now;
            rate->count = 0;
        }
        if (rate->count >= RATE_MAX) {
            u64 *limited = attempt_limited.lookup(&zero);
            if (limited) (*limited)++;
            return 0;
        }
        rate->count++;
    }

    struct inode_event_t event = {};
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *leader = task->group_leader;
    event.monotonic_ns = now;
    event.start_ns = leader->start_boottime;
    event.pid = bpf_get_current_pid_tgid() >> 32;
    event.ppid = task->real_parent->tgid;
    event.uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    event.id = *id;
    event.mask = mask & (MAY_READ_BIT | MAY_WRITE_BIT);
    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    if (attempt_events.ringbuf_output(&event, sizeof(event), BPF_RB_NO_WAKEUP) != 0) {
        u64 *count = attempt_dropped.lookup(&zero);
        if (count) (*count)++;
    }
    return 0;
}
#endif
