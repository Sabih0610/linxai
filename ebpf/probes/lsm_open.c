/* ebpf/probes/lsm_open.c - kernel-resolved OPEN observation through a BPF LSM hook (12 Dec 2026).
 *
 *   file_open   the file that was opened (bpf_d_path of file->f_path), reported only when it is a
 *               watched file or a persistence location; the filter runs in the kernel so the event
 *               volume stays low. User space (security/events.py) still judges the full path.
 *
 * Own program, apart from lsm.c (exec): a verifier rejection of one must not cost the other. The
 * first version, with byte-wise name compares in thirty chained unrolled loops, was rejected on the
 * lab kernel (E2BIG, "program too large (1036 insns)": the verifier's complexity limit, not the size).
 * Names are now matched by hash (see below), so this program has no loops over data and one
 * straight-line hash per name.
 *
 * What passes the filter (the names are in the sensor's WATCH_NAMES, loaded into `watched_names`):
 *   any open of  shadow, gshadow, sudoers, or a file inside a directory named sudoers.d
 *   a WRITE open of a persistence file (authorized_keys, shell start-up files, ld.so.preload,
 *   rc.local, environment) or of a file inside cron*, init.d, profile.d, update-motd.d, autostart,
 *   systemd/system, systemd/user.
 * Attempts refused by permission never reach file_open (may_open fails first); lsm_inode.c sees those.
 *
 * OBSERVATION ONLY: returns the previous decision (0) and never denies. Whole file is inside
 * #ifndef LINXAI_BASELINE; ebpf/daemon.py treats it as optional.
 */
#ifndef LINXAI_BASELINE
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/path.h>

#define KIND_OPEN 2
#define PATH_BYTES 256
#define FMODE_WRITE_BIT 0x2

struct lsm_event_t {
    u64 monotonic_ns;
    u64 start_ns;
    u64 size;
    u32 pid;
    u32 ppid;
    u32 uid;
    u32 kind;
    u32 flags;
    u32 path_len;
    char comm[16];
    char path[PATH_BYTES];
};

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
BPF_RINGBUF_OUTPUT(open_events, 128);
BPF_PERCPU_ARRAY(open_dropped, u64, 1);
BPF_PERCPU_ARRAY(open_scratch, struct lsm_event_t, 1);
BPF_PERCPU_ARRAY(open_failed, u64, 1);

/* A name is judged by one 64-bit FNV-1a hash of its first 24 bytes (23 characters and the NUL,
 * zero padded: the buffers start zeroed and the copy stops at the NUL), looked up in a hash map
 * that the sensor fills from its own list (ebpf/daemon.py WATCH_NAMES). That is 24 straight-line
 * multiply steps per name, no loop, no branch, no byte compares: the first version compared names
 * byte by byte in about thirty unrolled loops chained by `||` and the verifier gave up (E2BIG). */
#define NAME_BYTES 24
#define F_ANY   1       /* basename: any open of it is watched (shadow, gshadow, sudoers) */
#define F_WRITE 2       /* basename: a write open of it is watched (shell start-up files, authorized_keys, ...) */
#define F_DIR   4       /* parent directory name: any open of a file inside it (sudoers.d) */
#define F_DIRW  8       /* parent directory name: a write open of a file inside it (cron.d, autostart, ...) */
#define F_UNIT  32      /* parent directory name that counts only under a grandparent with F_GRAND (system, user) */
#define F_GRAND 64      /* grandparent name (systemd) */

BPF_HASH(watched_names, u64, u32, 128);

static __always_inline u64 name_hash(const char *name) {
    u64 h = 14695981039346656037ULL;
#pragma unroll
    for (int i = 0; i < NAME_BYTES; i++) {
        h = (h ^ (u8)name[i]) * 1099511628211ULL;
    }
    return h;
}

static __always_inline u32 name_flags(const char *name) {
    u64 h = name_hash(name);
    u32 *flags = watched_names.lookup(&h);
    return flags ? *flags : 0;
}

LSM_PROBE(file_open, struct file *file, int ret) {
    if (ret) return ret;
    char name[NAME_BYTES] = {};
    char parent[NAME_BYTES] = {};
    struct dentry *dentry = file->f_path.dentry;
    struct dentry *up = dentry->d_parent;
    bpf_probe_read_kernel_str(&name, sizeof(name), dentry->d_name.name);
    bpf_probe_read_kernel_str(&parent, sizeof(parent), up->d_name.name);
    u32 nf = name_flags(name);
    u32 pf = name_flags(parent);
    int writing = (file->f_mode & FMODE_WRITE_BIT) != 0;
    int watched = ((nf & F_ANY) != 0) | ((pf & F_DIR) != 0);
    if (writing) {
        watched |= ((nf & F_WRITE) != 0) | ((pf & F_DIRW) != 0);
        if (!watched && (pf & F_UNIT)) {
            char grand[NAME_BYTES] = {};
            bpf_probe_read_kernel_str(&grand, sizeof(grand), up->d_parent->d_name.name);
            watched = (name_flags(grand) & F_GRAND) != 0;
        }
    }
    if (!watched) return 0;

    int zero = 0;
    struct lsm_event_t *event = open_scratch.lookup(&zero);
    if (!event) return 0;
    struct task_struct *task = bpf_get_current_task_btf();
    event->monotonic_ns = bpf_ktime_get_ns();
    event->start_ns = task->group_leader->start_boottime;
    event->size = 0;
    event->pid = task->tgid;
    event->ppid = task->real_parent->tgid;
    event->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    event->kind = KIND_OPEN;
    event->flags = file->f_flags;
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
    long len = bpf_d_path(&file->f_path, event->path, PATH_BYTES);
    if (len <= 0 || len > PATH_BYTES) {
        u64 *failed = open_failed.lookup(&zero);            /* the kprobe record stays the evidence */
        if (failed) (*failed)++;
        return 0;
    }
    event->path_len = (u32)len;
    if (open_events.ringbuf_output(event, sizeof(*event), BPF_RB_NO_WAKEUP) != 0) {
        u64 *dropped = open_dropped.lookup(&zero);
        if (dropped) (*dropped)++;
    }
    return 0;
}
#endif
