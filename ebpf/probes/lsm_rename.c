/* ebpf/probes/lsm_rename.c - kernel-resolved observation of renames into watched places (12 Dec 2026).
 *
 * Write-then-rename defeats a rule on opens: `echo evil > /tmp/x; mv /tmp/x ~/.bashrc` opens
 * /tmp/x, never ~/.bashrc. path_rename reports the destination directory the kernel resolved and
 * the new name. It is reported to user space as a WRITE of that path (the file now at a
 * persistence location arrived by rename), marked via="rename".
 *
 * (Names are matched by hash, no byte loops: the first version was rejected by the verifier as too complex.)
 * Kept in its own program, apart from lsm.c: BCC attaches every LSM function of a program when
 * it loads, so a kernel without this hook must cost only this probe, not exec/open observation.
 * inode_symlink / path_symlink are deliberately NOT hooked: a symlink changes nothing until it
 * is opened, and the opened object is then reported by lsm.c's file_open with its real path.
 *
 * OBSERVATION ONLY: returns the previous decision (0) and never denies. Whole file is inside
 * #ifndef LINXAI_BASELINE; ebpf/daemon.py treats it as optional.
 */
#ifndef LINXAI_BASELINE
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/path.h>

#define PATH_BYTES 256
#define LEAF_BYTES 128

struct rename_event_t {
    u64 monotonic_ns;
    u64 start_ns;
    u32 pid;
    u32 ppid;
    u32 uid;
    u32 path_len;
    char comm[16];
    char dir[PATH_BYTES];      /* directory the file now lives in, from bpf_d_path */
    char leaf[LEAF_BYTES];     /* its new name */
};

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
BPF_RINGBUF_OUTPUT(rename_events, 64);
BPF_PERCPU_ARRAY(rename_dropped, u64, 1);
BPF_PERCPU_ARRAY(rename_scratch, struct rename_event_t, 1);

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

LSM_PROBE(path_rename, const struct path *old_dir, struct dentry *old_dentry,
          const struct path *new_dir, struct dentry *new_dentry, unsigned int flags, int ret) {
    if (ret) return ret;
    char name[NAME_BYTES] = {};
    char parent[NAME_BYTES] = {};
    struct dentry *dir = new_dentry->d_parent;
    bpf_probe_read_kernel_str(&name, sizeof(name), new_dentry->d_name.name);
    bpf_probe_read_kernel_str(&parent, sizeof(parent), dir->d_name.name);
    u32 nf = name_flags(name);
    u32 pf = name_flags(parent);
    int watched = ((nf & (F_ANY | F_WRITE)) != 0) | ((pf & (F_DIR | F_DIRW)) != 0);   /* a rename is a write */
    if (!watched && (pf & F_UNIT)) {
        char grand[NAME_BYTES] = {};
        bpf_probe_read_kernel_str(&grand, sizeof(grand), dir->d_parent->d_name.name);
        watched = (name_flags(grand) & F_GRAND) != 0;
    }
    if (!watched) return 0;

    int zero = 0;
    struct rename_event_t *event = rename_scratch.lookup(&zero);
    if (!event) return 0;
    struct task_struct *task = bpf_get_current_task_btf();
    event->monotonic_ns = bpf_ktime_get_ns();
    event->start_ns = task->group_leader->start_boottime;
    event->pid = task->tgid;
    event->ppid = task->real_parent->tgid;
    event->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
    bpf_probe_read_kernel_str(&event->leaf, sizeof(event->leaf), new_dentry->d_name.name);
    long len = bpf_d_path((struct path *)new_dir, event->dir, PATH_BYTES);
    if (len <= 0 || len > PATH_BYTES) return 0;
    event->path_len = (u32)len;
    if (rename_events.ringbuf_output(event, sizeof(*event), BPF_RB_NO_WAKEUP) != 0) {
        u64 *count = rename_dropped.lookup(&zero);
        if (count) (*count)++;
    }
    return 0;
}
#endif
