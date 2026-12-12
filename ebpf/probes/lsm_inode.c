/* ebpf/probes/lsm_inode.c - attempts on watched files, by inode identity (12 Dec 2026).
 *
 * lsm.c's file_open hook is only reached for an open that PASSED the permission check
 * (do_open: may_open -> inode_permission, then do_dentry_open -> security_file_open). The attempts
 * that matter most, an unprivileged user reaching /etc/shadow, are refused before that, so
 * file_open never sees them. inode_permission does see them, but receives an inode, not a path.
 * This hook therefore reports an access by the identity of the object, not by any name:
 * user space (the root sensor) puts the (device, inode) of the few watched files into the
 * `watched_inodes` map and keeps it current; a read or write check on one of them is reported
 * with the watched file's id. A symlink, `cd`, `..`, /proc/self/root, a hard link or a bind
 * mount cannot hide the file from a check on its inode. A file that was replaced (passwd
 * rewrites shadow) has a new inode until the map is refreshed; the sensor refreshes it on a timer.
 *
 * OBSERVATION ONLY: returns the previous decision (0) and never denies. The map is filled by the
 * sensor, which is the only writer. Own program: BCC attaches every LSM function it loads, and
 * this hook runs on every path component lookup, so it must be separable (and measurable).
 * Whole file is inside #ifndef LINXAI_BASELINE; ebpf/daemon.py treats it as optional.
 */
#ifndef LINXAI_BASELINE
#include <linux/sched.h>
#include <linux/fs.h>

#define MAY_WRITE_BIT 0x2
#define MAY_READ_BIT 0x4
#define S_IFMT_BITS 0170000
#define S_IFREG_BITS 0100000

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

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
BPF_HASH(watched_inodes, struct inode_key_t, u32, 64);
BPF_RINGBUF_OUTPUT(inode_events, 64);
BPF_PERCPU_ARRAY(inode_dropped, u64, 1);

LSM_PROBE(inode_permission, struct inode *inode, int mask, int ret) {
    if (ret) return ret;
    if (!(mask & (MAY_READ_BIT | MAY_WRITE_BIT))) return 0;        /* path walks are MAY_EXEC only */
    if ((inode->i_mode & S_IFMT_BITS) != S_IFREG_BITS) return 0;
    struct inode_key_t key = {};
    key.ino = inode->i_ino;
    key.dev = inode->i_sb->s_dev;
    u32 *id = watched_inodes.lookup(&key);
    if (!id) return 0;

    struct inode_event_t event = {};
    struct task_struct *task = bpf_get_current_task_btf();
    event.monotonic_ns = bpf_ktime_get_ns();
    event.start_ns = task->group_leader->start_boottime;
    event.pid = task->tgid;
    event.ppid = task->real_parent->tgid;
    event.uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    event.id = *id;
    event.mask = mask & (MAY_READ_BIT | MAY_WRITE_BIT);
    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    if (inode_events.ringbuf_output(&event, sizeof(event), BPF_RB_NO_WAKEUP) != 0) {
        int zero = 0;
        u64 *count = inode_dropped.lookup(&zero);
        if (count) (*count)++;
    }
    return 0;
}
#endif
