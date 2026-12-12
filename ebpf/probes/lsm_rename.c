/* ebpf/probes/lsm_rename.c - kernel-resolved observation of renames into watched places (12 Dec 2026).
 *
 * Write-then-rename defeats a rule on opens: `echo evil > /tmp/x; mv /tmp/x ~/.bashrc` opens
 * /tmp/x, never ~/.bashrc. path_rename reports the destination directory the kernel resolved and
 * the new name. It is reported to user space as a WRITE of that path (the file now at a
 * persistence location arrived by rename), marked via="rename".
 *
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
#define NAME_BYTES 24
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

static __always_inline int name_is(const char *name, const char *lit, int len) {
#pragma unroll
    for (int i = 0; i < NAME_BYTES; i++) {
        if (i >= len) return 1;
        if (name[i] != lit[i]) return 0;
    }
    return 0;
}

LSM_PROBE(path_rename, const struct path *old_dir, struct dentry *old_dentry,
          const struct path *new_dir, struct dentry *new_dentry, unsigned int flags, int ret) {
    if (ret) return ret;
    char name[NAME_BYTES] = {};
    char parent[NAME_BYTES] = {};
    char grand[NAME_BYTES] = {};
    struct dentry *dir = new_dir->dentry;
    bpf_probe_read_kernel_str(&name, sizeof(name), new_dentry->d_name.name);
    bpf_probe_read_kernel_str(&parent, sizeof(parent), dir->d_name.name);
    bpf_probe_read_kernel_str(&grand, sizeof(grand), dir->d_parent->d_name.name);

    int watched = name_is(name, "shadow", 7) || name_is(name, "gshadow", 8) || name_is(name, "sudoers", 8)
               || name_is(parent, "sudoers.d", 10)
               || name_is(name, "authorized_keys", 16) || name_is(name, "authorized_keys2", 17)
               || name_is(name, ".bashrc", 8) || name_is(name, ".bash_profile", 14)
               || name_is(name, ".bash_login", 12) || name_is(name, ".profile", 9)
               || name_is(name, ".zshrc", 7) || name_is(name, ".zprofile", 10)
               || name_is(name, "ld.so.preload", 14) || name_is(name, "rc.local", 9)
               || name_is(name, "environment", 12)
               || name_is(parent, "cron.d", 7) || name_is(parent, "cron.daily", 11)
               || name_is(parent, "cron.hourly", 12) || name_is(parent, "cron.weekly", 12)
               || name_is(parent, "cron.monthly", 13) || name_is(parent, "crontabs", 9)
               || name_is(parent, "init.d", 7) || name_is(parent, "profile.d", 10)
               || name_is(parent, "update-motd.d", 14) || name_is(parent, "autostart", 10)
               || (name_is(parent, "system", 7) && name_is(grand, "systemd", 8))
               || (name_is(parent, "user", 5) && name_is(grand, "systemd", 8));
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
