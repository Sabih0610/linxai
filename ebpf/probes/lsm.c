/* ebpf/probes/lsm.c - kernel-resolved observation through BPF LSM hooks (12 Dec 2026).
 *
 * The kprobes and tracepoints in execve.c / openat.c see the name a process TYPED and user
 * space reconstructs the path afterwards (security/procfacts.py), which is racy: a relative
 * name after `cd`, a symlink, `..`, /proc/self/root, a rename or a process that exits within the
 * drain interval is judged by a guess. These hooks report the object the kernel itself resolved:
 *
 *   bprm_check_security  the file about to be executed (bprm->file->f_path, via bpf_d_path)
 *   file_open            the file that was opened, when it is a watched file or a persistence
 *                        location (names filtered IN THE KERNEL; everything else stays silent)
 *
 * OBSERVATION ONLY. Every hook returns the previous decision (always 0 here, because a hook
 * that follows a denial is not called) and never denies, delays or alters anything. Observation
 * is not prevention; blocking stays in security/enforce.c behind the policy daemon.
 *
 * Whole file is inside #ifndef LINXAI_BASELINE: built with -DLINXAI_BASELINE it is an empty
 * program, and ebpf/daemon.py treats the LSM probe as optional: if it does not compile, does
 * not pass the verifier or does not attach, the sensor starts as before (kprobe paths only) and
 * reports it in its status. Requires CONFIG_BPF_LSM, "bpf" in /sys/kernel/security/lsm and BTF.
 *
 * bpf_d_path() is only accepted in hooks on the kernel's allow list, and its first argument must
 * be a BTF pointer, so these programs use direct member access on hook arguments and
 * bpf_get_current_task_btf(). The path buffers live in per-CPU array maps because the stack is
 * limited to 512 bytes.
 */
#ifndef LINXAI_BASELINE
#include <linux/sched.h>
#include <linux/binfmts.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/path.h>

#define KIND_EXEC 1
#define KIND_OPEN 2
#define PATH_BYTES 256
#define NAME_BYTES 24
#define FMODE_WRITE_BIT 0x2

struct lsm_event_t {
    u64 monotonic_ns;
    u64 start_ns;
    u64 size;           /* exec: byte size of the executed file (i_size); lets user space recognise a copied shell */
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
BPF_RINGBUF_OUTPUT(lsm_events, 128);
BPF_PERCPU_ARRAY(lsm_dropped, u64, 1);
BPF_PERCPU_ARRAY(lsm_scratch, struct lsm_event_t, 1);   /* too large for the 512-byte stack */
BPF_PERCPU_ARRAY(lsm_failed, u64, 1);                   /* bpf_d_path failures (path too long) */

static __always_inline void lsm_drop(void) {
    int zero = 0;
    u64 *count = lsm_dropped.lookup(&zero);
    if (count) (*count)++;
}

static __always_inline void lsm_fail(void) {
    int zero = 0;
    u64 *count = lsm_failed.lookup(&zero);
    if (count) (*count)++;
}

/* name (NUL-terminated, NAME_BYTES) equals the literal `lit` of `len` bytes including its NUL */
static __always_inline int name_is(const char *name, const char *lit, int len) {
#pragma unroll
    for (int i = 0; i < NAME_BYTES; i++) {
        if (i >= len) return 1;
        if (name[i] != lit[i]) return 0;
    }
    return 0;
}

/* Fill the common fields and resolve `path`. Returns the event, or 0 when it cannot be reported. */
static __always_inline struct lsm_event_t *lsm_begin(u32 kind, struct path *path) {
    int zero = 0;
    struct lsm_event_t *event = lsm_scratch.lookup(&zero);
    if (!event) return 0;
    struct task_struct *task = bpf_get_current_task_btf();
    event->monotonic_ns = bpf_ktime_get_ns();
    event->start_ns = task->group_leader->start_boottime;      /* the clock of /proc/<pid>/stat */
    event->pid = task->tgid;
    event->ppid = task->real_parent->tgid;
    event->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    event->kind = kind;
    event->flags = 0;
    event->size = 0;
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
    long len = bpf_d_path(path, event->path, PATH_BYTES);
    if (len <= 0 || len > PATH_BYTES) {
        lsm_fail();                                             /* the kprobe record stays the evidence */
        return 0;
    }
    event->path_len = (u32)len;
    return event;
}

static __always_inline void lsm_send(struct lsm_event_t *event) {
    if (lsm_events.ringbuf_output(event, sizeof(*event), BPF_RB_NO_WAKEUP) != 0) lsm_drop();
}

/* Program about to run: the file the kernel resolved, whatever name, link, cwd or fd was used.
 * Called once for a script and once more for its interpreter; both are reported. */
LSM_PROBE(bprm_check_security, struct linux_binprm *bprm, int ret) {
    if (ret) return ret;
    struct lsm_event_t *event = lsm_begin(KIND_EXEC, &bprm->file->f_path);
    if (event) {
        event->size = bprm->file->f_inode->i_size;
        lsm_send(event);
    }
    return 0;
}

/* A file was opened. Only the kernel-side name filter below lets an event through:
 *   any open of  shadow, gshadow, sudoers, or a file inside a directory named sudoers.d
 *   a WRITE open of a persistence file (authorized_keys, shell start-up files, ld.so.preload,
 *   rc.local, environment) or of a file inside cron*, init.d, profile.d, update-motd.d,
 *   autostart, systemd/system, systemd/user.
 * User space (security/events.py) still judges the full path; this only keeps the volume low. */
LSM_PROBE(file_open, struct file *file, int ret) {
    if (ret) return ret;
    char name[NAME_BYTES] = {};
    char parent[NAME_BYTES] = {};
    char grand[NAME_BYTES] = {};
    struct dentry *dentry = file->f_path.dentry;
    bpf_probe_read_kernel_str(&name, sizeof(name), dentry->d_name.name);
    struct dentry *up = dentry->d_parent;
    bpf_probe_read_kernel_str(&parent, sizeof(parent), up->d_name.name);

    int watched = name_is(name, "shadow", 7) || name_is(name, "gshadow", 8) || name_is(name, "sudoers", 8)
               || name_is(parent, "sudoers.d", 10);
    int writing = (file->f_mode & FMODE_WRITE_BIT) != 0;
    if (!watched && writing) {
        bpf_probe_read_kernel_str(&grand, sizeof(grand), up->d_parent->d_name.name);
        watched = name_is(name, "authorized_keys", 16) || name_is(name, "authorized_keys2", 17)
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
    }
    if (!watched) return 0;
    struct lsm_event_t *event = lsm_begin(KIND_OPEN, &file->f_path);
    if (event) {
        event->flags = file->f_flags;
        lsm_send(event);
    }
    return 0;
}
#endif
