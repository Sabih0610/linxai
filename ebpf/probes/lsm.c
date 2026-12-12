/* ebpf/probes/lsm.c - kernel-resolved EXEC observation through a BPF LSM hook (12 Dec 2026).
 *
 * The kprobes and tracepoints in execve.c / openat.c see the name a process TYPED and user
 * space reconstructs the path afterwards (security/procfacts.py), which is racy: a relative
 * name after `cd`, a symlink, `..`, /proc/self/root, or a process that exits within the drain
 * interval is judged by a guess. This hook reports the object the kernel itself resolved:
 *
 *   bprm_check_security  the file about to be executed (bprm->file->f_path, via bpf_d_path),
 *                        plus its size, so user space can recognise a copied shell
 *
 * Opens and renames are in lsm_open.c and lsm_rename.c, each its own program: a verifier
 * rejection of one (the first version put file_open here and was rejected as too complex on the
 * lab kernel) must never cost another. This program has no loops and no string work.
 *
 * OBSERVATION ONLY. The hook returns the previous decision (always 0 here, because a hook that
 * follows a denial is not called) and never denies, delays or alters anything. Observation is not
 * prevention; blocking stays in security/enforce.c behind the policy daemon.
 *
 * Whole file is inside #ifndef LINXAI_BASELINE: built with -DLINXAI_BASELINE it is an empty
 * program, and ebpf/daemon.py treats the LSM probes as optional: if one does not compile, does
 * not pass the verifier or does not attach, the sensor starts as before (kprobe paths only) and
 * reports it in its status. Requires CONFIG_BPF_LSM, "bpf" in /sys/kernel/security/lsm and BTF.
 *
 * bpf_d_path() is only accepted in hooks on the kernel's allow list, and its first argument must
 * be a BTF pointer, so this program uses direct member access on hook arguments and
 * bpf_get_current_task_btf(). The path buffer lives in a per-CPU array map (512-byte stack limit).
 */
#ifndef LINXAI_BASELINE
#include <linux/sched.h>
#include <linux/binfmts.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/path.h>

#define KIND_EXEC 1
#define PATH_BYTES 256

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

/* Program about to run: the file the kernel resolved, whatever name, link, cwd or fd was used.
 * Called once for a script and once more for its interpreter; both are reported. */
LSM_PROBE(bprm_check_security, struct linux_binprm *bprm, int ret) {
    if (ret) return ret;
    int zero = 0;
    struct lsm_event_t *event = lsm_scratch.lookup(&zero);
    if (!event) return 0;
    struct task_struct *task = bpf_get_current_task_btf();
    event->monotonic_ns = bpf_ktime_get_ns();
    event->start_ns = task->group_leader->start_boottime;      /* the clock of /proc/<pid>/stat */
    event->size = bprm->file->f_inode->i_size;
    event->pid = task->tgid;
    event->ppid = task->real_parent->tgid;
    event->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    event->kind = KIND_EXEC;
    event->flags = 0;
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
    long len = bpf_d_path(&bprm->file->f_path, event->path, PATH_BYTES);
    if (len <= 0 || len > PATH_BYTES) {
        u64 *failed = lsm_failed.lookup(&zero);             /* the kprobe record stays the evidence */
        if (failed) (*failed)++;
        return 0;
    }
    event->path_len = (u32)len;
    if (lsm_events.ringbuf_output(event, sizeof(*event), BPF_RB_NO_WAKEUP) != 0) {
        u64 *dropped = lsm_dropped.lookup(&zero);
        if (dropped) (*dropped)++;
    }
    return 0;
}
#endif
