// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause

/*
 * Copyright (C) 2021 Elasticsearch BV
 *
 * This software is dual-licensed under the BSD 2-Clause and GPL v2 licenses.
 * You may choose either one of them if you use this software.
 */

#include "vmlinux.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "Dedup.h"
#include "File.h"
#include "Helpers.h"
#include "PathResolver.h"
#include "State.h"
#include "Varlen.h"

/* vfs_unlink */
DECL_FUNC_ARG(vfs_unlink, dentry);
DECL_FUNC_RET(vfs_unlink);
/* vfs_rename */
DECL_FUNC_ARG(vfs_rename, old_dentry);
DECL_FUNC_ARG(vfs_rename, new_dentry);
DECL_FUNC_RET(vfs_rename);
DECL_FUNC_ARG_EXISTS(vfs_rename, rd);
/* vfs_link */
DECL_FUNC_ARG(vfs_link, old_dentry);
DECL_FUNC_ARG(vfs_link, new_dentry);
DECL_FUNC_RET(vfs_link);
/* do_truncate */
DECL_FUNC_ARG(do_truncate, filp);
DECL_FUNC_RET(do_truncate);
/* vfs_truncate */
DECL_FUNC_ARG(vfs_truncate, path);
DECL_FUNC_RET(vfs_truncate);
/* do_file_open_root */
DECL_FUNC_RET(do_file_open_root);

// Send a modify event when an existing regular file is opened for write. Set
// by userspace, the open probes are shared with file creation.
const volatile bool file_open_write = false;

static int do_unlinkat__enter()
{
    struct ebpf_events_state state = {};
    state.unlink.step              = UNLINK_STATE_INIT;
    if (ebpf_events_is_trusted_pid()) {
        return 0;
    }
    ebpf_events_state__set(EBPF_EVENTS_STATE_UNLINK, &state);
    return 0;
}

SEC("fentry/do_unlinkat")
int BPF_PROG(fentry__do_unlinkat)
{
    int r;

    preempt_disable();
    r = do_unlinkat__enter();
    preempt_enable();

    return r;
}

SEC("kprobe/do_unlinkat")
int BPF_KPROBE(kprobe__do_unlinkat)
{
    int r;

    preempt_disable();
    r = do_unlinkat__enter();
    preempt_enable();

    return r;
}

SEC("fentry/filename_unlinkat")
int BPF_PROG(fentry__filename_unlinkat)
{
    int r;

    preempt_disable();
    r = do_unlinkat__enter();
    preempt_enable();

    return r;
}

SEC("kprobe/filename_unlinkat")
int BPF_KPROBE(kprobe__filename_unlinkat)
{
    int r;

    preempt_disable();
    r = do_unlinkat__enter();
    preempt_enable();

    return r;
}

/*
 * The unlink state is normally deleted by vfs_unlink__exit() once the event
 * is emitted, but that never runs when the unlink fails, be it in path lookup
 * or in vfs_unlink() itself. A stale entry would then shadow the rename state
 * in mnt_want_write__enter() and every later rename on this thread would be
 * lost, so always reap it when the syscall returns.
 */
static int do_unlinkat__exit()
{
    ebpf_events_state__del(EBPF_EVENTS_STATE_UNLINK);
    return 0;
}

SEC("fexit/do_unlinkat")
int BPF_PROG(fexit__do_unlinkat)
{
    int r;

    preempt_disable();
    r = do_unlinkat__exit();
    preempt_enable();

    return r;
}

SEC("kretprobe/do_unlinkat")
int BPF_KRETPROBE(kretprobe__do_unlinkat)
{
    int r;

    preempt_disable();
    r = do_unlinkat__exit();
    preempt_enable();

    return r;
}

SEC("fexit/filename_unlinkat")
int BPF_PROG(fexit__filename_unlinkat)
{
    int r;

    preempt_disable();
    r = do_unlinkat__exit();
    preempt_enable();

    return r;
}

SEC("kretprobe/filename_unlinkat")
int BPF_KRETPROBE(kretprobe__filename_unlinkat)
{
    int r;

    preempt_disable();
    r = do_unlinkat__exit();
    preempt_enable();

    return r;
}

static int mnt_want_write__enter(struct vfsmount *mnt)
{
    struct ebpf_events_state *state = NULL;

    state = ebpf_events_state__get(EBPF_EVENTS_STATE_UNLINK);
    if (state) {
        // Certain filesystems (eg. overlayfs) call mnt_want_write
        // multiple times during the same execution context.
        // Only take into account the first invocation.
        if (state->unlink.step != UNLINK_STATE_INIT)
            goto out;
        state->unlink.mnt  = mnt;
        state->unlink.step = UNLINK_STATE_MOUNT_SET;
        goto out;
    }

    state = ebpf_events_state__get(EBPF_EVENTS_STATE_RENAME);
    if (state) {
        // Certain filesystems (eg. overlayfs) call mnt_want_write
        // multiple times during the same execution context.
        // Only take into account the first invocation.
        if (state->rename.step != RENAME_STATE_INIT)
            goto out;
        state->rename.mnt  = mnt;
        state->rename.step = RENAME_STATE_MOUNT_SET;
        goto out;
    }

    state = ebpf_events_state__get(EBPF_EVENTS_STATE_LINK);
    if (state) {
        // The mount is the one of the new name, a link across mounts fails
        // with EXDEV before vfs_link. Taken from each call outside vfs_link,
        // so a retry of do_linkat (ESTALE, broken delegation), which looks
        // both names up again, takes the mount of its new lookup. The calls
        // of overlayfs are inside vfs_link, where depth is not 0.
        if (state->link.step == LINK_STATE_PATHS_SET && state->link.depth > 0)
            goto out;
        state->link.mnt  = mnt;
        state->link.step = LINK_STATE_MOUNT_SET;
        goto out;
    }

out:
    return 0;
}

SEC("fentry/mnt_want_write")
int BPF_PROG(fentry__mnt_want_write, struct vfsmount *mnt)
{
    int r;

    preempt_disable();
    r = mnt_want_write__enter(mnt);
    preempt_enable();

    return r;
}

SEC("kprobe/mnt_want_write")
int BPF_KPROBE(kprobe__mnt_want_write, struct vfsmount *mnt)
{
    int r;

    preempt_disable();
    r = mnt_want_write__enter(mnt);
    preempt_enable();

    return r;
}

static int vfs_unlink__exit(int ret)
{
    if (ret != 0)
        goto out;

    struct ebpf_events_state *state = ebpf_events_state__get(EBPF_EVENTS_STATE_UNLINK);
    if (!state || state->unlink.step != UNLINK_STATE_DENTRY_SET) {
        // Omit logging as this happens in the happy path.
        goto out;
    }

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    struct ebpf_file_delete_event *event = get_event_buffer();
    if (!event) {
        bpf_printk("vfs_unlink__exit: failed to reserve event\n");
        goto out;
    }

    event->hdr.type    = EBPF_EVENT_FILE_DELETE;
    event->hdr.ts      = bpf_ktime_get_boot_ns();
    ebpf_pid_info__fill(&event->pids, task);
    ebpf_cred_info__fill(&event->creds, task);

    struct path p;
    p.dentry = &state->unlink.de;
    p.mnt    = state->unlink.mnt;
    struct ebpf_namespace_info ns;
    ebpf_ns__fill(&ns, task);
    event->mntns = ns.mnt_inonum;
    bpf_get_current_comm(event->comm, TASK_COMM_LEN);
    ebpf_file_info__fill(&event->finfo, p.dentry);

    // Variable length fields
    ebpf_vl_fields__init(&event->vl_fields);
    struct ebpf_varlen_field *field;
    long size;

    // path
    field = ebpf_vl_field__add(&event->vl_fields, EBPF_VL_FIELD_PATH);
    size  = ebpf_resolve_path_to_string(field->data, &p, task);
    ebpf_vl_field__set_size(&event->vl_fields, field, size);

    // symlink_target_path, of a symlink only, see two_path_event__emit()
    field      = ebpf_vl_field__add(&event->vl_fields, EBPF_VL_FIELD_SYMLINK_TARGET_PATH);
    char *link = NULL;
    if (S_ISLNK(event->finfo.mode))
        link = BPF_CORE_READ(p.dentry, d_inode, i_link);
    size = read_kernel_str_or_empty_str(field->data, PATH_MAX, link);
    ebpf_vl_field__set_size(&event->vl_fields, field, size);

    // pids ss cgroup path
    field = ebpf_vl_field__add(&event->vl_fields, EBPF_VL_FIELD_PIDS_SS_CGROUP_PATH);
    size  = ebpf_resolve_pids_ss_cgroup_path_to_string(field->data, task);
    ebpf_vl_field__set_size(&event->vl_fields, field, size);

    ebpf_ringbuf_write(&ringbuf, event, EVENT_SIZE(event), 0);

    // Certain filesystems (eg. overlayfs) call vfs_unlink twice during the same
    // execution context.
    // In order to not emit a second event, delete the state explicitly.
    ebpf_events_state__del(EBPF_EVENTS_STATE_UNLINK);

out:
    return 0;
}

SEC("fexit/vfs_unlink")
int BPF_PROG(fexit__vfs_unlink)
{
    int ret, r;

    preempt_disable();
    ret = FUNC_RET_READ(___type(ret), vfs_unlink);
    r = vfs_unlink__exit(ret);
    preempt_enable();

    return r;
}

SEC("kretprobe/vfs_unlink")
int BPF_KRETPROBE(kretprobe__vfs_unlink, int ret)
{
    int r;

    preempt_disable();
    r = vfs_unlink__exit(ret);
    preempt_enable();

    return r;
}

static int vfs_unlink__enter(struct dentry *de)
{
    struct ebpf_events_state *state = ebpf_events_state__get(EBPF_EVENTS_STATE_UNLINK);
    if (!state || state->unlink.step != UNLINK_STATE_MOUNT_SET) {
        // Omit logging as this happens in the happy path.
        goto out;
    }

    if (bpf_core_read(&state->unlink.de, sizeof(struct dentry), de)) {
        bpf_printk("vfs_unlink__enter: failed to read dentry\n");
        goto out;
    }
    state->unlink.step = UNLINK_STATE_DENTRY_SET;

out:
    return 0;
}

SEC("fentry/vfs_unlink")
int BPF_PROG(fentry__vfs_unlink)
{
    struct dentry *de;
    int r;

    preempt_disable();
    de = FUNC_ARG_READ(___type(de), vfs_unlink, dentry);
    r = vfs_unlink__enter(de);
    preempt_enable();

    return r;
}

SEC("kprobe/vfs_unlink")
int BPF_KPROBE(kprobe__vfs_unlink)
{
    struct dentry *de;
    int r;

    preempt_disable();
    r = 0;
    if (FUNC_ARG_READ_PTREGS(de, vfs_unlink, dentry)) {
        bpf_printk("kprobe__vfs_unlink: error reading dentry\n");
        goto out;
    }

    r = vfs_unlink__enter(de);
out:
    preempt_enable();
    return r;
}

// prepare a file event and send it to ringbuf.
// if devshm_only the event is only sent if the file path starts with /dev/shm
//
// Global function, see ebpf_ptr_to_scalar(): do_filp_open__exit() reaches
// this from four places (create, open for write, memfd, shmem) and the
// verifier would walk the path resolvers once per place otherwise. `file` is
// the struct file * as a scalar: 4.18's verifier only accepts scalar arguments
// for a global function and rejects a struct file * or void * taken from the
// probe context ("Caller passes invalid args"). Disables preemption itself for
// the per-cpu event buffer and resolver scratch: the caller must not, as a
// global function may not be called with preemption disabled on 6.10-6.14
// verifiers.
__noinline int prepare_and_send_file_event(u64 file, enum ebpf_event_type type, bool devshm_only)
{
    struct file *f = (struct file *)file;
    struct ebpf_file_create_event *event;

    preempt_disable();
    event = get_event_buffer();
    if (!event)
        goto out;

    event->hdr.type    = type;
    event->hdr.ts      = bpf_ktime_get_boot_ns();

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct path p            = BPF_CORE_READ(f, f_path);
    ebpf_pid_info__fill(&event->pids, task);
    ebpf_cred_info__fill(&event->creds, task);
    struct ebpf_namespace_info ns;
    ebpf_ns__fill(&ns, task);
    event->mntns = ns.mnt_inonum;
    bpf_get_current_comm(event->comm, TASK_COMM_LEN);
    ebpf_file_info__fill(&event->finfo, p.dentry);

    // Variable length fields
    ebpf_vl_fields__init(&event->vl_fields);
    struct ebpf_varlen_field *field;
    long size;

    // symlink_target_path
    field      = ebpf_vl_field__add(&event->vl_fields, EBPF_VL_FIELD_SYMLINK_TARGET_PATH);
    char *link = BPF_CORE_READ(p.dentry, d_inode, i_link);
    size       = read_kernel_str_or_empty_str(field->data, PATH_MAX, link);
    ebpf_vl_field__set_size(&event->vl_fields, field, size);

    // pids ss cgroup path
    field = ebpf_vl_field__add(&event->vl_fields, EBPF_VL_FIELD_PIDS_SS_CGROUP_PATH);
    size  = ebpf_resolve_pids_ss_cgroup_path_to_string(field->data, task);
    ebpf_vl_field__set_size(&event->vl_fields, field, size);

    // path
    field = ebpf_vl_field__add(&event->vl_fields, EBPF_VL_FIELD_PATH);
    size  = ebpf_resolve_path_to_string(field->data, &p, task);
    ebpf_vl_field__set_size(&event->vl_fields, field, size);

    // skip event if only /dev/shm files are wanted and the path does not start with it
    if (!devshm_only || (size >= (long)sizeof(DEVSHM_STRING) - 1 &&
                         is_equal_prefix(field->data, DEVSHM_STRING, sizeof(DEVSHM_STRING) - 1)))
        ebpf_ringbuf_write(&ringbuf, event, EVENT_SIZE(event), 0);

out:
    preempt_enable();
    return 0;
}

/*
 * The code executing on do_filp_open()'s return, do_filp_open__exit(),
 * feeds two event families: file events (QQ_FILE) take the create, open for
 * write, memfd and shmem opens from it whilst file access events take the
 * anchored opens. Each family runs only behind its own gate, so a queue never
 * emits the events of a family it did not ask for and never pays for its
 * bookkeeping. Both gates are rodata, set by bpf_queue_open1(), so the
 * verifier prunes the one that is off.
 */
const volatile bool file_events_enabled = false;

/* Userspace registers source-dentry names; probes only read this map. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct ebpf_file_access_name);
    __type(value, u32);
    __uint(max_entries, 0); // sized by bpf_queue_open1()
} elastic_ebpf_file_access_anchors SEC(".maps");

// Userspace increments this when it clears the anchor set. Qualify both
// anchor and seen keys, so a new generation cannot match a stale anchor.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, u64);
    __uint(max_entries, 1);
} elastic_ebpf_file_access_generation SEC(".maps");

// Keep the complete visible path in the key. Inode-only keys suppress a
// first open through another hard link, bind mount or renamed path. Longer
// or incomplete paths bypass dedup rather than sharing a truncated key.
#define FILE_ACCESS_DEDUP_PATH_MAX 256

struct file_access_seen_key {
    struct ebpf_dedup_file_key file;
    u32 mntns;
    u32 pad;
    char path[FILE_ACCESS_DEDUP_PATH_MAX];
    u64 generation;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct file_access_seen_key);
    __type(value, struct ebpf_dedup_seen);
    __uint(max_entries, 0); // sized by userspace
} elastic_ebpf_file_access_file_seen SEC(".maps");

// Private access-class bits; raw flags remain in the public event.
#define FILE_ACCESS_CLASS_READ (1ULL << 0)
#define FILE_ACCESS_CLASS_WRITE (1ULL << 1)
#define FILE_ACCESS_CLASS_EXEC (1ULL << 2)
#define FILE_ACCESS_CLASS_PATH (1ULL << 3)

// include/uapi/asm-generic/fcntl.h, include/linux/fs.h (__FMODE_EXEC)
#define FILE_ACCESS_O_ACCMODE 00000003
#define FILE_ACCESS_O_CREAT 00000100
#define FILE_ACCESS_O_TRUNC 00001000
#define FILE_ACCESS_O_APPEND 00002000
#define FILE_ACCESS_O_PATH 010000000
#define FILE_ACCESS___FMODE_EXEC 0x20

struct file_access_scratch {
    struct ebpf_file_access_name key;
    struct file_access_seen_key seen_key;
    struct ebpf_dedup_seen fresh;
    struct path path;
    bool cacheable;
};

// Keep the name and path out of the shared open probe's 512-byte stack.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, struct file_access_scratch);
    __uint(max_entries, 1);
} elastic_ebpf_file_access_scratch SEC(".maps");

// Test the leaf and at most three source-filesystem ancestors.
#define FILE_ACCESS_ANCESTORS 3

static u64 file_access_class(u32 open_flags)
{
    if (open_flags & FILE_ACCESS_O_PATH)
        return FILE_ACCESS_CLASS_PATH;
    if (open_flags & FILE_ACCESS___FMODE_EXEC)
        return FILE_ACCESS_CLASS_EXEC;
    if ((open_flags & FILE_ACCESS_O_ACCMODE) != 0 ||
        (open_flags & (FILE_ACCESS_O_CREAT | FILE_ACCESS_O_TRUNC | FILE_ACCESS_O_APPEND)))
        return FILE_ACCESS_CLASS_WRITE;
    return FILE_ACCESS_CLASS_READ;
}

// Anchor roles of a dentry name, 0 when the name is not an anchor.
static __always_inline u32 file_access_anchor(struct ebpf_file_access_name *key, const unsigned char *name)
{
    u32 *roles;

    __builtin_memset(key->name, 0, sizeof(key->name));
    if (bpf_probe_read_kernel_str(key->name, sizeof(key->name), name) <= 0)
        return 0;
    roles = bpf_map_lookup_elem(&elastic_ebpf_file_access_anchors, key);

    return roles != NULL ? *roles : 0;
}

// True if the leaf is a leaf anchor or one of its FILE_ACCESS_ANCESTORS
// nearest ancestors is a parent anchor. The walk follows d_parent, so it
// stops at the root of the filesystem the file is on, which is its own
// parent, not at the mount point: a file reached through a bind mount is
// still matched against its directories on the underlying filesystem.
// A visible mount-point name, including a renamed file bind mount, may not
// be a source name. Such names alone do not match these anchors.
static __always_inline bool file_access_anchored(struct ebpf_file_access_name *key, struct dentry *de)
{
    struct dentry *parent;
    int            i;

    if (file_access_anchor(key, BPF_CORE_READ(de, d_name.name)) & EBPF_FILE_ACCESS_ANCHOR_LEAF)
        return true;
    for (i = 0; i < FILE_ACCESS_ANCESTORS; i++) {
        parent = BPF_CORE_READ(de, d_parent);
        if (parent == NULL || parent == de)
            return false;
        if (file_access_anchor(key, BPF_CORE_READ(parent, d_name.name)) &
            EBPF_FILE_ACCESS_ANCHOR_PARENT)
            return true;
        de = parent;
    }

    return false;
}

// Out of line so that its namespace struct is not in the emitter's frame, see
// file_access__match().
static __attribute__((noinline)) void file_access_event__fill_task(struct ebpf_file_access_event *event,
                                                                   struct task_struct *task)
{
    struct ebpf_namespace_info ns;

    event->hdr.type    = EBPF_EVENT_FILE_ACCESS;
    event->hdr.ts      = bpf_ktime_get_boot_ns();
    ebpf_pid_info__fill(&event->pids, task);
    ebpf_cred_info__fill(&event->creds, task);
    ebpf_ns__fill(&ns, task);
    event->mntns = ns.mnt_inonum;
    bpf_get_current_comm(event->comm, TASK_COMM_LEN);
}

// The match half of a completed open: the anchor walk, with the key in the
// per-cpu scratch. True if the open is to be reported; scratch->path is then
// the file's path for the emitter.
//
// A subprogram of its own, not the top of file_access__open(): the verifier
// charges a program the deepest chain of frames it can reach, and with the
// file events on the same hook that chain runs do_filp_open__exit() through
// the emitter into the path resolver, a few bytes under the 512 limit.
// Here, the walk's locals are off the stack before the emitter calls the
// resolvers, and the emitter itself keeps little live across its calls.
static __attribute__((noinline)) bool file_access__match(struct file_access_scratch *scratch,
                                                         struct file *f)
{
    struct dentry *de;
    u32 zero = 0;
    u64 *generation;

    generation = bpf_map_lookup_elem(&elastic_ebpf_file_access_generation, &zero);
    if (generation == NULL)
        return false;
    scratch->key.generation = *generation;
    scratch->seen_key.generation = scratch->key.generation;
    scratch->path = BPF_CORE_READ(f, f_path);
    de            = scratch->path.dentry;

    return file_access_anchored(&scratch->key, de);
}

// Resolve first: the exact emitted path and mount namespace are part of the
// identity. Keep these locals off the emitter/path-resolver call chain.
static __attribute__((noinline)) bool file_access__dedup(struct file_access_scratch *scratch,
                                                          struct ebpf_file_access_event *event,
                                                          const char *path, long size)
{
    struct file_access_seen_key *key = &scratch->seen_key;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct dentry *de = scratch->path.dentry;
    struct inode *inode;

    scratch->cacheable = false;
    if (size <= 1 || size > sizeof(key->path) || path[0] != '/' || !event->mntns)
        return false;
    inode = BPF_CORE_READ(de, d_inode);
    // The path keeps a reused inode number apart, so any filesystem will do.
    // Without a reuse-safe generation, a file recreated at the same path with
    // the same inode number counts as already reported for the program image.
    if (!ebpf_dedup_file_key__fill(&key->file, inode, bpf_get_current_pid_tgid() >> 32, NULL))
        return false;
    key->mntns = event->mntns;
    key->pad = 0;
    __builtin_memset(key->path, 0, sizeof(key->path));
    if (bpf_probe_read_kernel_str(key->path, sizeof(key->path), path) != size)
        return false;
    scratch->cacheable = true;

    return ebpf_dedup__test(&elastic_ebpf_file_access_file_seen, key, &scratch->fresh,
                            task, file_access_class(event->open_flags));
}

// A completed open: match, resolve, emit. Kept out of line so its locals are
// not added to the do_filp_open__exit() frame that every open pays for.
// Disables preemption itself for the per-cpu scratch, event buffer and
// resolver state, like prepare_and_send_file_event(): the caller runs with
// preemption enabled.
static __attribute__((noinline)) void file_access__open(struct file *f, u32 open_flags)
{
    struct ebpf_file_access_event *event;
    struct file_access_scratch    *scratch;
    struct task_struct            *task;
    struct dentry                 *de;
    u32                            zero = 0;

    preempt_disable();
    scratch = bpf_map_lookup_elem(&elastic_ebpf_file_access_scratch, &zero);
    if (scratch == NULL)
        goto out;
    if (!file_access__match(scratch, f))
        goto out;

    event = get_event_buffer();
    if (!event)
        goto out;

    event->open_flags = open_flags;
    event->fmode      = BPF_CORE_READ(f, f_mode);
    task              = (struct task_struct *)bpf_get_current_task();
    file_access_event__fill_task(event, task);
    de = scratch->path.dentry; // a plain load: scratch is not a kernel type
    ebpf_file_info__fill(&event->finfo, de);

    // Variable length fields
    ebpf_vl_fields__init(&event->vl_fields);
    struct ebpf_varlen_field *field;
    long size;

    // path
    field = ebpf_vl_field__add(&event->vl_fields, EBPF_VL_FIELD_PATH);
    size  = ebpf_resolve_path_to_string(field->data, &scratch->path, task);
    ebpf_vl_field__set_size(&event->vl_fields, field, size);
    if (file_access__dedup(scratch, event, field->data, size))
        goto out;

    // symlink_target_path, the inode's inline target when the opened file is
    // the symlink itself (O_PATH|O_NOFOLLOW). i_link shares a union with
    // i_pipe, i_cdev and i_dir_seq, so on anything but a symlink it is not a
    // string. A symlink whose filesystem does not keep the target inline
    // (xfs, btrfs, long targets on ext4) has no i_link and comes back empty.
    field = ebpf_vl_field__add(&event->vl_fields, EBPF_VL_FIELD_SYMLINK_TARGET_PATH);
    if (S_ISLNK(event->finfo.mode)) {
        de   = scratch->path.dentry;
        size = read_kernel_str_or_empty_str(field->data, PATH_MAX,
                                            BPF_CORE_READ(de, d_inode, i_link));
    } else {
        field->data[0] = '\0';
        size           = 1;
    }
    ebpf_vl_field__set_size(&event->vl_fields, field, size);

    // No cgroup path: the consumer takes it from the process the event is
    // linked to, and resolving it here was the deepest frame on this chain.

    if (ebpf_ringbuf_write(&ringbuf, event, EVENT_SIZE(event), 0) == 0 && scratch->cacheable)
        ebpf_dedup__set(&elastic_ebpf_file_access_file_seen, &scratch->seen_key, &scratch->fresh);

out:
    preempt_enable();
}

// Runs with preemption enabled, see prepare_and_send_file_event(); nothing
// here but that call and file_access__open() touches per-cpu state.
// open_write_only sends the open for write event alone: the
// do_file_open_root() probes are loaded only for it, and must not make create,
// memfd, shmem or file access events depend on that class.
static int do_filp_open__exit(const struct open_flags *op, struct file *f, bool open_write_only)
{
    /*
    'ret' fields such f_mode and f_path should be obtained via BPF_CORE_READ
    because there's a kernel bug that causes a panic.
    Read more: github.com/torvalds/linux/commit/588a25e92458c6efeb7a261d5ca5726f5de89184
    */

    if (IS_ERR_OR_NULL(f))
        goto out;

    if (ebpf_events_is_trusted_pid())
        goto out;

    // op is NULL under a kretprobe if entry state was missed; f_flags
    // is then the fallback, and do_dentry_open() has already stripped
    // O_CREAT|O_EXCL|O_NOCTTY|O_TRUNC from it, so such an open is reported
    // without them.
    if (file_access_enabled && !open_write_only && !file_access_is_consumer())
        file_access__open(f, op != NULL ? (u32)BPF_CORE_READ(op, open_flag)
                                        : (u32)BPF_CORE_READ(f, f_flags));

    // The rest is the file event side of this hook, which file_access alone
    // must not turn on.
    if (!file_events_enabled)
        goto out;

    fmode_t fmode       = BPF_CORE_READ(f, f_mode);
    // The inode of the opened dentry, not f_inode: where overlayfs files open
    // through d_real(), upstream 4.18 without the stacked file ops of 4.19
    // that RHEL 8 has, f_inode is the upper inode and FS_CREATE below has the
    // overlay one. Elsewhere they are the same inode. Read once, in place of
    // f_inode: 4.18 counts this frame in a call chain already at its 512
    // bytes, and a second inode read goes over.
    struct dentry *de   = BPF_CORE_READ(f, f_path.dentry);
    struct inode *inode = BPF_CORE_READ(de, d_inode);
    // 4.18.x: the state is from a create during this open call (open__enter()
    // clears it), the copy-up of overlayfs too: only the create of this file
    // counts, by its inode.
    struct ebpf_events_state *fs_create = ebpf_events_state__get(EBPF_EVENTS_STATE_FS_CREATE);
    bool created                        = fs_create != NULL && fs_create->fs_create.inode == inode;
    if ((fmode & (fmode_t)0x100000 /* FMODE_CREATED */) || created) {
        // generate a file creation event
        if (!open_write_only)
            prepare_and_send_file_event(ebpf_ptr_to_scalar(f), EBPF_EVENT_FILE_CREATE, false);
    } else {
        // check if memfd file is being opened, on the dentry read above
        // only the name pointer, not the whole qstr: 4.18 has no stack to spare
        const unsigned char *name = BPF_CORE_READ(de, d_name.name);
        char buf_filename[8]      = {0};
        int ret = bpf_probe_read_kernel_str(buf_filename, sizeof(MEMFD_STRING), (void *)name);
        if (ret <= 0) {
            bpf_printk("could not read d_name at %p\n", name);
            goto out;
        }
        // check if file name starts with "memfd:", and that it is a memfd: an
        // anonymous file, whose dentry has no parent (d_alloc_pseudo(), through
        // alloc_file_pseudo() after 4.18), not a file a user named memfd:x
        int is_memfd = is_equal_prefix(MEMFD_STRING, buf_filename, sizeof(MEMFD_STRING) - 1) &&
                       BPF_CORE_READ(de, d_parent) == de;
        if (is_memfd) {
            // generate a memfd file open event
            if (!open_write_only)
                prepare_and_send_file_event(ebpf_ptr_to_scalar(f), EBPF_EVENT_FILE_MEMFD_OPEN,
                                            false);
            goto out;
        }

        // generate an open for write event for an existing regular file. Not
        // for a memfd above: a reopen through /proc/self/fd has no real path,
        // and MEMFD_OPEN reports it. A /dev/shm file is a real file and gets
        // both events. Not for O_TMPFILE either: the open makes a new file
        // without a name, and sets neither FMODE_CREATED nor FS_CREATE.
        if (file_open_write && (fmode & (fmode_t)0x2) && // FMODE_WRITE
            S_ISREG(BPF_CORE_READ(inode, i_mode)) &&
            !(BPF_CORE_READ(f, f_flags) & 020000000)) // __O_TMPFILE
            prepare_and_send_file_event(ebpf_ptr_to_scalar(f), EBPF_EVENT_FILE_OPEN_WRITE, false);
        if (open_write_only)
            goto out;

        const char *fs_type_name = BPF_CORE_READ(f, f_path.mnt, mnt_sb, s_type, name);

        // check if /dev/shm shared memory file is being opened
        // first check if fs is tmpfs
        char buf_fsname[8] = {0};
        ret = bpf_probe_read_kernel_str(buf_fsname, sizeof(TMPFS_STRING), (void *)fs_type_name);
        if (ret <= 0) {
            bpf_printk("could not read fsname at %p\n", fs_type_name);
            goto out;
        }

        int is_tmpfs = is_equal_prefix(buf_fsname, TMPFS_STRING, sizeof(TMPFS_STRING) - 1);
        if (is_tmpfs) {
            // now filter for /dev/shm prefix, if there is match - send an SHMEM file open event
            prepare_and_send_file_event(ebpf_ptr_to_scalar(f), EBPF_EVENT_FILE_SHMEM_OPEN, true);
        }
    }

out:
    // Only the fsnotify probe, loaded with the file events, sets this state;
    // without them the delete would lock a bucket on every open for nothing.
    if (file_events_enabled)
        ebpf_events_state__del(EBPF_EVENTS_STATE_FS_CREATE);

    return 0;
}

// 4.18.x: fsnotify(to_tell, mask, data, data_is, file_name, cookie).
// fsnotify_create() and fsnotify_link() pass the inode as data with
// FSNOTIFY_EVENT_INODE. The open exit takes the state as a create only for the
// inode of the dentry it opened, the last FS_CREATE of the thread wins. On
// overlayfs a create notifies the upper inode first and the overlay inode last
// (lookup_open() after ->create()), and the opened file has the overlay
// dentry.
//
// fsnotify() runs for every access, modify and open, so the callers test
// FS_CREATE before anything else.
#define FSNOTIFY_FS_CREATE 0x100
static int fsnotify__enter(const void *data, int data_is)
{
    struct ebpf_events_state state = {};

    if (data_is == 2) // FSNOTIFY_EVENT_INODE
        state.fs_create.inode = (struct inode *)data;
    else if (data_is == 1) // FSNOTIFY_EVENT_PATH
        state.fs_create.inode = BPF_CORE_READ((struct path *)data, dentry, d_inode);
    ebpf_events_state__set(EBPF_EVENTS_STATE_FS_CREATE, &state);

    return 0;
}

SEC("kprobe/fsnotify")
int BPF_KPROBE(kprobe__fsnotify,
               struct inode *to_tell,
               u32 mask,
               const void *data,
               int data_is,
               const unsigned char *file_name,
               u32 cookie)
{
    int r;

    if (!(mask & FSNOTIFY_FS_CREATE))
        return 0;

    preempt_disable();
    r = fsnotify__enter(data, data_is);
    preempt_enable();

    return r;
}

// data and data_is are read through the context: the 4.18 verifier refuses a
// context load of the void *.
SEC("fentry/fsnotify")
int BPF_PROG(fentry__fsnotify, struct inode *to_tell, u32 mask)
{
    const void *data = NULL;
    u64 data_is      = 0;
    int r;

    if (!(mask & FSNOTIFY_FS_CREATE))
        return 0;

    bpf_probe_read_kernel(&data, sizeof(data), ctx + 2);
    bpf_probe_read_kernel(&data_is, sizeof(data_is), ctx + 3);

    preempt_disable();
    // data_is is an int, the upper half of its slot is undefined
    r = fsnotify__enter(data, (int)data_is);
    preempt_enable();

    return r;
}

// 4.18.x: an open starts with no create state, so the state the open exit
// reads is from an FS_CREATE of this open call. Without it, link(old, new)
// then an open of new or old in the same thread matches the inode, and the
// open was taken as a create. Loaded with the fsnotify probes.
static int open__enter(void)
{
    // a lookup takes no lock, a delete does: most opens have no state
    if (ebpf_events_state__get(EBPF_EVENTS_STATE_FS_CREATE) != NULL)
        ebpf_events_state__del(EBPF_EVENTS_STATE_FS_CREATE);

    return 0;
}

// Without fexit the arguments are gone by the time we see the return; the
// entry kprobe keeps op when file access events are wanted since file events
// do not need them.
static int do_filp_open__enter(const struct open_flags *op)
{
    struct ebpf_events_state state = {};

    // Same exclusions as the file-access exit side, the only state reader.
    if (ebpf_events_is_trusted_pid() || file_access_is_consumer())
        return 0;
    state.filp_open.op       = op;
    ebpf_events_state__set(EBPF_EVENTS_STATE_FILP_OPEN, &state);

    return 0;
}

SEC("fentry/do_filp_open")
int BPF_PROG(fentry__do_filp_open)
{
    return open__enter();
}

// Shared by 4.18.x fsnotify create clearing (QQ_FILE) and kprobe open_flags
// capture (QQ_FILE_ACCESS). Each runs behind its rodata gate so the verifier
// prunes the one that is off.
SEC("kprobe/do_filp_open")
int BPF_KPROBE(kprobe__do_filp_open, int dfd, struct filename *pathname, const struct open_flags *op)
{
    int r = 0;

    if (file_events_enabled)
        open__enter();
    if (file_access_enabled) {
        preempt_disable();
        r = do_filp_open__enter(op);
        preempt_enable();
    }

    return r;
}

SEC("fentry/do_file_open_root")
int BPF_PROG(fentry__do_file_open_root)
{
    return open__enter();
}

SEC("kprobe/do_file_open_root")
int BPF_KPROBE(kprobe__do_file_open_root)
{
    return open__enter();
}

SEC("fexit/do_filp_open")
int BPF_PROG(fexit__do_filp_open,
             int dfd,
             struct filename *pathname,
             const struct open_flags *op,
             struct file *ret)
{
    return do_filp_open__exit(op, ret, false);
}

static int do_filp_open__kretprobe(struct file *ret)
{
    struct ebpf_events_state *state    = NULL;
    const struct open_flags  *op       = NULL;
    int                       r;

    // The entry kprobe that keeps the arguments is loaded only with the file
    // access events; the file events alone would pay a lookup per open for a
    // state nothing sets.
    if (file_access_enabled)
        state = ebpf_events_state__get(EBPF_EVENTS_STATE_FILP_OPEN);
    if (state != NULL)
        op = state->filp_open.op;
    r = do_filp_open__exit(op, ret, false);
    if (state != NULL)
        ebpf_events_state__del(EBPF_EVENTS_STATE_FILP_OPEN);

    return r;
}

SEC("kretprobe/do_filp_open")
int BPF_KRETPROBE(kretprobe__do_filp_open, struct file *ret)
{
    return do_filp_open__kretprobe(ret);
}

SEC("fexit/do_file_open")
int BPF_PROG(fexit__do_file_open,
             int dfd,
             struct filename *pathname,
             const struct open_flags *op,
             struct file *ret)
{
    return do_filp_open__exit(op, ret, false);
}

SEC("kprobe/do_file_open")
int BPF_KPROBE(kprobe__do_file_open, int dfd, struct filename *pathname, const struct open_flags *op)
{
    int r;

    preempt_disable();
    r = do_filp_open__enter(op);
    preempt_enable();

    return r;
}

SEC("kretprobe/do_file_open")
int BPF_KRETPROBE(kretprobe__do_file_open, struct file *ret)
{
    return do_filp_open__kretprobe(ret);
}

// open_by_handle_at(2) opens through do_file_open_root(), not do_file_open().
// Loaded only for open for write events, and sends only them: other opens
// through it, like a core dump that creates its file, are not reported, with
// or without the class. Its arguments changed across kernels
// (a dentry and a vfsmount on 4.18, a struct path later), so the return value
// is relocated.
SEC("fexit/do_file_open_root")
int BPF_PROG(fexit__do_file_open_root)
{
    struct file *ret = FUNC_RET_READ(struct file *, do_file_open_root);

    return do_filp_open__exit(NULL, ret, true);
}

SEC("kretprobe/do_file_open_root")
int BPF_KRETPROBE(kretprobe__do_file_open_root, struct file *ret)
{
    return do_filp_open__exit(NULL, ret, true);
}

static int do_renameat2__enter()
{
    struct ebpf_events_state state = {};
    state.rename.step              = RENAME_STATE_INIT;

    if (ebpf_events_is_trusted_pid())
        goto out;
    ebpf_events_state__set(EBPF_EVENTS_STATE_RENAME, &state);

    u32 zero = 0;
    struct ebpf_events_scratch_space *ss =
        bpf_map_lookup_elem(&elastic_ebpf_events_init_buffer, &zero);
    if (!ss)
        goto out;
    ebpf_events_scratch_space__set(EBPF_EVENTS_STATE_RENAME, ss);

out:
    return 0;
}

SEC("fentry/do_renameat2")
int BPF_PROG(fentry__do_renameat2)
{
    int r;

    preempt_disable();
    r = do_renameat2__enter();
    preempt_enable();

    return r;
}

SEC("kprobe/do_renameat2")
int BPF_KPROBE(kprobe__do_renameat2)
{
    int r;

    preempt_disable();
    r = do_renameat2__enter();
    preempt_enable();

    return r;
}

SEC("fentry/filename_renameat2")
int BPF_PROG(fentry__filename_renameat2)
{
    int r;

    preempt_disable();
    r = do_renameat2__enter();
    preempt_enable();

    return r;
}

SEC("kprobe/filename_renameat2")
int BPF_KPROBE(kprobe__filename_renameat2)
{
    int r;

    preempt_disable();
    r = do_renameat2__enter();
    preempt_enable();

    return r;
}

/* Delete the state for the reason given at do_unlinkat__exit(), and the 16 KiB
 * scratch entry with it: the next do_renameat2__enter() inserts a fresh one. */
static int do_renameat2__exit()
{
    ebpf_events_state__del(EBPF_EVENTS_STATE_RENAME);
    ebpf_events_scratch_space__del(EBPF_EVENTS_STATE_RENAME);
    return 0;
}

SEC("fexit/do_renameat2")
int BPF_PROG(fexit__do_renameat2)
{
    int r;

    preempt_disable();
    r = do_renameat2__exit();
    preempt_enable();

    return r;
}

SEC("kretprobe/do_renameat2")
int BPF_KRETPROBE(kretprobe__do_renameat2)
{
    int r;

    preempt_disable();
    r = do_renameat2__exit();
    preempt_enable();

    return r;
}

SEC("fexit/filename_renameat2")
int BPF_PROG(fexit__filename_renameat2)
{
    int r;

    preempt_disable();
    r = do_renameat2__exit();
    preempt_enable();

    return r;
}

SEC("kretprobe/filename_renameat2")
int BPF_KRETPROBE(kretprobe__filename_renameat2)
{
    int r;

    preempt_disable();
    r = do_renameat2__exit();
    preempt_enable();

    return r;
}

// Resolve (mnt, dentry) into new_path of the scratch space of `op`, the
// rename or the link state.
//
// Global function, see ebpf_ptr_to_scalar(): resolve_two_paths() resolves two
// paths and the verifier would walk the resolver once per call otherwise. It
// always writes new_path, a buffer picked by argument would be two verifier
// states again; the caller moves the first result to old_path.
__noinline int scratch__resolve_path(u64 op, u64 mnt, u64 dentry)
{
    struct ebpf_events_scratch_space *ss;
    struct task_struct *task;
    struct path p;
    int r = -1;

    // For the resolver's per-cpu scratch, see prepare_and_send_file_event().
    preempt_disable();
    ss = ebpf_events_scratch_space__get((enum ebpf_events_state_op)op);
    if (!ss)
        goto out;

    task     = (struct task_struct *)bpf_get_current_task();
    p.mnt    = (struct vfsmount *)mnt;
    p.dentry = (struct dentry *)dentry;
    ebpf_resolve_path_to_string(ss->rename.new_path, &p, task);
    r = 0;

out:
    preempt_enable();
    return r;
}

// Resolve the old and the new dentry of a rename or a link into old_path and
// new_path of the scratch space of `op`. Runs with preemption enabled, see
// scratch__resolve_path(); the state and scratch maps are keyed by task, only
// the resolver's scratch is per-cpu.
static int resolve_two_paths(enum ebpf_events_state_op op,
                             u64 mnt,
                             struct dentry *old_dentry,
                             struct dentry *new_dentry)
{
    struct ebpf_events_scratch_space *ss;

    if (scratch__resolve_path(op, mnt, ebpf_ptr_to_scalar(old_dentry)))
        return -1;

    // The resolver runs with preemption enabled, so this task may have been
    // scheduled out and the LRU maps may have recycled its entries for
    // another task, which the verifier can't see: a map value pointer taken
    // before the call would then write into that task's entry. Look the
    // entries up again after each call and write through them with
    // preemption disabled, the window the code had before the resolver
    // became a global function. A missing entry means the state is gone and
    // the exit hook will find nothing either.
    preempt_disable();
    ss = ebpf_events_scratch_space__get(op);
    if (ss)
        bpf_probe_read_kernel(ss->rename.old_path, PATH_MAX, ss->rename.new_path);
    preempt_enable();
    if (!ss)
        return -1;

    return scratch__resolve_path(op, mnt, ebpf_ptr_to_scalar(new_dentry));
}

static int vfs_rename__enter(struct dentry *old_dentry, struct dentry *new_dentry)
{
    struct ebpf_events_state *state;

    state = ebpf_events_state__get(EBPF_EVENTS_STATE_RENAME);
    if (!state || state->rename.step != RENAME_STATE_MOUNT_SET) {
        // Omit logging as this happens in the happy path.
        goto out;
    }

    // mnt was read back from the state map, so the verifier already sees a
    // scalar; the dentries come from the probe context and need the detour.
    u64 mnt = (u64)state->rename.mnt;
    if (resolve_two_paths(EBPF_EVENTS_STATE_RENAME, mnt, old_dentry, new_dentry))
        goto out;

    // Looked up again, see resolve_two_paths().
    preempt_disable();
    state = ebpf_events_state__get(EBPF_EVENTS_STATE_RENAME);
    if (state) {
        state->rename.step = RENAME_STATE_PATHS_SET;
        state->rename.de   = old_dentry;
    }
    preempt_enable();

out:
    return 0;
}

SEC("fentry/vfs_rename")
int BPF_PROG(fentry__vfs_rename)
{
    struct dentry *old_dentry, *new_dentry;

    if (FUNC_ARG_EXISTS(vfs_rename, rd)) {
        /* Function arguments have been refactored into struct renamedata */
        struct renamedata *rd = (struct renamedata *)ctx[0];
        old_dentry            = rd->old_dentry;
        new_dentry            = rd->new_dentry;
    } else {
        /* Dentries are accessible from ctx */
        old_dentry = FUNC_ARG_READ(___type(old_dentry), vfs_rename, old_dentry);
        new_dentry = FUNC_ARG_READ(___type(new_dentry), vfs_rename, new_dentry);
    }

    return vfs_rename__enter(old_dentry, new_dentry);
}

SEC("kprobe/vfs_rename")
int BPF_KPROBE(kprobe__vfs_rename)
{
    struct dentry *old_dentry, *new_dentry;
    int r = 0;

    if (FUNC_ARG_EXISTS(vfs_rename, rd)) {
        /* Function arguments have been refactored into struct renamedata */
        struct renamedata rd;
        bpf_core_read(&rd, sizeof(rd), (void *)PT_REGS_PARM1(ctx));
        old_dentry = rd.old_dentry;
        new_dentry = rd.new_dentry;
    } else {
        /* Dentries are accessible from ctx */
        if (FUNC_ARG_READ_PTREGS(old_dentry, vfs_rename, old_dentry)) {
            bpf_printk("kprobe__vfs_rename: error reading old_dentry\n");
            goto out;
        }
        if (FUNC_ARG_READ_PTREGS(new_dentry, vfs_rename, new_dentry)) {
            bpf_printk("kprobe__vfs_rename: error reading new_dentry\n");
            goto out;
        }
    }

    r = vfs_rename__enter(old_dentry, new_dentry);
out:
    return r;
}

// Send a rename or a link event, with the old and the new path from the
// scratch space of `op` and the file data of `de`.
static void two_path_event__emit(enum ebpf_event_type type,
                                 enum ebpf_events_state_op op,
                                 struct dentry *de)
{
    struct ebpf_events_scratch_space *ss = ebpf_events_scratch_space__get(op);
    if (!ss) {
        bpf_printk("two_path_event__emit: scratch space missing\n");
        goto out;
    }

    struct ebpf_file_rename_event *event = get_event_buffer();
    if (!event)
        goto out;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    event->hdr.type    = type;
    event->hdr.ts      = bpf_ktime_get_boot_ns();
    ebpf_pid_info__fill(&event->pids, task);
    ebpf_cred_info__fill(&event->creds, task);
    struct ebpf_namespace_info ns;
    ebpf_ns__fill(&ns, task);
    event->mntns = ns.mnt_inonum;
    bpf_get_current_comm(event->comm, TASK_COMM_LEN);
    ebpf_file_info__fill(&event->finfo, de);

    // Variable length fields
    ebpf_vl_fields__init(&event->vl_fields);
    struct ebpf_varlen_field *field;
    long size;

    // old path
    field = ebpf_vl_field__add(&event->vl_fields, EBPF_VL_FIELD_OLD_PATH);
    size  = read_kernel_str_or_empty_str(field->data, PATH_MAX, ss->rename.old_path);
    ebpf_vl_field__set_size(&event->vl_fields, field, size);

    // new path
    field = ebpf_vl_field__add(&event->vl_fields, EBPF_VL_FIELD_NEW_PATH);
    size  = read_kernel_str_or_empty_str(field->data, PATH_MAX, ss->rename.new_path);
    ebpf_vl_field__set_size(&event->vl_fields, field, size);

    // symlink_target_path, of a symlink only: i_link shares a union with
    // i_pipe and i_cdev, a FIFO or a device would give a pointer to another
    // structure. The mode is the one ebpf_file_info__fill() read.
    field      = ebpf_vl_field__add(&event->vl_fields, EBPF_VL_FIELD_SYMLINK_TARGET_PATH);
    char *link = NULL;
    if (S_ISLNK(event->finfo.mode))
        link = BPF_CORE_READ(de, d_inode, i_link);
    size = read_kernel_str_or_empty_str(field->data, PATH_MAX, link);
    ebpf_vl_field__set_size(&event->vl_fields, field, size);

    // pids ss cgroup path
    field = ebpf_vl_field__add(&event->vl_fields, EBPF_VL_FIELD_PIDS_SS_CGROUP_PATH);
    size  = ebpf_resolve_pids_ss_cgroup_path_to_string(field->data, task);
    ebpf_vl_field__set_size(&event->vl_fields, field, size);

    ebpf_ringbuf_write(&ringbuf, event, EVENT_SIZE(event), 0);

out:
    return;
}

static int vfs_rename__exit(int ret)
{
    if (ret)
        goto out;

    struct ebpf_events_state *state = ebpf_events_state__get(EBPF_EVENTS_STATE_RENAME);
    if (!state || state->rename.step != RENAME_STATE_PATHS_SET) {
        // Omit logging as this happens in the happy path.
        goto out;
    }

    // NOTE: this temp variable is necessary to keep the verifier happy
    struct dentry *de = (struct dentry *)state->rename.de;
    two_path_event__emit(EBPF_EVENT_FILE_RENAME, EBPF_EVENTS_STATE_RENAME, de);

    // Certain filesystems (eg. overlayfs) call vfs_rename twice during the same
    // execution context.
    // In order to not emit a second event, delete the state explicitly.
    ebpf_events_state__del(EBPF_EVENTS_STATE_RENAME);

out:
    return 0;
}

SEC("fexit/vfs_rename")
int BPF_PROG(fexit__vfs_rename)
{
    int ret, r;

    preempt_disable();
    ret = FUNC_RET_READ(___type(ret), vfs_rename);
    r = vfs_rename__exit(ret);
    preempt_enable();

    return r;
}

SEC("kretprobe/vfs_rename")
int BPF_KRETPROBE(kretprobe__vfs_rename, int ret)
{
    int r;

    preempt_disable();
    r = vfs_rename__exit(ret);
    preempt_enable();

    return r;
}

static int do_linkat__enter()
{
    struct ebpf_events_state state = {};
    state.link.step                = LINK_STATE_INIT;

    if (ebpf_events_is_trusted_pid())
        goto out;
    ebpf_events_state__set(EBPF_EVENTS_STATE_LINK, &state);

    u32 zero = 0;
    struct ebpf_events_scratch_space *ss =
        bpf_map_lookup_elem(&elastic_ebpf_events_init_buffer, &zero);
    if (!ss)
        goto out;
    ebpf_events_scratch_space__set(EBPF_EVENTS_STATE_LINK, ss);

out:
    return 0;
}

SEC("fentry/do_linkat")
int BPF_PROG(fentry__do_linkat)
{
    int r;

    preempt_disable();
    r = do_linkat__enter();
    preempt_enable();

    return r;
}

SEC("kprobe/do_linkat")
int BPF_KPROBE(kprobe__do_linkat)
{
    int r;

    preempt_disable();
    r = do_linkat__enter();
    preempt_enable();

    return r;
}

SEC("fentry/filename_linkat")
int BPF_PROG(fentry__filename_linkat)
{
    int r;

    preempt_disable();
    r = do_linkat__enter();
    preempt_enable();

    return r;
}

SEC("kprobe/filename_linkat")
int BPF_KPROBE(kprobe__filename_linkat)
{
    int r;

    preempt_disable();
    r = do_linkat__enter();
    preempt_enable();

    return r;
}

/*
 * Same as do_renameat2__exit(), see comment there. link(2) also raises
 * fsnotify(FS_CREATE), and on 4.18 fsnotify__enter() keeps a state for it.
 * open__enter() deletes that state at the start of the next open, so it can't
 * turn that open into a create, but until then it stays in the map. Delete it
 * here so that a link leaves no state behind; this runs with QQ_FE_LINK only,
 * without it the state stays until the next open of this thread.
 *
 * Known gaps, shared with unlink and rename: a missed kretprobe here (kprobe
 * fallback, maxactive) leaves the LINK state behind, and a later vfs_link of
 * this thread outside do_linkat, as an overlayfs copy-up (ovl_do_link), would
 * then send a false LINK. A vfs_link enter or exit missed on one side only
 * (recursion protection) breaks the depth count, and the event can be sent
 * by an inner call, before the outer one is done.
 */
static int do_linkat__exit()
{
    ebpf_events_state__del(EBPF_EVENTS_STATE_LINK);
    ebpf_events_scratch_space__del(EBPF_EVENTS_STATE_LINK);
    ebpf_events_state__del(EBPF_EVENTS_STATE_FS_CREATE);
    return 0;
}

SEC("fexit/do_linkat")
int BPF_PROG(fexit__do_linkat)
{
    int r;

    preempt_disable();
    r = do_linkat__exit();
    preempt_enable();

    return r;
}

SEC("kretprobe/do_linkat")
int BPF_KRETPROBE(kretprobe__do_linkat)
{
    int r;

    preempt_disable();
    r = do_linkat__exit();
    preempt_enable();

    return r;
}

SEC("fexit/filename_linkat")
int BPF_PROG(fexit__filename_linkat)
{
    int r;

    preempt_disable();
    r = do_linkat__exit();
    preempt_enable();

    return r;
}

SEC("kretprobe/filename_linkat")
int BPF_KRETPROBE(kretprobe__filename_linkat)
{
    int r;

    preempt_disable();
    r = do_linkat__exit();
    preempt_enable();

    return r;
}

// Runs with preemption enabled, see resolve_two_paths().
static int vfs_link__enter(struct dentry *old_dentry, struct dentry *new_dentry)
{
    struct ebpf_events_state *state;
    u64 mnt;

    preempt_disable();
    state = ebpf_events_state__get(EBPF_EVENTS_STATE_LINK);
    if (!state) {
        preempt_enable();
        goto out;
    }
    // A vfs_link inside the first one (overlayfs links in the upper layer,
    // and may copy up with a link): the paths are known, only count the call.
    if (state->link.step == LINK_STATE_PATHS_SET && state->link.depth > 0) {
        state->link.depth++;
        preempt_enable();
        goto out;
    }
    // Resolve on the first call, and again on a retry after a failed one
    // (stale NFS handle, broken delegation): do_linkat looked the names up
    // again, and the dentry of the first try may be gone.
    if (state->link.step != LINK_STATE_MOUNT_SET && state->link.step != LINK_STATE_PATHS_SET) {
        preempt_enable();
        goto out;
    }
    mnt = (u64)state->link.mnt;
    preempt_enable();

    if (resolve_two_paths(EBPF_EVENTS_STATE_LINK, mnt, old_dentry, new_dentry))
        goto out;

    // Looked up again, see resolve_two_paths().
    preempt_disable();
    state = ebpf_events_state__get(EBPF_EVENTS_STATE_LINK);
    if (state) {
        state->link.step  = LINK_STATE_PATHS_SET;
        state->link.de    = old_dentry;
        state->link.depth = 1;
    }
    preempt_enable();

out:
    return 0;
}

SEC("fentry/vfs_link")
int BPF_PROG(fentry__vfs_link)
{
    struct dentry *old_dentry, *new_dentry;

    old_dentry = FUNC_ARG_READ(___type(old_dentry), vfs_link, old_dentry);
    new_dentry = FUNC_ARG_READ(___type(new_dentry), vfs_link, new_dentry);

    return vfs_link__enter(old_dentry, new_dentry);
}

SEC("kprobe/vfs_link")
int BPF_KPROBE(kprobe__vfs_link)
{
    struct dentry *old_dentry, *new_dentry;

    if (FUNC_ARG_READ_PTREGS(old_dentry, vfs_link, old_dentry)) {
        bpf_printk("kprobe__vfs_link: error reading old_dentry\n");
        return 0;
    }
    if (FUNC_ARG_READ_PTREGS(new_dentry, vfs_link, new_dentry)) {
        bpf_printk("kprobe__vfs_link: error reading new_dentry\n");
        return 0;
    }

    return vfs_link__enter(old_dentry, new_dentry);
}

// The event is sent when the outermost vfs_link returns 0. If it fails, keep
// the state: do_linkat may try again in the same syscall (on ESTALE, or once a
// delegation is broken). do_linkat__exit() deletes it when the syscall returns.
static int vfs_link__exit(int ret)
{
    struct ebpf_events_state *state = ebpf_events_state__get(EBPF_EVENTS_STATE_LINK);
    if (!state || state->link.step != LINK_STATE_PATHS_SET) {
        // Omit logging as this happens in the happy path.
        goto out;
    }
    if (state->link.depth > 0)
        state->link.depth--;
    if (state->link.depth > 0 || ret != 0)
        goto out;

    // NOTE: this temp variable is necessary to keep the verifier happy
    struct dentry *de = (struct dentry *)state->link.de;
    two_path_event__emit(EBPF_EVENT_FILE_LINK, EBPF_EVENTS_STATE_LINK, de);

    ebpf_events_state__del(EBPF_EVENTS_STATE_LINK);

out:
    return 0;
}

SEC("fexit/vfs_link")
int BPF_PROG(fexit__vfs_link)
{
    int ret, r;

    preempt_disable();
    ret = FUNC_RET_READ(___type(ret), vfs_link);
    r = vfs_link__exit(ret);
    preempt_enable();

    return r;
}

SEC("kretprobe/vfs_link")
int BPF_KRETPROBE(kretprobe__vfs_link, int ret)
{
    int r;

    preempt_disable();
    r = vfs_link__exit(ret);
    preempt_enable();

    return r;
}

static void file_modify_event__emit(enum ebpf_file_change_type typ, struct path *path)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    struct ebpf_file_modify_event *event = get_event_buffer();
    if (!event) {
        bpf_printk("file_modify_event__emit: failed to reserve event\n");
        goto out;
    }

    event->hdr.type    = EBPF_EVENT_FILE_MODIFY;
    event->hdr.ts      = bpf_ktime_get_boot_ns();
    event->change_type = typ;
    ebpf_pid_info__fill(&event->pids, task);
    ebpf_cred_info__fill(&event->creds, task);
    struct ebpf_namespace_info ns;
    ebpf_ns__fill(&ns, task);
    event->mntns = ns.mnt_inonum;
    bpf_get_current_comm(event->comm, TASK_COMM_LEN);
    struct dentry *d = BPF_CORE_READ(path, dentry);
    ebpf_file_info__fill(&event->finfo, d);

    switch (event->finfo.type) {
    case EBPF_FILE_TYPE_FILE:
        break;
    default:
        goto out;
    }

    // Variable length fields
    ebpf_vl_fields__init(&event->vl_fields);
    struct ebpf_varlen_field *field;
    long size;

    // path
    field = ebpf_vl_field__add(&event->vl_fields, EBPF_VL_FIELD_PATH);
    size  = ebpf_resolve_path_to_string(field->data, path, task);
    ebpf_vl_field__set_size(&event->vl_fields, field, size);

    // symlink_target_path
    field      = ebpf_vl_field__add(&event->vl_fields, EBPF_VL_FIELD_SYMLINK_TARGET_PATH);
    char *link = BPF_CORE_READ(path, dentry, d_inode, i_link);
    size       = read_kernel_str_or_empty_str(field->data, PATH_MAX, link);
    ebpf_vl_field__set_size(&event->vl_fields, field, size);

    // pids ss cgroup path
    field = ebpf_vl_field__add(&event->vl_fields, EBPF_VL_FIELD_PIDS_SS_CGROUP_PATH);
    size  = ebpf_resolve_pids_ss_cgroup_path_to_string(field->data, task);
    ebpf_vl_field__set_size(&event->vl_fields, field, size);

    ebpf_ringbuf_write(&ringbuf, event, EVENT_SIZE(event), 0);

out:
    return;
}

SEC("kprobe/chmod_common")
int BPF_KPROBE(kprobe__chmod_common, const struct path *path, umode_t mode)
{
    struct ebpf_events_state state = {};
    state.chmod.path               = (struct path *)path;
    state.chmod.mode               = mode;

    preempt_disable();
    if (ebpf_events_is_trusted_pid())
        goto out;

    ebpf_events_state__set(EBPF_EVENTS_STATE_CHMOD, &state);

out:
    preempt_enable();
    return 0;
}

static void chmod_common__exit(struct path *path, int ret)
{
    if (ret)
        goto out;

    if (ebpf_events_is_trusted_pid())
        goto out;

    file_modify_event__emit(EBPF_FILE_CHANGE_TYPE_PERMISSIONS, path);

out:
    return;
}

SEC("fexit/chmod_common")
int BPF_PROG(fexit__chmod_common, const struct path *path, umode_t mode, int ret)
{
    preempt_disable();
    chmod_common__exit((struct path *)path, ret);
    preempt_enable();
    return 0;
}

SEC("kretprobe/chmod_common")
int BPF_KRETPROBE(kretprobe__chmod_common, int ret)
{
    struct ebpf_events_state *state;
    struct path *path;

    preempt_disable();
    state = ebpf_events_state__get(EBPF_EVENTS_STATE_CHMOD);
    if (!state)
        goto out;

    path = state->chmod.path;
    ebpf_events_state__del(EBPF_EVENTS_STATE_CHMOD);
    chmod_common__exit(path, ret);

out:
    preempt_enable();
    return 0;
}

SEC("kprobe/do_truncate")
int BPF_KPROBE(kprobe__do_truncate)
{
    struct ebpf_events_state state = {};

    preempt_disable();

    if (ebpf_events_is_trusted_pid())
        goto out;

    struct file *filp;
    if (FUNC_ARG_READ_PTREGS(filp, do_truncate, filp)) {
        bpf_printk("kprobe__do_truncate: error reading filp\n");
        goto out;
    }

    // truncate(2) by path has no file, vfs_truncate() reports it. Delete
    // the entry a missed kretprobe may have left, the kretprobe of this call
    // would report that earlier file.
    if (filp == NULL) {
        ebpf_events_state__del(EBPF_EVENTS_STATE_TRUNCATE);
        goto out;
    }

    state.truncate.path = path_from_file(filp);
    ebpf_events_state__set(EBPF_EVENTS_STATE_TRUNCATE, &state);

out:
    preempt_enable();
    return 0;
}

static void do_truncate__exit(struct path *path, int ret)
{
    if (ret)
        goto out;

    if (ebpf_events_is_trusted_pid())
        goto out;

    file_modify_event__emit(EBPF_FILE_CHANGE_TYPE_CONTENT, path);

out:
    return;
}

SEC("fexit/do_truncate")
int BPF_PROG(fexit__do_truncate)
{
    struct file *filp;
    int ret;

    preempt_disable();
    filp = FUNC_ARG_READ(___type(filp), do_truncate, filp);
    // truncate(2) by path has no file, vfs_truncate() reports it.
    if (filp == NULL)
        goto out;
    ret = FUNC_RET_READ(___type(ret), do_truncate);
    do_truncate__exit(path_from_file(filp), ret);

out:
    preempt_enable();
    return 0;
}

SEC("kretprobe/do_truncate")
int BPF_KRETPROBE(kretprobe__do_truncate, int ret)
{
    struct ebpf_events_state *state;
    struct path *path;

    preempt_disable();
    state = ebpf_events_state__get(EBPF_EVENTS_STATE_TRUNCATE);
    if (!state)
        goto out;

    path = state->truncate.path;
    ebpf_events_state__del(EBPF_EVENTS_STATE_TRUNCATE);
    do_truncate__exit(path, ret);

out:
    preempt_enable();
    return 0;
}

/*
 * truncate(2) by path. vfs_truncate() calls do_truncate() without a file, so
 * the do_truncate() probes can't build the path. The result is read as int:
 * 0 and -errno are in the low 32 bits on little-endian (x86_64, arm64).
 *
 * Known gap of the kprobe fallback: the state has one slot per thread, so a
 * vfs_truncate() inside a truncate of the same thread loses the outer event.
 * cachefiles does that when a network filesystem with fscache (9p, afs, cifs)
 * shrinks a file: its setattr calls fscache_resize_cookie(), and
 * cachefiles_shorten_object() truncates the cache file with vfs_truncate().
 * That call overwrites the VFS_TRUNCATE state of a truncate(2), and its
 * do_truncate() without a file deletes the TRUNCATE state of an ftruncate(2).
 * Only the cache file is reported, fentry reports both. A depth count as for
 * link would need a probe at the syscall exit to reset it: after a missed
 * kretprobe it would stay up and lose every later truncate(2) of the thread.
 */
SEC("kprobe/vfs_truncate")
int BPF_KPROBE(kprobe__vfs_truncate)
{
    struct ebpf_events_state state = {};
    struct path *path;

    preempt_disable();
    if (ebpf_events_is_trusted_pid())
        goto out;

    if (FUNC_ARG_READ_PTREGS(path, vfs_truncate, path)) {
        bpf_printk("kprobe__vfs_truncate: error reading path\n");
        goto out;
    }

    state.vfs_truncate.path = path;
    ebpf_events_state__set(EBPF_EVENTS_STATE_VFS_TRUNCATE, &state);

out:
    preempt_enable();
    return 0;
}

SEC("fexit/vfs_truncate")
int BPF_PROG(fexit__vfs_truncate)
{
    struct path *path;
    int ret;

    preempt_disable();
    path = FUNC_ARG_READ(___type(path), vfs_truncate, path);
    ret  = FUNC_RET_READ(___type(ret), vfs_truncate);
    do_truncate__exit(path, ret);
    preempt_enable();

    return 0;
}

SEC("kretprobe/vfs_truncate")
int BPF_KRETPROBE(kretprobe__vfs_truncate, int ret)
{
    struct ebpf_events_state *state;
    struct path *path;

    preempt_disable();
    state = ebpf_events_state__get(EBPF_EVENTS_STATE_VFS_TRUNCATE);
    if (!state)
        goto out;

    path = state->vfs_truncate.path;
    ebpf_events_state__del(EBPF_EVENTS_STATE_VFS_TRUNCATE);
    do_truncate__exit(path, ret);

out:
    preempt_enable();
    return 0;
}

SEC("kprobe/vfs_write")
int BPF_KPROBE(kprobe__vfs_write, struct file *file)
{
    struct ebpf_events_state state = {};

    preempt_disable();
    if (ebpf_events_is_trusted_pid())
        goto out;

    state.write.path = path_from_file(file);
    ebpf_events_state__set(EBPF_EVENTS_STATE_WRITE, &state);
out:
    preempt_enable();
    return 0;
}

SEC("kprobe/vfs_writev")
int BPF_KPROBE(kprobe__vfs_writev, struct file *file)
{
    struct ebpf_events_state state = {};

    preempt_disable();
    if (ebpf_events_is_trusted_pid())
        goto out;

    state.writev.path = path_from_file(file);
    ebpf_events_state__set(EBPF_EVENTS_STATE_WRITEV, &state);

out:
    preempt_enable();
    return 0;
}

static void vfs_write__exit(struct path *path, ssize_t ret)
{
    if (ret <= 0)
        goto out;

    // Only writes to regular files are reported. This runs for every
    // successful write, so reject pipes, sockets, ttys and devices here,
    // before file_modify_event__emit() builds a whole event to find out.
    umode_t mode = BPF_CORE_READ(path, dentry, d_inode, i_mode);
    if (!S_ISREG(mode))
        goto out;

    if (ebpf_events_is_trusted_pid())
        goto out;

    file_modify_event__emit(EBPF_FILE_CHANGE_TYPE_CONTENT, path);

out:
    return;
}

SEC("fexit/vfs_write")
int BPF_PROG(
    fexit__vfs_write, struct file *file, const char *buf, size_t count, loff_t *pos, ssize_t ret)
{
    preempt_disable();
    vfs_write__exit(path_from_file(file), ret);
    preempt_enable();
    return 0;
}

SEC("fexit/vfs_writev")
int BPF_PROG(fexit__vfs_writev,
             struct file *file,
             const struct iovec *vec,
             unsigned long vlen,
             loff_t *pos,
             rwf_t flags,
             ssize_t ret)
{
    preempt_disable();
    vfs_write__exit(path_from_file(file), ret);
    preempt_enable();
    return 0;
}

SEC("kretprobe/vfs_write")
int BPF_KRETPROBE(kretprobe__vfs_write, ssize_t ret)
{
    struct ebpf_events_state *state;
    struct path *path;

    preempt_disable();
    state = ebpf_events_state__get(EBPF_EVENTS_STATE_WRITE);
    if (!state)
        goto out;

    path = state->write.path;
    ebpf_events_state__del(EBPF_EVENTS_STATE_WRITE);
    vfs_write__exit(path, ret);

out:
    preempt_enable();
    return 0;
}

SEC("kretprobe/vfs_writev")
int BPF_KRETPROBE(kretprobe__vfs_writev, ssize_t ret)
{
    struct ebpf_events_state *state;
    struct path *path;

    preempt_disable();
    state = ebpf_events_state__get(EBPF_EVENTS_STATE_WRITEV);
    if (!state)
        goto out;

    path = state->writev.path;
    ebpf_events_state__del(EBPF_EVENTS_STATE_WRITEV);
    vfs_write__exit(path, ret);

out:
    preempt_enable();
    return 0;
}

SEC("kprobe/chown_common")
int BPF_KPROBE(kprobe__chown_common, struct path *path, uid_t user, gid_t group)
{
    struct ebpf_events_state state = {};

    preempt_disable();
    if (ebpf_events_is_trusted_pid())
        goto out;
    state.chown.path               = path;
    ebpf_events_state__set(EBPF_EVENTS_STATE_CHOWN, &state);
out:
    preempt_enable();
    return 0;
}

static void chown_common__exit(struct path *path, int ret)
{
    if (ret)
        goto out;

    if (ebpf_events_is_trusted_pid())
        goto out;

    file_modify_event__emit(EBPF_FILE_CHANGE_TYPE_OWNER, path);

out:
    return;
}

SEC("fexit/chown_common")
int BPF_PROG(fexit__chown_common, struct path *path, uid_t user, gid_t group, int ret)
{
    preempt_disable();
    chown_common__exit(path, ret);
    preempt_enable();
    return 0;
}

SEC("kretprobe/chown_common")
int BPF_KRETPROBE(kretprobe__chown_common, int ret)
{
    struct ebpf_events_state *state;
    struct path *path;

    preempt_disable();
    state = ebpf_events_state__get(EBPF_EVENTS_STATE_CHOWN);
    if (!state)
        goto out;

    path = state->chown.path;
    ebpf_events_state__del(EBPF_EVENTS_STATE_CHOWN);
    chown_common__exit(path, ret);

out:
    preempt_enable();
    return 0;
}
