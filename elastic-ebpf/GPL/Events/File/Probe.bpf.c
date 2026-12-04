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
/* vfs_create */
DECL_FUNC_ARG(vfs_create, dentry);
DECL_FUNC_RET(vfs_create);
/* do_truncate */
DECL_FUNC_ARG(do_truncate, filp);
DECL_FUNC_RET(do_truncate);
/* vfs_truncate */
DECL_FUNC_ARG(vfs_truncate, path);
DECL_FUNC_RET(vfs_truncate);
/* do_file_open_root */
DECL_FUNC_RET(do_file_open_root);
/* notify_change */
DECL_FUNC_ARG(notify_change, dentry);
DECL_FUNC_RET(notify_change);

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

    state = ebpf_events_state__get(EBPF_EVENTS_STATE_MKNOD);
    if (state) {
        // Taken by each attempt: a failed vfs_create() (ESTALE, a broken
        // delegation) resets the state to INIT for the retry. Not inside
        // vfs_create(), where overlayfs calls it for the upper layer, nor
        // again before vfs_create(): a state that outlived its syscall would
        // take the upper mount of an overlayfs open(O_CREAT), which the check
        // of vfs_create__exit() then passes. A retry after an ESTALE lookup
        // keeps the first mount, and loses its event if it moved.
        if (state->mknod.depth > 0 || state->mknod.step != MKNOD_STATE_INIT)
            goto out;
        state->mknod.mnt  = mnt;
        state->mknod.step = MKNOD_STATE_MOUNT_SET;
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

// offset of a member of a create event from its mntns
#define TAIL_OFF(member)                                                                           \
    (offsetof(struct ebpf_file_create_event, member) -                                             \
     offsetof(struct ebpf_file_create_event, mntns))

// prepare a file event and send it to ringbuf.
// if devshm_only the event is only sent if the file path starts with /dev/shm
//
// EBPF_EVENT_FILE_MODIFY is sent as a struct ebpf_file_modify_event with
// `change_type`, the other types as a struct ebpf_file_create_event. The
// layouts only differ by change_type before mntns, so the fields from mntns on
// are written `shift` bytes further for a modify event. `shift` is computed
// without a branch: with a branch the verifier walks the path resolvers once
// per layout.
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
__noinline int prepare_and_send_file_event(u64 file,
                                           enum ebpf_event_type type,
                                           enum ebpf_file_change_type change_type,
                                           bool devshm_only)
{
    struct file *f = (struct file *)file;
    struct ebpf_file_modify_event *event;
    struct ebpf_varlen_fields_start *vl_fields;
    u32 shift;
    char *tail;

#define CREATE_OFF(m) offsetof(struct ebpf_file_create_event, m)
#define MODIFY_OFF(m) offsetof(struct ebpf_file_modify_event, m)
    _Static_assert(EBPF_EVENT_FILE_MODIFY == (1 << 10), "shift needs a new bit");
    _Static_assert(MODIFY_OFF(pids) == CREATE_OFF(pids) && MODIFY_OFF(creds) == CREATE_OFF(creds) &&
                       MODIFY_OFF(finfo) == CREATE_OFF(finfo),
                   "the layouts differ before change_type");
    _Static_assert(MODIFY_OFF(change_type) == CREATE_OFF(mntns) &&
                       MODIFY_OFF(mntns) == CREATE_OFF(mntns) + 4 &&
                       MODIFY_OFF(comm) == CREATE_OFF(comm) + 4 &&
                       MODIFY_OFF(vl_fields) == CREATE_OFF(vl_fields) + 4 &&
                       sizeof(struct ebpf_file_modify_event) ==
                           sizeof(struct ebpf_file_create_event) + 4,
                   "the layouts differ by more than the 4 bytes of change_type");
#undef CREATE_OFF
#undef MODIFY_OFF
    shift = (type & EBPF_EVENT_FILE_MODIFY) >> 8; // 4 for a modify event, else 0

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
    ebpf_file_info__fill(&event->finfo, p.dentry);
    // a create event has mntns here, overwritten below
    event->change_type = change_type;

    // where a create event has mntns, comm and the variable length fields
    tail = (char *)&event->change_type + shift;
    struct ebpf_namespace_info ns;
    ebpf_ns__fill(&ns, task);
    // mntns is at offset 138 or 142 of the packed layouts, 2-byte aligned:
    // copy it as bytes, a u32 store there is undefined
    __builtin_memcpy(tail, &ns.mnt_inonum, sizeof(u32));
    bpf_get_current_comm(tail + TAIL_OFF(comm), TASK_COMM_LEN);
    vl_fields = (struct ebpf_varlen_fields_start *)(tail + TAIL_OFF(vl_fields));

    // Variable length fields
    ebpf_vl_fields__init(vl_fields);
    struct ebpf_varlen_field *field;
    long size;

    // symlink_target_path
    field      = ebpf_vl_field__add(vl_fields, EBPF_VL_FIELD_SYMLINK_TARGET_PATH);
    char *link = BPF_CORE_READ(p.dentry, d_inode, i_link);
    size       = read_kernel_str_or_empty_str(field->data, PATH_MAX, link);
    ebpf_vl_field__set_size(vl_fields, field, size);

    // pids ss cgroup path
    field = ebpf_vl_field__add(vl_fields, EBPF_VL_FIELD_PIDS_SS_CGROUP_PATH);
    size  = ebpf_resolve_pids_ss_cgroup_path_to_string(field->data, task);
    ebpf_vl_field__set_size(vl_fields, field, size);

    // path
    field = ebpf_vl_field__add(vl_fields, EBPF_VL_FIELD_PATH);
    size  = ebpf_resolve_path_to_string(field->data, &p, task);
    ebpf_vl_field__set_size(vl_fields, field, size);

    // skip event if only /dev/shm files are wanted and the path does not start with it
    if (!devshm_only || (size >= (long)sizeof(DEVSHM_STRING) - 1 &&
                         is_equal_prefix(field->data, DEVSHM_STRING, sizeof(DEVSHM_STRING) - 1)))
        ebpf_ringbuf_write(&ringbuf, event,
                           (sizeof(struct ebpf_file_create_event) + shift + vl_fields->size) &
                               (EVENT_BUFFER_SIZE - 1),
                           0);

out:
    preempt_enable();
    return 0;
}

// Runs with preemption enabled, see prepare_and_send_file_event(); nothing
// here but that call touches per-cpu state. open_write_only sends the open for
// write event alone: the do_file_open_root() probes are loaded only for it,
// and must not make create, memfd and shmem events depend on that class.
static int do_filp_open__exit(struct file *f, bool open_write_only)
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
    // counts, by its inode and name.
    struct ebpf_events_state *fs_create = ebpf_events_state__get(EBPF_EVENTS_STATE_FS_CREATE);
    bool created                        = false;
    if (fs_create != NULL && fs_create->fs_create.inode == inode) {
        const void *name = fs_create->fs_create.name;
        created          = name == (void *)&de->d_name || name == BPF_CORE_READ(de, d_name.name);
    }
    if ((fmode & (fmode_t)0x100000 /* FMODE_CREATED */) || created) {
        // generate a file creation event
        if (!open_write_only)
            prepare_and_send_file_event(ebpf_ptr_to_scalar(f), EBPF_EVENT_FILE_CREATE,
                                        EBPF_FILE_CHANGE_TYPE_UNKNOWN, false);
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
                                            EBPF_FILE_CHANGE_TYPE_UNKNOWN, false);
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
            prepare_and_send_file_event(ebpf_ptr_to_scalar(f), EBPF_EVENT_FILE_MODIFY,
                                        EBPF_FILE_CHANGE_TYPE_OPEN_WRITE, false);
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
            prepare_and_send_file_event(ebpf_ptr_to_scalar(f), EBPF_EVENT_FILE_SHMEM_OPEN,
                                        EBPF_FILE_CHANGE_TYPE_UNKNOWN, true);
        }
    }

out:
    ebpf_events_state__del(EBPF_EVENTS_STATE_FS_CREATE);

    return 0;
}

// 4.18.x: fsnotify(to_tell, mask, data, data_is, file_name, cookie).
// fsnotify_create() and fsnotify_link() pass the inode as data with
// FSNOTIFY_EVENT_INODE, and the name of the new dentry as file_name: its
// d_name.name, or &d_name where file_name is a struct qstr * (RHEL 8.10). The
// open exit takes the state as a create only for the dentry it opened and its
// inode, the last FS_CREATE of the thread wins. On overlayfs a create notifies
// the upper dentry first and the overlay dentry last (lookup_open() after
// ->create()), and the opened file has the overlay dentry.
//
// fsnotify() runs for every access, modify and open, so the callers test
// FS_CREATE before anything else.
#define FSNOTIFY_FS_CREATE 0x100
static int fsnotify__enter(const void *data, int data_is, const void *file_name)
{
    struct ebpf_events_state state = {};

    if (data_is == 2) // FSNOTIFY_EVENT_INODE
        state.fs_create.inode = (struct inode *)data;
    else if (data_is == 1) // FSNOTIFY_EVENT_PATH
        state.fs_create.inode = BPF_CORE_READ((struct path *)data, dentry, d_inode);
    state.fs_create.name = file_name;
    ebpf_events_state__set(EBPF_EVENTS_STATE_FS_CREATE, &state);

    return 0;
}

SEC("kprobe/fsnotify")
int BPF_KPROBE(kprobe__fsnotify,
               struct inode *to_tell,
               u32 mask,
               const void *data,
               int data_is,
               const void *file_name,
               u32 cookie)
{
    int r;

    if (!(mask & FSNOTIFY_FS_CREATE))
        return 0;

    preempt_disable();
    r = fsnotify__enter(data, data_is, file_name);
    preempt_enable();

    return r;
}

// data and file_name are read through the context: the 4.18 verifier refuses a
// context load of the void * (and of an argument whose type changed).
SEC("fentry/fsnotify")
int BPF_PROG(fentry__fsnotify, struct inode *to_tell, u32 mask)
{
    const void *data = NULL, *file_name = NULL;
    u64 data_is      = 0;
    int r;

    if (!(mask & FSNOTIFY_FS_CREATE))
        return 0;

    bpf_probe_read_kernel(&data, sizeof(data), ctx + 2);
    bpf_probe_read_kernel(&data_is, sizeof(data_is), ctx + 3);
    bpf_probe_read_kernel(&file_name, sizeof(file_name), ctx + 4);

    preempt_disable();
    // data_is is an int, the upper half of its slot is undefined
    r = fsnotify__enter(data, (int)data_is, file_name);
    preempt_enable();

    return r;
}

// 4.18.x: an open starts with no create state, so the state the open exit
// reads is from an FS_CREATE of this open call. Without it, link(old, new)
// then an open of new in the same thread matches both the inode and the name,
// and the open was taken as a create. Loaded with the fsnotify probes.
static int open__enter(void)
{
    // a lookup takes no lock, a delete does: most opens have no state
    if (ebpf_events_state__get(EBPF_EVENTS_STATE_FS_CREATE) != NULL)
        ebpf_events_state__del(EBPF_EVENTS_STATE_FS_CREATE);

    return 0;
}

SEC("fentry/do_filp_open")
int BPF_PROG(fentry__do_filp_open)
{
    return open__enter();
}

SEC("kprobe/do_filp_open")
int BPF_KPROBE(kprobe__do_filp_open)
{
    return open__enter();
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
    return do_filp_open__exit(ret, false);
}

SEC("kretprobe/do_filp_open")
int BPF_KRETPROBE(kretprobe__do_filp_open, struct file *ret)
{
    return do_filp_open__exit(ret, false);
}

SEC("fexit/do_file_open")
int BPF_PROG(fexit__do_file_open,
             int dfd,
             struct filename *pathname,
             const struct open_flags *op,
             struct file *ret)
{
    return do_filp_open__exit(ret, false);
}

SEC("kretprobe/do_file_open")
int BPF_KRETPROBE(kretprobe__do_file_open, struct file *ret)
{
    return do_filp_open__exit(ret, false);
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

    return do_filp_open__exit(ret, true);
}

SEC("kretprobe/do_file_open_root")
int BPF_KRETPROBE(kretprobe__do_file_open_root, struct file *ret)
{
    return do_filp_open__exit(ret, true);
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

/* Same as do_unlinkat__exit(), see comment there. The 16 KiB scratch entry
 * goes too, do_renameat2__enter() sets it again. */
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
 * fsnotify(FS_CREATE), and on 4.18 that state is only reaped by the open
 * probe, so the next open of this thread would be reported as a create.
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

// The event is sent when the outermost vfs_link returns 0. The state stays
// after a failure, for a retry of do_linkat (stale NFS handle, broken
// delegation), and do_linkat__exit() deletes it in the end.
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

// old_mode and new_mode are those of a chmod, 0 for the other changes. A
// non-zero new_mode replaces the inode mode: it was read under the inode lock
// of the chmod, another chmod since can have changed the inode.
static void file_modify_event__emit(enum ebpf_file_change_type typ,
                                    struct path *path,
                                    umode_t old_mode,
                                    umode_t new_mode)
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
    if (new_mode != 0)
        event->finfo.mode = new_mode;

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

    // old_mode of a chmod, a variable length field so that the fixed part of
    // the event keeps the layout that earlier readers parse
    if (old_mode != 0) {
        u16 m = old_mode;

        // after strings of any length, the field can start at an odd address
        field = ebpf_vl_field__add(&event->vl_fields, EBPF_VL_FIELD_OLD_MODE);
        __builtin_memcpy(field->data, &m, sizeof(m));
        ebpf_vl_field__set_size(&event->vl_fields, field, sizeof(m));
    }

    ebpf_ringbuf_write(&ringbuf, event, EVENT_SIZE(event), 0);

out:
    return;
}

// The exit probes see the inode after the change, so the entry probes keep the
// mode from before it in the state.
static int chmod_common__enter(const struct path *path, umode_t mode)
{
    struct ebpf_events_state state = {};

    if (ebpf_events_is_trusted_pid()) {
        ebpf_events_state__del(EBPF_EVENTS_STATE_CHMOD);
        return 0;
    }

    // The modes are read under the inode lock, by the notify_change() probes
    state.chmod.path = (struct path *)path;
    state.chmod.mode = mode;
    ebpf_events_state__set(EBPF_EVENTS_STATE_CHMOD, &state);

    return 0;
}

// chmod_common() calls notify_change() under the inode lock: the mode read
// at its entry is the one the chmod changes, and the mode at its successful
// return the one it set. A chmod of the same file by another task, before the
// lock or after it, can't make them stale. Only for the dentry of the chmod:
// overlayfs calls notify_change() again for the upper file, inside the first
// one. A retry after a broken delegation calls it again, the last one wins.
static int notify_change__enter(struct dentry *dentry)
{
    struct ebpf_events_state *state;
    struct path *path;

    state = ebpf_events_state__get(EBPF_EVENTS_STATE_CHMOD);
    if (!state)
        return 0;
    // kprobe: count the calls inside the chmod's one, its return is the
    // one that brings the count back to zero
    if (state->chmod.nc_depth > 0) {
        state->chmod.nc_depth++;
        return 0;
    }
    // a local: CO-RE can't relocate a field of our own state
    path = state->chmod.path;
    if (BPF_CORE_READ(path, dentry) != dentry)
        return 0;
    state->chmod.old_mode = BPF_CORE_READ(dentry, d_inode, i_mode);
    state->chmod.new_mode = 0;
    state->chmod.locked   = 1;
    state->chmod.nc_depth = 1;

    return 0;
}

static void notify_change__set_new_mode(struct ebpf_events_state *state, int ret)
{
    struct path *path = state->chmod.path;

    if (ret == 0)
        state->chmod.new_mode = BPF_CORE_READ(path, dentry, d_inode, i_mode);
}

SEC("fentry/notify_change")
int BPF_PROG(fentry__notify_change)
{
    struct dentry *dentry;

    dentry = FUNC_ARG_READ(___type(dentry), notify_change, dentry);
    preempt_disable();
    notify_change__enter(dentry);
    preempt_enable();

    return 0;
}

// The fexit has the dentry, no need to count the calls.
SEC("fexit/notify_change")
int BPF_PROG(fexit__notify_change)
{
    struct ebpf_events_state *state;
    struct dentry *dentry;
    struct path *path;
    int ret;

    dentry = FUNC_ARG_READ(___type(dentry), notify_change, dentry);
    ret    = FUNC_RET_READ(___type(ret), notify_change);
    preempt_disable();
    state = ebpf_events_state__get(EBPF_EVENTS_STATE_CHMOD);
    if (state) {
        path = state->chmod.path;
        if (BPF_CORE_READ(path, dentry) == dentry) {
            state->chmod.nc_depth = 0;
            notify_change__set_new_mode(state, ret);
        }
    }
    preempt_enable();

    return 0;
}

SEC("kprobe/notify_change")
int BPF_KPROBE(kprobe__notify_change)
{
    struct dentry *dentry;

    if (FUNC_ARG_READ_PTREGS(dentry, notify_change, dentry)) {
        bpf_printk("kprobe__notify_change: error reading dentry\n");
        return 0;
    }
    preempt_disable();
    notify_change__enter(dentry);
    preempt_enable();

    return 0;
}

SEC("kretprobe/notify_change")
int BPF_KRETPROBE(kretprobe__notify_change, int ret)
{
    struct ebpf_events_state *state;

    preempt_disable();
    state = ebpf_events_state__get(EBPF_EVENTS_STATE_CHMOD);
    if (state && state->chmod.nc_depth > 0 && --state->chmod.nc_depth == 0)
        notify_change__set_new_mode(state, ret);
    preempt_enable();

    return 0;
}

SEC("fentry/chmod_common")
int BPF_PROG(fentry__chmod_common, const struct path *path, umode_t mode)
{
    int r;

    preempt_disable();
    r = chmod_common__enter(path, mode);
    preempt_enable();

    return r;
}

SEC("kprobe/chmod_common")
int BPF_KPROBE(kprobe__chmod_common, const struct path *path, umode_t mode)
{
    int r;

    preempt_disable();
    r = chmod_common__enter(path, mode);
    preempt_enable();

    return r;
}

// The modes before and after the chmod, both read under the inode lock by the
// notify_change() probes. If a probe missed its part, as a kretprobe of the
// fallback can, both are 0: the event has an unknown old_mode and the inode
// mode at the exit, which a later chmod of the file can have changed. No mode
// is guessed from the request, a filesystem can ignore part of it.
static void chmod_common__modes(struct ebpf_events_state *state,
                                umode_t *old_mode,
                                umode_t *new_mode)
{
    if (state->chmod.locked && state->chmod.new_mode != 0) {
        *old_mode = state->chmod.old_mode;
        *new_mode = state->chmod.new_mode;
    } else {
        *old_mode = 0;
        *new_mode = 0;
    }
}

static void chmod_common__exit(struct path *path, int ret, umode_t old_mode, umode_t new_mode)
{
    if (ret)
        goto out;

    if (ebpf_events_is_trusted_pid())
        goto out;

    file_modify_event__emit(EBPF_FILE_CHANGE_TYPE_PERMISSIONS, path, old_mode, new_mode);

out:
    return;
}

SEC("fexit/chmod_common")
int BPF_PROG(fexit__chmod_common, const struct path *path, umode_t mode, int ret)
{
    struct ebpf_events_state *state;
    umode_t old_mode = 0, new_mode = 0;

    preempt_disable();
    // No state if the entry probe was not there yet, the modes are then
    // unknown (0).
    state = ebpf_events_state__get(EBPF_EVENTS_STATE_CHMOD);
    if (state) {
        chmod_common__modes(state, &old_mode, &new_mode);
        ebpf_events_state__del(EBPF_EVENTS_STATE_CHMOD);
    }
    chmod_common__exit((struct path *)path, ret, old_mode, new_mode);
    preempt_enable();
    return 0;
}

SEC("kretprobe/chmod_common")
int BPF_KRETPROBE(kretprobe__chmod_common, int ret)
{
    struct ebpf_events_state *state;
    struct path *path;
    umode_t old_mode, new_mode;

    preempt_disable();
    state = ebpf_events_state__get(EBPF_EVENTS_STATE_CHMOD);
    if (!state)
        goto out;

    path     = state->chmod.path;
    chmod_common__modes(state, &old_mode, &new_mode);
    ebpf_events_state__del(EBPF_EVENTS_STATE_CHMOD);
    chmod_common__exit(path, ret, old_mode, new_mode);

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

    file_modify_event__emit(EBPF_FILE_CHANGE_TYPE_CONTENT, path, 0, 0);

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

    file_modify_event__emit(EBPF_FILE_CHANGE_TYPE_CONTENT, path, 0, 0);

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

    file_modify_event__emit(EBPF_FILE_CHANGE_TYPE_OWNER, path, 0, 0);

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

// Threads with an MKNOD state, so that raw_tracepoint__mknod_sys_exit(), which
// runs at every syscall exit, skips the state lookup while there are none. It
// can only drift up, when the LRU map evicts a state: that costs lookups.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u64);
} mknod_armed SEC(".maps");

static void mknod_armed__add(u64 v)
{
    u32 zero = 0;
    u64 *n   = bpf_map_lookup_elem(&mknod_armed, &zero);

    // Relaxed with the result unused compiles to BPF_XADD, lock +=, that
    // 4.18 has. __sync_fetch_and_add() compiles to atomic_fetch_add with
    // -mcpu=v3, the default of clang 20, and kernels before 5.12 reject it.
    if (n)
        (void)__atomic_fetch_add(n, v, __ATOMIC_RELAXED);
}

/*
 * mknod(2) of a regular file, or with no file type, calls vfs_create() and
 * never opens the file, so the open probe does not see the create. The state
 * machine is the one of unlink: do_mknodat (filename_mknodat on 7.0) sets the
 * state, mnt_want_write stores the mount and vfs_create the dentry. A FIFO, a
 * device or a socket goes through vfs_mknod() and gives no event.
 */
static int do_mknodat__enter()
{
    struct ebpf_events_state state = {};
    state.mknod.step               = MKNOD_STATE_INIT;

    if (ebpf_events_is_trusted_pid())
        return 0;
    if (ebpf_events_state__get(EBPF_EVENTS_STATE_MKNOD) == NULL)
        mknod_armed__add(1);
    ebpf_events_state__set(EBPF_EVENTS_STATE_MKNOD, &state);
    return 0;
}

SEC("fentry/do_mknodat")
int BPF_PROG(fentry__do_mknodat)
{
    int r;

    preempt_disable();
    r = do_mknodat__enter();
    preempt_enable();

    return r;
}

SEC("kprobe/do_mknodat")
int BPF_KPROBE(kprobe__do_mknodat)
{
    int r;

    preempt_disable();
    r = do_mknodat__enter();
    preempt_enable();

    return r;
}

SEC("fentry/filename_mknodat")
int BPF_PROG(fentry__filename_mknodat)
{
    int r;

    preempt_disable();
    r = do_mknodat__enter();
    preempt_enable();

    return r;
}

SEC("kprobe/filename_mknodat")
int BPF_KPROBE(kprobe__filename_mknodat)
{
    int r;

    preempt_disable();
    r = do_mknodat__enter();
    preempt_enable();

    return r;
}

// Fallback where do_mknodat can't be probed, static and maybe inlined on 5.11
// to 5.14. These are kprobes on the syscall wrappers, not the syscall
// tracepoints: kernels with "tracing: perf: Fix stale head for perf syscall
// tracing" (Ubuntu 7.0) drop most sys_enter events of calls with a user
// pointer, see ksyscall__memfd_create(). Compat (32-bit) calls go through the
// __ia32_sys_ wrappers below. raw_tracepoint__mknod_sys_exit() ends the state.
SEC("ksyscall/mknodat")
int BPF_KSYSCALL(ksyscall__mknodat)
{
    int r;

    preempt_disable();
    r = do_mknodat__enter();
    preempt_enable();

    return r;
}

SEC("ksyscall/mknod")
int BPF_KSYSCALL(ksyscall__mknod)
{
    int r;

    preempt_disable();
    r = do_mknodat__enter();
    preempt_enable();

    return r;
}

// Ends the mknod: fexit in fentry mode with the function hook, else
// raw_tracepoint__mknod_sys_exit(). On 4.18, also the FS_CREATE state that
// mknod raises for every file type. Known gap: fexit can be skipped under
// recursion and a probe attached before its exit runs without it, leaving the
// state; mnt_want_write__enter() keeps a later operation from pairing it with
// a mount of another filesystem, a create on its own filesystem still passes.
static int do_mknodat__exit()
{
    if (ebpf_events_state__del(EBPF_EVENTS_STATE_MKNOD) == 0)
        mknod_armed__add(-1);
    ebpf_events_state__del(EBPF_EVENTS_STATE_FS_CREATE);
    return 0;
}

SEC("fexit/do_mknodat")
int BPF_PROG(fexit__do_mknodat)
{
    int r;

    preempt_disable();
    r = do_mknodat__exit();
    preempt_enable();

    return r;
}

SEC("fexit/filename_mknodat")
int BPF_PROG(fexit__filename_mknodat)
{
    int r;

    preempt_disable();
    r = do_mknodat__exit();
    preempt_enable();

    return r;
}

// 32-bit tasks on x86_64 enter through these wrappers, the ksyscall programs
// above only attach to the native ones. Loaded with them, when kallsyms has
// the wrappers.
SEC("kprobe/__ia32_sys_mknodat")
int BPF_KPROBE(kprobe__ia32_sys_mknodat)
{
    int r;

    preempt_disable();
    r = do_mknodat__enter();
    preempt_enable();

    return r;
}

SEC("kprobe/__ia32_sys_mknod")
int BPF_KPROBE(kprobe__ia32_sys_mknod)
{
    int r;

    preempt_disable();
    r = do_mknodat__enter();
    preempt_enable();

    return r;
}

// Clear state at the syscall boundary when the entry hook is a kprobe.
// A kretprobe can miss the return when it runs out of instances. The raw
// tracepoint sees compat syscalls and has no kretprobe instance limit.
SEC("raw_tracepoint/sys_exit")
int BPF_PROG(raw_tracepoint__mknod_sys_exit, const struct pt_regs *regs)
{
#if defined(__TARGET_ARCH_x86)
    // x86-64 mknod/mknodat (including x32), i386 mknod/mknodat.
    u32 nr = (u32)BPF_CORE_READ(regs, orig_ax) & ~0x40000000U;
    if (nr != 133 && nr != 259 && nr != 14 && nr != 297)
        return 0;
#elif defined(__TARGET_ARCH_arm64)
    // AArch64 mknodat, AArch32 mknod/mknodat.
    int nr = BPF_CORE_READ(regs, syscallno);
    if (nr != 33 && nr != 14 && nr != 324)
        return 0;
#endif

    // Syscall numbers overlap between ABIs (ia32 mknod is rt_sigprocmask on
    // x86_64): most of these exits are not a mknod with a state.
    u32 zero = 0;
    u64 *armed = bpf_map_lookup_elem(&mknod_armed, &zero);
    if (armed == NULL || *armed == 0)
        return 0;

    preempt_disable();
    // Clear FS_CREATE only when an mknod entry probe armed this thread,
    // including after a CREATE.
    if (ebpf_events_state__get(EBPF_EVENTS_STATE_MKNOD))
        do_mknodat__exit();
    preempt_enable();
    return 0;
}

// A vfs_create() without the state is not a mknod: overlayfs calls it for an
// open(O_CREAT), which the open probe reports.
static int vfs_create__enter(struct dentry *de)
{
    struct ebpf_events_state *state = ebpf_events_state__get(EBPF_EVENTS_STATE_MKNOD);
    if (!state || state->mknod.step == MKNOD_STATE_INIT || state->mknod.step == MKNOD_STATE_DONE)
        goto out;

    // The outer call, or a retry of do_mknodat after a failed one (stale NFS
    // handle). overlayfs calls vfs_create() again inside the first, for the
    // file in the upper layer: only count it.
    if (state->mknod.depth == 0) {
        state->mknod.de   = de;
        state->mknod.step = MKNOD_STATE_DENTRY_SET;
    }
    state->mknod.depth++;

out:
    return 0;
}

SEC("fentry/vfs_create")
int BPF_PROG(fentry__vfs_create)
{
    struct dentry *de;
    int r;

    preempt_disable();
    de = FUNC_ARG_READ(___type(de), vfs_create, dentry);
    r  = vfs_create__enter(de);
    preempt_enable();

    return r;
}

SEC("kprobe/vfs_create")
int BPF_KPROBE(kprobe__vfs_create)
{
    struct dentry *de;
    int r;

    preempt_disable();
    r = 0;
    if (FUNC_ARG_READ_PTREGS(de, vfs_create, dentry)) {
        bpf_printk("kprobe__vfs_create: error reading dentry\n");
        goto out;
    }

    r = vfs_create__enter(de);
out:
    preempt_enable();
    return r;
}

// Send CREATE when the outer vfs_create() returns 0 and the dentry has the
// new inode. Keep the syscall state until the outer call ends.
static int vfs_create__exit(int ret)
{
    struct ebpf_events_state *state = ebpf_events_state__get(EBPF_EVENTS_STATE_MKNOD);
    if (!state || state->mknod.step != MKNOD_STATE_DENTRY_SET || state->mknod.depth == 0)
        goto out;
    state->mknod.depth--;
    if (state->mknod.depth > 0)
        goto out;

    struct dentry *de    = state->mknod.de;
    struct vfsmount *mnt = state->mknod.mnt;
    state->mknod.de      = NULL;
    state->mknod.mnt     = NULL;
    state->mknod.step    = ret == 0 ? MKNOD_STATE_DONE : MKNOD_STATE_INIT;
    if (ret != 0 || BPF_CORE_READ(de, d_sb) != BPF_CORE_READ(mnt, mnt_sb))
        goto out;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    struct ebpf_file_create_event *event = get_event_buffer();
    if (!event) {
        bpf_printk("vfs_create__exit: failed to reserve event\n");
        goto out;
    }

    event->hdr.type = EBPF_EVENT_FILE_CREATE;
    event->hdr.ts   = bpf_ktime_get_boot_ns();
    ebpf_pid_info__fill(&event->pids, task);
    ebpf_cred_info__fill(&event->creds, task);

    struct path p;
    p.dentry = de;
    p.mnt    = mnt;
    struct ebpf_namespace_info ns;
    ebpf_ns__fill(&ns, task);
    event->mntns = ns.mnt_inonum;
    bpf_get_current_comm(event->comm, TASK_COMM_LEN);
    ebpf_file_info__fill(&event->finfo, p.dentry);

    // Variable length fields
    ebpf_vl_fields__init(&event->vl_fields);
    struct ebpf_varlen_field *field;
    long size;

    // path, a single resolver call in this program, as in vfs_unlink__exit()
    field = ebpf_vl_field__add(&event->vl_fields, EBPF_VL_FIELD_PATH);
    size  = ebpf_resolve_path_to_string(field->data, &p, task);
    ebpf_vl_field__set_size(&event->vl_fields, field, size);

    // symlink_target_path
    field      = ebpf_vl_field__add(&event->vl_fields, EBPF_VL_FIELD_SYMLINK_TARGET_PATH);
    char *link = BPF_CORE_READ(p.dentry, d_inode, i_link);
    size       = read_kernel_str_or_empty_str(field->data, PATH_MAX, link);
    ebpf_vl_field__set_size(&event->vl_fields, field, size);

    // pids ss cgroup path
    field = ebpf_vl_field__add(&event->vl_fields, EBPF_VL_FIELD_PIDS_SS_CGROUP_PATH);
    size  = ebpf_resolve_pids_ss_cgroup_path_to_string(field->data, task);
    ebpf_vl_field__set_size(&event->vl_fields, field, size);

    ebpf_ringbuf_write(&ringbuf, event, EVENT_SIZE(event), 0);

out:
    return 0;
}

SEC("fexit/vfs_create")
int BPF_PROG(fexit__vfs_create)
{
    int ret, r;

    preempt_disable();
    ret = FUNC_RET_READ(___type(ret), vfs_create);
    r   = vfs_create__exit(ret);
    preempt_enable();

    return r;
}

SEC("kretprobe/vfs_create")
int BPF_KRETPROBE(kretprobe__vfs_create, int ret)
{
    int r;

    preempt_disable();
    r = vfs_create__exit(ret);
    preempt_enable();

    return r;
}
