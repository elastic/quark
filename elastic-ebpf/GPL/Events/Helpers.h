// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause

/*
 * Copyright (C) 2021 Elasticsearch BV
 *
 * This software is dual-licensed under the BSD 2-Clause and GPL v2 licenses.
 * You may choose either one of them if you use this software.
 */

/*      $OpenBSD: strncmp.c,v 1.11 2014/06/10 04:16:57 deraadt Exp $    */

/*
 * Copyright (c) 1989 The Regents of the University of California.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#ifndef EBPF_EVENTPROBE_HELPERS_H
#define EBPF_EVENTPROBE_HELPERS_H

#include "EbpfEventProto.h"
#include "vmlinux_extra.h"

const volatile int consumer_pid = 0;

#define MEMFD_STRING "memfd:"
#define TMPFS_STRING "tmpfs"
#define DEVSHM_STRING "/dev/shm"

#if BPF_DEBUG_TRACE == 0
#undef bpf_printk
#define bpf_printk(fmt, ...)
#endif

// Compiler barrier, used to prevent compile-time insns reordering and optimizations.
#define barrier() asm volatile("" ::: "memory")

// Pass a kernel pointer to a global BPF function as a scalar.
//
// A global function (non-static, __noinline) is verified once, on its own,
// instead of once per call site and per path leading to it, which is what
// keeps a hook with several emit paths under BPF_COMPLEXITY_LIMIT_INSNS: one
// walk of the path resolvers costs ~200k instructions on RHEL 8's 4.18. The
// price is the argument contract: the function is checked without knowing its
// callers, so what a parameter may hold is fixed by its type. A scalar
// parameter is accepted by every verifier. Passing a kernel pointer as a
// pointer needs per-verifier support for typed pointer arguments (BTF-typed
// args, later __arg_trusted), which the oldest verifier we load on, RHEL 8's
// 4.18, rejects outright ("Caller passes invalid args"). Every access to such
// a pointer already goes through bpf_probe_read_kernel() via BPF_CORE_READ,
// which takes any value, so it travels as a u64 and the code is the same on
// every kernel.
//
// A cast alone does not change what the verifier knows about a register, hence
// the read of the pointer's own stack slot: a helper wrote it, so what comes
// back is an unknown scalar.
//
// Two more rules for the global function itself: it must return a scalar, and
// it may not be called with preemption disabled on verifiers from 6.10 (where
// bpf_preempt_disable() appeared) to 6.14 (before the sleepability analysis
// that allows it), so it disables preemption for its own per-cpu state and
// the caller keeps it enabled.
static __always_inline u64 ebpf_ptr_to_scalar(const void *ptr)
{
    u64 v = 0;

    bpf_probe_read_kernel(&v, sizeof(v), &ptr);
    return v;
}

#define DECL_FUNC_ARG(func, arg) const volatile int arg__##func##__##arg##__ = 0;
#define FUNC_ARG_READ(type, func, arg)                                                             \
    ({                                                                                             \
        type _ret;                                                                                 \
        bpf_core_read(&_ret, sizeof(_ret), ctx + arg__##func##__##arg##__);                        \
        _ret;                                                                                      \
    })

/*
 * Reads argument `arg` of `func` from the struct pt_regs of a kprobe, the
 * kprobe counterpart of FUNC_ARG_READ(). Which register holds the argument is
 * only known at load time (probe_fill_relos()), hence the switch.
 *
 * The register is read with bpf_probe_read_kernel(), PT_REGS_PARMn_CORE(),
 * not loaded from the context. The verifier only accepts a context load with
 * the offset in the load instruction itself, and clang 20 and 21 (not 19 and
 * older) merge the five loads of the switch into one load from the context
 * plus the offset the switch picked:
 *
 *  r1 = 96                     # offset of the register, picked by the switch
 *  r6 += r1                    # r6 = ctx
 *  r1 = *(u64 *)(r6 +0)
 *  dereference of modified ctx ptr R6 off=96 disallowed
 *
 * The source argument of bpf_probe_read_kernel() is ARG_ANYTHING, so the
 * verifier accepts any register contents there. The old approach needed clang
 * to emit a specific instruction shape, and the volatile temporary stopped
 * forcing it with clang 20.
 */
#define FUNC_ARG_READ_PTREGS(dst, func, arg)                                                       \
    ({                                                                                             \
        int ret = 0;                                                                               \
        switch (arg__##func##__##arg##__) {                                                        \
        case 0:                                                                                    \
            dst = (typeof(dst))PT_REGS_PARM1_CORE(ctx);                                            \
            break;                                                                                 \
        case 1:                                                                                    \
            dst = (typeof(dst))PT_REGS_PARM2_CORE(ctx);                                            \
            break;                                                                                 \
        case 2:                                                                                    \
            dst = (typeof(dst))PT_REGS_PARM3_CORE(ctx);                                            \
            break;                                                                                 \
        case 3:                                                                                    \
            dst = (typeof(dst))PT_REGS_PARM4_CORE(ctx);                                            \
            break;                                                                                 \
        case 4:                                                                                    \
            dst = (typeof(dst))PT_REGS_PARM5_CORE(ctx);                                            \
            break;                                                                                 \
        default:                                                                                   \
            ret = -1;                                                                              \
        };                                                                                         \
        ret;                                                                                       \
    })

// value is replaced later by `probe_fill_relos()`
#define DECL_FUNC_RET(func) const volatile int ret__##func##__ = 0;
#define FUNC_RET_READ(type, func)                                                                  \
    ({                                                                                             \
        type _ret;                                                                                 \
        bpf_core_read(&_ret, sizeof(_ret), ctx + ret__##func##__);                                 \
        _ret;                                                                                      \
    })

#define DECL_FUNC_ARG_EXISTS(func, arg) const volatile bool exists__##func##__##arg##__ = false;
#define FUNC_ARG_EXISTS(func, arg) exists__##func##__##arg##__

#define DECL_FIELD_OFFSET(struct, field) const volatile int off__##struct##__##field##__ = 0;
#define FIELD_OFFSET(struct, field) off__##struct##__##field##__

/*
 * Syscall argument n at a tracepoint/syscalls/sys_enter_* program, and the
 * return value at sys_exit_*. Relocated against struct syscall_tp_t, the
 * layout the kernel actually hands us, with struct syscall_trace_{enter,exit}
 * as the fallback for a BTF that lacks the function-local type; see
 * vmlinux_extra.h for why the two can disagree. Never restate the record
 * layout in C, the offsets are not stable across kernels.
 *
 * The reads go through bpf_probe_read_kernel() rather than the context
 * pointer on purpose: perf_event_set_bpf_prog() rejects a program whose
 * direct context accesses reach past the size of the format record, and on
 * the kernels where the layouts diverge the last argument lives past it.
 */
#define SYSCALL_ENTER_ARG(ctx, n)                                                                  \
    ({                                                                                             \
        unsigned long _arg;                                                                        \
        if (bpf_core_field_exists(struct syscall_tp_t___enter, args))                              \
            _arg = BPF_CORE_READ((struct syscall_tp_t___enter *)(ctx), args[n]);                   \
        else                                                                                       \
            _arg = BPF_CORE_READ((struct syscall_trace_enter *)(ctx), args[n]);                    \
        _arg;                                                                                      \
    })

#define SYSCALL_EXIT_RET(ctx)                                                                      \
    ({                                                                                             \
        long _ret;                                                                                 \
        if (bpf_core_field_exists(struct syscall_tp_t___exit, ret))                                \
            _ret = BPF_CORE_READ((struct syscall_tp_t___exit *)(ctx), ret);                        \
        else                                                                                       \
            _ret = BPF_CORE_READ((struct syscall_trace_exit *)(ctx), ret);                         \
        _ret;                                                                                      \
    })

// From linux/err.h
#define MAX_ERRNO 4095

// From include/linux/tty_driver.h
#define OLD_TTY_DRIVER_TYPE_PTY 0x0004
#define OLD_PTY_TYPE_MASTER 0x0001

// From include/uapi/asm-generic/termbits.h
#define ECHO 0x00008

static bool IS_ERR_OR_NULL(const void *ptr)
{
    return (!ptr) || (unsigned long)ptr >= (unsigned long)-MAX_ERRNO;
}

// Wrapper around bpf_probe_read_kernel_str that reads an empty string upon a read failure
static long read_kernel_str_or_empty_str(void *dst, int size, const void *unsafe_ptr)
{
    long ret = bpf_probe_read_kernel_str(dst, size, unsafe_ptr);
    if (ret < 0) {
        ((char *)dst)[0] = '\0';
        return 1;
    }

    return ret;
}

// These should be kept _well_ under half the size of the event_buffer_map or
// the verifier will be unhappy due to bounds checks. Putting a cap on these
// things also prevents any one process from DoS'ing and filling up the
// ringbuffer with super rapid-fire events.
#define ARGV_MAX 20480u
#define ENV_MAX 40960u

// How much of an environment userspace keeps, quark_queue_attr.max_env, zero
// for none.
const volatile u32 env_max = ENV_MAX;

static long ebpf_argv__fill(char *buf, const struct task_struct *task)
{
    unsigned long start, end;
    u32 size;

    start = BPF_CORE_READ(task, mm, arg_start);
    end   = BPF_CORE_READ(task, mm, arg_end);

    /* Make sure we NUL terminate if we bail */
    buf[0] = 0;

    if (start >= end)
	    return 1;

    /*
     * Make sure we never narrow a 64bit to 32bit, in older kernels, 5.10,
     * depending on the code clang-20+ emits, we might end up narrowing the
     * computation, which makes the verifier lose track of bounds.
     */
    size = (u32)(end - start);
    if (size == 0)
            return 1;
    size = size > ARGV_MAX ? ARGV_MAX : size;

    bpf_probe_read_user(buf, size, (void *)start);

    // Prevent final arg from being unterminated if buf is too small for args
    buf[size - 1] = '\0';

    return size;
}

static long ebpf_env__fill(char *buf, const struct task_struct *task)
{
    unsigned long start, end;
    u32 size;

    start = BPF_CORE_READ(task, mm, env_start);
    end   = BPF_CORE_READ(task, mm, env_end);

    /* Make sure we NUL terminate if we bail */
    buf[0] = 0;

    if (start >= end)
	    return 1;

    /*
     * Make sure we never narrow a 64bit to 32bit, in older kernels, 5.10,
     * depending on the code clang-20+ emits, we might end up narrowing the
     * computation, which makes the verifier lose track of bounds.
     */
    size = (u32)(end - start);
    /*
     * Clamp to what userspace keeps first and to the constant last: env_max
     * is not a known value to every verifier, ENV_MAX is the bound it needs.
     */
    size = size > env_max ? env_max : size;
    size = size > ENV_MAX ? ENV_MAX : size;
    if (size == 0)
            return 1;

    bpf_probe_read_user(buf, size, (void *)start);

    // Prevent final env from being unterminated if buf is too small for envs
    buf[size - 1] = '\0';

    return size;
}

static void ebpf_tty_dev__fill(struct ebpf_tty_dev *tty_dev, const struct tty_struct *tty)
{
    tty_dev->major = BPF_CORE_READ(tty, driver, major);
    tty_dev->minor = BPF_CORE_READ(tty, driver, minor_start);
    tty_dev->minor += BPF_CORE_READ(tty, index);

    struct winsize winsize     = BPF_CORE_READ(tty, winsize);
    struct ebpf_tty_winsize ws = {};
    ws.rows                    = winsize.ws_row;
    ws.cols                    = winsize.ws_col;
    tty_dev->winsize           = ws;

    struct ktermios termios   = BPF_CORE_READ(tty, termios);
    struct ebpf_tty_termios t = {};
    t.c_iflag                 = termios.c_iflag;
    t.c_oflag                 = termios.c_oflag;
    t.c_lflag                 = termios.c_lflag;
    t.c_cflag                 = termios.c_cflag;
    tty_dev->termios          = t;
}

static void ebpf_ctty__fill(struct ebpf_tty_dev *ctty, const struct task_struct *task)
{
    struct tty_struct *tty = BPF_CORE_READ(task, signal, tty);
    ebpf_tty_dev__fill(ctty, tty);
}

// Start time of the thread group, in CLOCK_BOOTTIME like the event
// timestamps (bpf_ktime_get_boot_ns()) and /proc/<pid>/stat starttime.
// task_struct.start_time is CLOCK_MONOTONIC, which stops during suspend: a
// process started after the host slept would read as started earlier by
// the total time asleep since boot. The field was real_start_time before 5.5.
static u64 ebpf_task_start_boottime(const struct task_struct *task)
{
    const struct task_struct *leader = BPF_CORE_READ(task, group_leader);

    if (bpf_core_field_exists(leader->start_boottime))
        return BPF_CORE_READ(leader, start_boottime);

    return BPF_CORE_READ((const struct task_struct___pre_5_5 *)leader, real_start_time);
}

static void ebpf_pid_info__fill(struct ebpf_pid_info *pi, const struct task_struct *task)
{
    int e_pgid, e_sid;

    if (bpf_core_enum_value_exists(enum pid_type, PIDTYPE_PGID))
        e_pgid = bpf_core_enum_value(enum pid_type, PIDTYPE_PGID);
    else
        e_pgid = PIDTYPE_PGID;
    if (bpf_core_enum_value_exists(enum pid_type, PIDTYPE_SID))
        e_sid = bpf_core_enum_value(enum pid_type, PIDTYPE_SID);
    else
        e_sid = PIDTYPE_SID;
    pi->tid           = BPF_CORE_READ(task, pid);
    pi->tgid          = BPF_CORE_READ(task, tgid);
    pi->ppid          = BPF_CORE_READ(task, group_leader, real_parent, tgid);
    pi->pgid          = BPF_CORE_READ(task, group_leader, signal, pids[e_pgid], numbers[0].nr);
    pi->sid           = BPF_CORE_READ(task, group_leader, signal, pids[e_sid], numbers[0].nr);
    pi->start_time_ns = ebpf_task_start_boottime(task);
}

static void ebpf_cred_info__fill(struct ebpf_cred_info *ci, const struct task_struct *task)
{
    ci->ruid = BPF_CORE_READ(task, cred, uid.val);
    ci->euid = BPF_CORE_READ(task, cred, euid.val);
    ci->suid = BPF_CORE_READ(task, cred, suid.val);
    ci->rgid = BPF_CORE_READ(task, cred, gid.val);
    ci->egid = BPF_CORE_READ(task, cred, egid.val);
    ci->sgid = BPF_CORE_READ(task, cred, sgid.val);

    // This check is to determine when the kernel_cap_t definition changed.
    //
    // Previously it was:
    // typedef struct kernel_cap_struct {
    //    __u32 cap[_KERNEL_CAPABILITY_U32S];
    // } kernel_cap_t;
    //
    // Currently it is:
    // typedef struct { u64 val; } kernel_cap_t;
    //
    // See https://github.com/torvalds/linux/commit/f122a08b197d076ccf136c73fae0146875812a88
    //
    if (bpf_core_field_exists(task->cred->cap_permitted.cap)) {
        kernel_cap_t dest;

        dest.cap[0]       = 0;
        dest.cap[1]       = 0;
        dest              = BPF_CORE_READ(task, cred, cap_permitted);
        ci->cap_permitted = (((u64)dest.cap[1]) << 32) + dest.cap[0];

        dest.cap[0]       = 0;
        dest.cap[1]       = 0;
        dest              = BPF_CORE_READ(task, cred, cap_effective);
        ci->cap_effective = (((u64)dest.cap[1]) << 32) + dest.cap[0];
    } else {
        const struct cred *cred = BPF_CORE_READ(task, cred);
        const void *cap         = NULL;

        struct new_kernel_cap_struct {
            u64 val;
        } dest;

        dest.val = 0;
        cap      = &cred->cap_permitted;
        bpf_core_read(&dest, sizeof(struct new_kernel_cap_struct), cap);
        ci->cap_permitted = dest.val;

        dest.val = 0;
        cap      = &cred->cap_effective;
        bpf_core_read(&dest, sizeof(struct new_kernel_cap_struct), cap);
        ci->cap_effective = dest.val;
    }
}

static void ebpf_comm__fill(char *comm, size_t len, const struct task_struct *task)
{
    read_kernel_str_or_empty_str(comm, len, BPF_CORE_READ(task, comm));
}

static void ebpf_ns__fill(struct ebpf_namespace_info *nsi, const struct task_struct *task)
{
    struct pid *pid;
    int pid_level;

    nsi->uts_inonum    = BPF_CORE_READ(task, nsproxy, uts_ns, ns.inum);
    nsi->ipc_inonum    = BPF_CORE_READ(task, nsproxy, ipc_ns, ns.inum);
    nsi->mnt_inonum    = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
    nsi->net_inonum    = BPF_CORE_READ(task, nsproxy, net_ns, ns.inum);
    nsi->cgroup_inonum = BPF_CORE_READ(task, nsproxy, cgroup_ns, ns.inum);
    nsi->time_inonum   = BPF_CORE_READ(task, nsproxy, time_ns, ns.inum);

    pid = BPF_CORE_READ(task, thread_pid);
    if (pid == NULL) {
        nsi->pid_inonum = 0;
        return;
    }
    pid_level       = BPF_CORE_READ(pid, level);
    nsi->pid_inonum = BPF_CORE_READ(pid, numbers[pid_level].ns, ns.inum);
}

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, struct ebpf_event_stats);
    __uint(max_entries, 1);
} ringbuf_stats SEC(".maps");

// Unread bytes in the ring from which the consumer is woken up, set by
// userspace. With zero the kernel decides, which is a wakeup for every record
// written while the consumer has caught up: an irq_work in the context of the
// hook and a consumer that runs for each event. A consumer that polls anyway
// and holds events before handing them out is better left asleep until there
// is enough to read, or until its own timeout.
const volatile u32 ringbuf_wakeup_threshold = 0;

static long ebpf_ringbuf_write(void *ringbuf, void *data, u64 size, u64 flags)
{
    long r;
    struct ebpf_event_stats *ees;
    u32 zero = 0;

    // A caller that asks for a wakeup behaviour of its own keeps it
    if (flags == 0 && ringbuf_wakeup_threshold != 0) {
        u64 unread = bpf_ringbuf_query(ringbuf, BPF_RB_AVAIL_DATA);

        // We force the wakeup only while the unread data is between one and
        // two thresholds, as a forced wakeup is an irq_work for every record.
        // Past that the consumer was woken up already, and its descriptor
        // stays readable until it has read everything.
        if (unread >= ringbuf_wakeup_threshold && unread < 2 * (u64)ringbuf_wakeup_threshold)
            flags = BPF_RB_FORCE_WAKEUP;
        else
            flags = BPF_RB_NO_WAKEUP;
    }

    r   = bpf_ringbuf_output(ringbuf, data, size, flags);
    ees = bpf_map_lookup_elem(&ringbuf_stats, &zero);
    if (ees != NULL)
        r == 0 ? ees->sent++ : ees->lost++;

    return (r);
}

static bool is_kernel_thread(const struct task_struct *task)
{
    // All kernel threads are children of kthreadd, which always has pid 2
    // except on some ancient kernels (2.4x)
    // https://unix.stackexchange.com/a/411175
    return BPF_CORE_READ(task, group_leader, real_parent, tgid) == 2;
}

static bool is_thread_group_leader(const struct task_struct *task)
{
    return BPF_CORE_READ(task, pid) == BPF_CORE_READ(task, tgid);
}

static bool is_consumer()
{
    int pid = bpf_get_current_pid_tgid() >> 32;
    return consumer_pid == pid;
}

static int strncmp(const char *s1, const char *s2, size_t n)
{

    if (n == 0)
        return (0);
    do {
        if (*s1 != *s2++)
            return (*(unsigned char *)s1 - *(unsigned char *)--s2);
        if (*s1++ == 0)
            break;
    } while (--n != 0);
    return (0);
}

// compares first 'len' characters of str1 and str2, returns 1 if equal
// NOTE: no bounds check, assumes use under eBPF verifier
static int is_equal_prefix(const char *str1, const char *str2, int len)
{
    return !strncmp(str1, str2, len);
}

extern void bpf_preempt_disable(void) __ksym __weak;

static void preempt_disable(void)
{
    if (bpf_ksym_exists(bpf_preempt_disable))
        bpf_preempt_disable();
}

extern void bpf_preempt_enable(void) __ksym __weak;

static void preempt_enable(void)
{
    if (bpf_ksym_exists(bpf_preempt_enable))
        bpf_preempt_enable();
}

#endif // EBPF_EVENTPROBE_HELPERS_H
