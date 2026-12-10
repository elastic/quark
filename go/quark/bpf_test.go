// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Elastic NV

//go:build linux && (amd64 || arm64)

package quark

import (
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBPFEvents(t *testing.T) {
	queue := newTestQueue()
	defer queue.Close()

	// The actor is absent from the process cache. Its BPF event must survive.
	cbpf := newTestBPFEvent(queue, 12345)
	cbpf.start_time_ns = 1<<40 + 17
	cbpf.tgid = 12345
	cbpf.tid = 12346
	cbpf.ret = 0 // fd zero is a successful load.
	cbpf.cmd = 5
	cbpf.valid = 3
	cbpf.kind = 2
	cbpf.id = 1<<31 + 11
	cbpf._type = 1
	cbpf.attach_type = 7
	cbpf.flags = 1 << 31
	cbpf.insn_cnt = 19
	cbpf.name[0], cbpf.name[1], cbpf.name[2] = 'b', 'p', 'f'
	want := BPF{
		StartTimeNS: 1<<40 + 17, TGID: 12345, TID: 12346,
		Ret: 0, Cmd: 5, Valid: QUARK_BPF_VALID_ATTR | QUARK_BPF_VALID_OBJECT,
		Kind: QUARK_BPF_PROG, ID: 1<<31 + 11, Type: 1,
		AttachType: 7, Flags: 1 << 31, InsnCount: 19, Name: "bpf",
	}
	event, ok := queue.GetEvent()
	require.True(t, ok)
	require.Equal(t, QUARK_EV_BPF, event.Events)
	require.Equal(t, Process{}, event.Process)
	require.Equal(t, &want, event.BPF)

	// Reusing the queue's C storage must not mutate the earlier Go value.
	cbpf = newTestBPFEvent(queue, 12345)
	cbpf.tgid = 12345
	cbpf.ret = -1 // -EPERM
	cbpf.cmd = 5
	cbpf.valid = 1 // A failed load can retain copied request metadata.
	cbpf._type = 2
	cbpf.insn_cnt = 3
	cbpf.name[0] = 'x'
	failed, ok := queue.GetEvent()
	require.True(t, ok)
	require.Equal(t, -int64(syscall.EPERM), failed.BPF.Ret)
	require.Equal(t, QUARK_BPF_VALID_ATTR, failed.BPF.Valid)
	require.Zero(t, failed.BPF.ID)
	require.Equal(t, "x", failed.BPF.Name)
	require.Equal(t, &want, event.BPF)
	_, ok = queue.GetEvent()
	require.False(t, ok)
	queue.Close()
	require.Equal(t, &want, event.BPF)
}

func TestBPFBackendFlags(t *testing.T) {
	attr := DefaultQueueAttr()
	attr.Flags = QQ_KPROBE | QQ_BPF
	queue, err := OpenQueue(attr)
	require.ErrorIs(t, err, syscall.EINVAL)
	require.Nil(t, queue)
	require.Zero(t, QQ_BPF&QQ_MNTNS_PATHS, "BPF must have its own flag bit")
}
