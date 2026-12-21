// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 Elastic NV

package quark

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"
)

func TestQuark(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("skipping: quark tests must be run as root")
	}

	t.Run("Snapshot", func(t *testing.T) {
		queue, err := OpenQueue(DefaultQueueAttr())
		require.NoError(t, err)

		defer queue.Close()

		require.NotEmpty(t, queue.Snapshot())
	})

	t.Run("Lookup", func(t *testing.T) {
		queue, err := OpenQueue(DefaultQueueAttr())
		require.NoError(t, err)

		defer queue.Close()

		fetchPid := uint32(1)
		pid1, ok := queue.Lookup(int(fetchPid))
		require.True(t, ok)

		require.Equal(t, fetchPid, pid1.Pid)
		require.NotEmpty(t, pid1.Comm)
		require.NotEmpty(t, pid1.Cwd)
		require.True(t, pid1.Proc.Valid)
		require.NotEmpty(t, pid1.Proc.EntityID)
	})

	t.Run("Relations", func(t *testing.T) {
		attr := DefaultQueueAttr()
		attr.Flags |= QQ_ENTRY_LEADER | QQ_RELATIONS
		queue, err := OpenQueue(attr)
		require.NoError(t, err)

		defer queue.Close()

		cmd := exec.Command("true")
		require.NoError(t, cmd.Run())
		pid := uint32(cmd.Process.Pid)

		deadline := time.Now().Add(5 * time.Second)
		for {
			require.True(t, time.Now().Before(deadline), "no event for %d", pid)
			event, ok := queue.GetEvent()
			if !ok {
				require.NoError(t, queue.Block())
				continue
			}
			if event.Process.Pid != pid {
				continue
			}
			require.NotNil(t, event.Process.Parent)
			require.Equal(t, uint32(os.Getpid()), event.Process.Parent.Pid)
			require.Nil(t, event.Process.Parent.Parent)
			require.NotNil(t, event.Process.EntryLeader)
			break
		}

		self, ok := queue.Lookup(os.Getpid())
		require.True(t, ok)
		require.NotNil(t, self.Parent)
		require.Equal(t, uint32(os.Getppid()), self.Parent.Pid)

		// A process related to several is copied once, and the
		// snapshot has no cycles, so it marshals to JSON
		processes := queue.Snapshot()
		leaders := make(map[uint32]*Process)
		for _, p := range processes {
			if p.SessionLeader == nil {
				continue
			}
			if l, ok := leaders[p.SessionLeader.Pid]; ok {
				require.Same(t, l, p.SessionLeader)
			}
			leaders[p.SessionLeader.Pid] = p.SessionLeader
		}
		require.NotEmpty(t, leaders)
		_, err = json.Marshal(processes)
		require.NoError(t, err)
	})

	t.Run("GetEvent", func(t *testing.T) {
		queue, err := OpenQueue(DefaultQueueAttr())
		require.NoError(t, err)

		defer queue.Close()

		_, _ = queue.GetEvent()
	})

	t.Run("DoubleClose", func(t *testing.T) {
		// Close must be idempotent and not crash if a queue has
		// previously been closed. Exercise both the plain queue
		// and one carrying a ruleset, so the ruleset free path
		// is covered as well.
		for name, attr := range map[string]QueueAttr{
			"plain": DefaultQueueAttr(),
			"ruleset": func() QueueAttr {
				attr := DefaultQueueAttr()
				attr.RuleText = "pass on any"
				return attr
			}(),
		} {
			t.Run(name, func(t *testing.T) {
				queue, err := OpenQueue(attr)
				require.NoError(t, err)

				queue.Close()
				require.NotPanics(t, queue.Close)
				require.Nil(t, queue.quarkQueue)
				require.Nil(t, queue.ruleset)
			})
		}
	})

	t.Run("StatsEbpf", func(t *testing.T) {
		attr := DefaultQueueAttr()
		attr.HoldTime = 100

		attr.Flags &= ^(QQ_EBPF | QQ_KPROBE)
		attr.Flags |= QQ_EBPF
		testStats(t, attr)
	})

	t.Run("StatsKprobe", func(t *testing.T) {
		attr := DefaultQueueAttr()
		attr.HoldTime = 100

		attr.Flags &= ^(QQ_EBPF | QQ_KPROBE)
		attr.Flags |= QQ_KPROBE
		testStats(t, attr)
	})

	t.Run("DisableAggregation", func(t *testing.T) {
		attr := DefaultQueueAttr()
		attr.HoldTime = 25

		queue, err := OpenQueue(attr)
		require.NoError(t, err)
		defer queue.Close()

		require.NoError(t, queue.DisableAggregation())

		// XXX assumes /bin/true exists
		cmd := exec.Command("/bin/true")
		err = cmd.Run()
		require.NoError(t, err)

		qevs, err := drainFor(queue, 200*time.Millisecond)
		require.NoError(t, err)

		var childEvents []uint64
		for _, qev := range qevs {
			if qev.Process.Pid == uint32(cmd.Process.Pid) {
				childEvents = append(childEvents, qev.Events)
			}
		}

		require.Len(t, childEvents, 3)
		processEvents := QUARK_EV_FORK | QUARK_EV_EXEC | QUARK_EV_EXIT
		require.Equal(t, []uint64{
			QUARK_EV_FORK,
			QUARK_EV_EXEC,
			QUARK_EV_EXIT,
		}, []uint64{
			childEvents[0] & processEvents,
			childEvents[1] & processEvents,
			childEvents[2] & processEvents,
		})
	})

	t.Run("RulePoison", func(t *testing.T) {
		const poisonTag = 1805

		// Poison our children, pass only poisoned events, drop the
		// rest, as in t_rule_poison of quark-test.
		attr := DefaultQueueAttr()
		attr.HoldTime = 25
		attr.RuleText = fmt.Sprintf(
			"poison %d on process.ppid %d\n"+
				"pass on poison %d\n"+
				"drop on any",
			poisonTag, os.Getpid(), poisonTag)

		queue, err := OpenQueue(attr)
		require.NoError(t, err)

		defer queue.Close()

		// XXX assumes /bin/true exists
		cmd := exec.Command("/bin/true")
		err = cmd.Run()
		require.NoError(t, err)

		qevs, err := drainFor(queue, 200*time.Millisecond)
		require.NoError(t, err)
		require.NotEmpty(t, qevs)

		// Everything that survived the ruleset must carry the tag,
		// and our child must be in there.
		foundChild := false
		for _, qev := range qevs {
			require.Equal(t, uint64(poisonTag), qev.Process.PoisonTag)
			if qev.Process.Pid == uint32(cmd.Process.Pid) {
				foundChild = true
			}
		}
		require.True(t, foundChild)
	})

	t.Run("RuleTag", func(t *testing.T) {
		// Our children are alert, and the except line keeps them
		// out of log. Every other event is log. Deliver only
		// tagged events, as in t_rule_tag_delivery of quark-test.
		pid := os.Getpid()
		attr := DefaultQueueAttr()
		attr.HoldTime = 25
		attr.RuleText = fmt.Sprintf(
			"tag alert {\n"+
				"\ton process.ppid %d\n"+
				"}\n"+
				"tag log {\n"+
				"\texcept on process.ppid %d\n"+
				"\ton any\n"+
				"}\n"+
				"drop on any",
			pid, pid)

		queue, err := OpenQueue(attr)
		require.NoError(t, err)

		defer queue.Close()

		// XXX assumes /bin/true exists
		cmd := exec.Command("/bin/true")
		err = cmd.Run()
		require.NoError(t, err)

		qevs, err := drainFor(queue, 200*time.Millisecond)
		require.NoError(t, err)
		require.NotEmpty(t, qevs)

		// Every event has exactly one tag, alert for our children
		// and log for the rest, and our child must be in there. A
		// child of an earlier subtest can still show up, so check
		// the parent and not only our child's pid.
		foundChild := false
		for _, qev := range qevs {
			if qev.Process.Proc.Valid &&
				qev.Process.Proc.Ppid == uint32(pid) {
				require.Equal(t, []string{"alert"}, qev.Tags)
			} else {
				require.Equal(t, []string{"log"}, qev.Tags)
			}
			if qev.Process.Pid == uint32(cmd.Process.Pid) {
				foundChild = true
			}
		}
		require.True(t, foundChild)
	})

	t.Run("SocketLookup", func(t *testing.T) {
		attr := DefaultQueueAttr()
		attr.HoldTime = 25
		attr.Flags |= QQ_SOCK_CONN

		queue, err := OpenQueue(attr)
		require.NoError(t, err)

		defer queue.Close()

		// Establish a TCP connection to ourselves so that both
		// endpoints belong to this process.
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		defer listener.Close()

		accepted := make(chan net.Conn, 1)
		go func() {
			conn, err := listener.Accept()
			if err == nil {
				accepted <- conn
			}
		}()

		conn, err := net.Dial("tcp4", listener.Addr().String())
		require.NoError(t, err)
		defer conn.Close()
		defer func() {
			if conn := <-accepted; conn != nil {
				conn.Close()
			}
		}()

		local := conn.LocalAddr().(*net.TCPAddr).AddrPort()
		remote := conn.RemoteAddr().(*net.TCPAddr).AddrPort()

		// Drive the queue until the established socket shows up.
		var socket Socket
		found := drainUntil(queue, 5*time.Second, func() bool {
			var ok bool
			socket, ok = queue.SocketLookup(local, remote)
			return ok
		})
		require.True(t, found)
		require.Equal(t, uint32(os.Getpid()), socket.PidOrigin)
		require.NotZero(t, socket.EstablishedTime)
		require.Zero(t, socket.CloseTime)

		// IPv4-mapped IPv6 form finds the same socket.
		mappedLocal := netip.AddrPortFrom(
			netip.AddrFrom16(local.Addr().As16()), local.Port())
		_, ok := queue.SocketLookup(mappedLocal, remote)
		require.True(t, ok)

		// The snapshot contains it too.
		foundInSnapshot := false
		for _, s := range queue.SocketSnapshot() {
			if s.Local == socket.Local && s.Remote == socket.Remote {
				foundInSnapshot = true
				break
			}
		}
		require.True(t, foundInSnapshot)

		// After close, the socket must remain visible with a
		// non-zero CloseTime until CacheGraceTime expires.
		conn.Close()
		found = drainUntil(queue, 5*time.Second, func() bool {
			socket, ok = queue.SocketLookup(local, remote)
			return ok && socket.CloseTime != 0
		})
		require.True(t, found)
		require.Equal(t, uint32(os.Getpid()), socket.PidOrigin)
	})

	t.Run("SocketLookupDualStack", func(t *testing.T) {
		// IPv4 traffic on a dual-stack AF_INET6 listener is cached
		// by quark in IPv4-mapped form. SocketLookup must still
		// find it when queried with plain IPv4 endpoints, which is
		// what a packet capture sees on the wire.
		attr := DefaultQueueAttr()
		attr.HoldTime = 25
		attr.Flags |= QQ_SOCK_CONN

		queue, err := OpenQueue(attr)
		require.NoError(t, err)

		defer queue.Close()

		listener, err := net.Listen("tcp", ":0")
		require.NoError(t, err)
		defer listener.Close()

		listenAddr := listener.Addr().(*net.TCPAddr)
		if listenAddr.IP.To4() != nil {
			t.Skip("no dual-stack listener: IPv6 unavailable")
		}

		accepted := make(chan net.Conn, 1)
		go func() {
			conn, err := listener.Accept()
			if err == nil {
				accepted <- conn
			}
		}()

		conn, err := net.Dial("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(listenAddr.Port)))
		require.NoError(t, err)
		defer conn.Close()
		defer func() {
			if conn := <-accepted; conn != nil {
				conn.Close()
			}
		}()

		// Server side of the connection, in plain IPv4 form.
		local := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(listenAddr.Port))
		remote := conn.LocalAddr().(*net.TCPAddr).AddrPort()
		require.True(t, remote.Addr().Is4())

		var socket Socket
		found := drainUntil(queue, 5*time.Second, func() bool {
			var ok bool
			socket, ok = queue.SocketLookup(local, remote)
			return ok
		})
		require.True(t, found)
		require.Equal(t, uint32(os.Getpid()), socket.PidOrigin)
		// The socket is reported as quark stores it: IPv4-mapped.
		require.True(t, socket.Local.Addr().Is4In6())
		require.Equal(t, local, netip.AddrPortFrom(socket.Local.Addr().Unmap(), socket.Local.Port()))

		// The IPv4-mapped form finds it as well.
		mappedLocal := netip.AddrPortFrom(netip.AddrFrom16(local.Addr().As16()), local.Port())
		mappedRemote := netip.AddrPortFrom(netip.AddrFrom16(remote.Addr().As16()), remote.Port())
		_, ok := queue.SocketLookup(mappedLocal, mappedRemote)
		require.True(t, ok)

		// The client side is a plain AF_INET socket and is found
		// through the AF_INET key.
		clientSocket, ok := queue.SocketLookup(remote, local)
		require.True(t, ok)
		require.True(t, clientSocket.Local.Addr().Is4())
	})

	t.Run("PasswdGroupLookup", func(t *testing.T) {
		queue, err := OpenQueue(DefaultQueueAttr())
		require.NoError(t, err)

		defer queue.Close()

		passwd, ok := queue.PasswdLookup(0)
		require.True(t, ok)
		require.Equal(t, "root", passwd.Name)
		require.Zero(t, passwd.Uid)
		require.Zero(t, passwd.Gid)

		group, ok := queue.GroupLookup(0)
		require.True(t, ok)
		require.Equal(t, "root", group.Name)
		require.Zero(t, group.Gid)

		_, ok = queue.PasswdLookup(4294967290)
		require.False(t, ok)
		_, ok = queue.GroupLookup(4294967290)
		require.False(t, ok)
	})

	t.Run("RuleInteractive", func(t *testing.T) {
		// A shell in the session of a pseudo terminal and one in a
		// session without a terminal each run true in a child of
		// their own. The tags say which value of process.interactive
		// matched, they must agree with Proc.Interactive.
		attr := DefaultQueueAttr()
		attr.HoldTime = 25
		attr.RuleText = "tag alert {\n" +
			"\ton process.interactive true\n" +
			"}\n" +
			"tag log {\n" +
			"\ton process.interactive false\n" +
			"}\n"

		queue, err := OpenQueue(attr)
		require.NoError(t, err)

		defer queue.Close()

		ptmx, pts := openPty(t)
		defer ptmx.Close()
		defer pts.Close()

		withTty := exec.Command("/bin/sh", "-c", "/bin/true; exit 0")
		withTty.Stdin = pts
		withTty.SysProcAttr = &syscall.SysProcAttr{
			Setsid:  true,
			Setctty: true,
			Ctty:    0,
		}
		require.NoError(t, withTty.Run())
		noTty := exec.Command("/bin/sh", "-c", "/bin/true; exit 0")
		noTty.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		require.NoError(t, noTty.Run())

		qevs, err := drainFor(queue, 200*time.Millisecond)
		require.NoError(t, err)

		var ttyExit, ttyChild, noTtyChild bool
		for _, qev := range qevs {
			proc := qev.Process.Proc
			switch {
			case !proc.Valid:
				// No process data, neither value matches
				require.Empty(t, qev.Tags)
			case proc.Interactive:
				require.Equal(t, []string{"alert"}, qev.Tags)
			default:
				require.Equal(t, []string{"log"}, qev.Tags)
			}
			if !proc.Valid {
				continue
			}
			if qev.Process.Pid == uint32(withTty.Process.Pid) &&
				qev.Events&QUARK_EV_EXIT != 0 {
				require.True(t, proc.Interactive)
				ttyExit = true
			}
			if proc.Ppid == uint32(withTty.Process.Pid) {
				require.True(t, proc.Interactive)
				ttyChild = true
			}
			if proc.Ppid == uint32(noTty.Process.Pid) {
				require.False(t, proc.Interactive)
				noTtyChild = true
			}
		}
		require.True(t, ttyExit)
		require.True(t, ttyChild)
		require.True(t, noTtyChild)
	})
}

// openPty opens a new pseudo terminal, returns its master and its slave.
func openPty(t *testing.T) (*os.File, *os.File) {
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	require.NoError(t, err)

	var unlock int32
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, ptmx.Fd(),
		syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock)))
	require.Zero(t, errno)
	var n uint32
	_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, ptmx.Fd(),
		syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n)))
	require.Zero(t, errno)

	pts, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n),
		os.O_RDWR|syscall.O_NOCTTY, 0)
	require.NoError(t, err)

	return ptmx, pts
}

// TestRuleText tests ruleset parsing, which happens before any
// privileged operation, so it doesn't require root.
func TestRuleText(t *testing.T) {
	ruleset, err := rulesetFromText("drop on any")
	require.NoError(t, err)
	require.NotNil(t, ruleset)
	freeRuleset(ruleset)

	// The tag bits are fixed, log is bit 0 and alert bit 1, and a
	// repeated name parses
	ruleset, err = rulesetFromText(
		"tag log {\n" +
			"\ton process.pid { 1 2 }\n" +
			"}\n" +
			"tag alert {\n" +
			"\texcept on process.uid 0\n" +
			"\ton any\n" +
			"}\n" +
			"tag log {\n" +
			"\ton process.pid 3\n" +
			"}\n" +
			"drop on any")
	require.NoError(t, err)
	require.Nil(t, tagsFromBits(0))
	require.Equal(t, []string{"alert"}, tagsFromBits(2))
	require.Equal(t, []string{"log", "alert"}, tagsFromBits(3))
	freeRuleset(ruleset)

	// pod.namespace takes a value or a list, alone or with pod.name
	ruleset, err = rulesetFromText(
		"pass on pod.namespace { default kube-system } pod.name web-*\n" +
			"drop on pod.namespace prod\n" +
			"drop on any")
	require.NoError(t, err)
	require.Equal(t, 3, int(ruleset.n_rules))
	freeRuleset(ruleset)

	// The process fields take a word, a wildcard or a list
	ruleset, err = rulesetFromText(
		"pass on process.operation { fork exec } " +
			"process.name busybox\n" +
			"tag log {\n" +
			"\texcept on process.comm kworker/*\n" +
			"\ton process.interactive true\n" +
			"}\n" +
			"drop on process.interactive false\n")
	require.NoError(t, err)
	require.Equal(t, 4, int(ruleset.n_rules))
	freeRuleset(ruleset)

	attr := DefaultQueueAttr()
	attr.RuleText = "this is not a valid rule"
	_, err = OpenQueue(attr)
	require.ErrorContains(t, err, "can't parse ruleset")

	attr.RuleText = "tag log {\n\ton any\n}\n" + "tag log {\n}\n"
	_, err = OpenQueue(attr)
	require.ErrorContains(t, err, "tag block without an on line")

	attr.RuleText = "tag child {\n\ton any\n}\n"
	_, err = OpenQueue(attr)
	require.ErrorContains(t, err, "only log and alert are supported")

	attr.RuleText = "drop on process.comm 1234567890123456\n"
	_, err = OpenQueue(attr)
	require.ErrorContains(t, err, "bad process comm: 1234567890123456: "+
		"a task name has at most 15 bytes")
}

// relationsFromC leaves the relations unset when it has no process.
func TestRelationsWithoutProcess(t *testing.T) {
	var process Process

	queue := &Queue{relations: true}
	queue.relationsFromC(&process, nil, nil)
	require.Nil(t, process.Parent)
}

func TestFileEvents(t *testing.T) {
	// The EINVAL cases fail before anything is loaded, no root needed.
	// File event classes need file events on
	attr := DefaultQueueAttr()
	require.Zero(t, attr.FileEvents)
	attr.FileEvents = QQ_FE_WRITE
	_, err := OpenQueue(attr)
	require.ErrorIs(t, err, syscall.EINVAL)

	// Unknown class
	attr.Flags |= QQ_FILE
	attr.FileEvents = ^QQ_FE_ALL
	_, err = OpenQueue(attr)
	require.ErrorIs(t, err, syscall.EINVAL)
	// Unknown class that a conversion to C.int would drop
	attr.FileEvents = 1 << 32
	_, err = OpenQueue(attr)
	require.ErrorIs(t, err, syscall.EINVAL)
	// A file.exec_change rule without QQ_FE_CHMOD
	attr.FileEvents = QQ_FE_WRITE
	attr.RuleText = "pass on file.exec_change"
	_, err = OpenQueue(attr)
	require.ErrorIs(t, err, syscall.EINVAL)
	attr.RuleText = ""

	if os.Geteuid() != 0 {
		t.Skip("skipping the open, needs root")
	}
	attr.FileEvents = QQ_FE_CHMOD | QQ_FE_CHOWN
	queue, err := OpenQueue(attr)
	require.NoError(t, err)
	require.Equal(t, QQ_FE_CHMOD|QQ_FE_CHOWN, queue.FileEvents())
	queue.Close()
	attr.FileEvents = 0
	queue, err = OpenQueue(attr)
	require.NoError(t, err)
	require.Equal(t, QQ_FE_DEFAULT, queue.FileEvents())
	queue.Close()
	// No file events, no class
	attr.Flags &^= QQ_FILE
	queue, err = OpenQueue(attr)
	require.NoError(t, err)
	require.Zero(t, queue.FileEvents())
	queue.Close()
}

func TestFileLink(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("skipping: quark tests must be run as root")
	}
	dir := t.TempDir()
	path := dir + "/file"
	link := dir + "/link"
	require.NoError(t, os.WriteFile(path, []byte("x"), 0644))
	var st syscall.Stat_t
	require.NoError(t, syscall.Stat(path, &st))

	attr := DefaultQueueAttr()
	attr.Flags |= QQ_FILE
	attr.FileEvents = QQ_FE_LINK
	queue, err := OpenQueue(attr)
	require.NoError(t, err)
	defer queue.Close()
	require.Equal(t, QQ_FE_LINK, queue.FileEvents(), "no link hook")

	require.NoError(t, os.Link(path, link))

	var file *File
	start := time.Now()
	for file == nil && time.Since(start) < 5*time.Second {
		qev, ok := queue.GetEvent()
		if !ok {
			queue.Block()
			continue
		}
		if qev.File != nil && qev.File.OpMask == QUARK_FILE_OP_LINK &&
			qev.File.Path == link {
			file = qev.File
		}
	}
	require.NotNil(t, file, "no link event")
	require.Equal(t, path, file.OldPath)
	require.Equal(t, st.Ino, file.Inode)
}

func testStats(t *testing.T, attr QueueAttr) {
	queue, err := OpenQueue(attr)
	require.NoError(t, err)

	defer queue.Close()

	// XXX assumes /bin/echo exists
	cmd := exec.Command("/bin/echo", "hi", "from", "echo")
	err = cmd.Run()
	require.NoError(t, err)

	qevs, err := drainFor(queue, 200*time.Millisecond)
	require.NoError(t, err)

	stats := queue.Stats()
	require.NotZero(t, stats.Insertions)
	require.NotZero(t, stats.Removals)
	require.NotZero(t, stats.Aggregations)
	// We can't be sure of NonAggregations
	require.Zero(t, stats.Lost)
	require.True(t, stats.Backend == QQ_EBPF || stats.Backend == QQ_KPROBE)

	require.NotEmpty(t, qevs)
}

// drainUntil drives the queue until cond is satisfied or the timeout
// expires, returning the final value of cond.
func drainUntil(qq *Queue, d time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(d)

	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		if _, ok := qq.GetEvent(); !ok {
			qq.Block()
		}
	}

	return cond()
}

func drainFor(qq *Queue, d time.Duration) ([]Event, error) {
	var allQevs []Event

	start := time.Now()

	for {
		qev, ok := qq.GetEvent()
		if ok {
			allQevs = append(allQevs, qev)
		}
		if time.Since(start) > d {
			break
		}
		// Intentionally placed at the end so that we always
		// get one more try after the last block
		if !ok {
			qq.Block()
		}
	}

	return allQevs, nil
}

// procStatBtime returns the btime field of /proc/stat: the boottime
// epoch in seconds, truncated.
func procStatBtime(t *testing.T) uint64 {
	data, err := os.ReadFile("/proc/stat")
	require.NoError(t, err)
	for _, line := range strings.Split(string(data), "\n") {
		if btime, ok := strings.CutPrefix(line, "btime "); ok {
			v, err := strconv.ParseUint(strings.TrimSpace(btime), 10, 64)
			require.NoError(t, err)
			return v
		}
	}
	t.Fatal("no btime in /proc/stat")
	return 0
}

func TestBoottime(t *testing.T) {
	boottime := Boottime()
	require.NotZero(t, boottime)

	t.Run("Resolution", func(t *testing.T) {
		// Same quantity the kernel truncates to seconds (btime in /proc/stat).
		// We must match the seconds exactly and additionally provide a non-zero
		// sub-second part.
		require.Equal(t, procStatBtime(t), boottime/uint64(time.Second))
		require.NotZero(t, boottime%uint64(time.Second),
			"epoch has no sub-second part")
	})

	t.Run("Stable", func(t *testing.T) {
		// Consecutive boottimes should be bit-identical without jitter.
		// Due to the internal hysteresis, sampling noise is never adopted.
		// Sleep past the resample interval so at least one fresh sample is taken.
		time.Sleep(15 * time.Millisecond)
		for i := 0; i < 1000; i++ {
			require.Equal(t, boottime, Boottime())
		}
	})

	t.Run("StableInterspersed", func(t *testing.T) {
		// Every iteration sleeps past the resample interval so each call takes
		// a fresh sample. Hysteresis must reject all of them: the value stays
		// bit-identical to the one read at the start of the test.
		for i := 0; i < 20; i++ {
			time.Sleep(15 * time.Millisecond)
			require.Equal(t, boottime, Boottime())
		}
	})

	t.Run("Concurrent", func(t *testing.T) {
		const workers = 8
		var wg sync.WaitGroup
		seen := make([]map[uint64]struct{}, workers)
		for w := 0; w < workers; w++ {
			// Spawn eight goroutines that call Boottime for 50 ms and record
			// every distinct value they see. Exactly one value must appear
			// across all of them, and it must be the one read at the start of
			// the test.
			seen[w] = make(map[uint64]struct{})
			wg.Add(1)
			go func(m map[uint64]struct{}) {
				defer wg.Done()
				// Ensure at least one value is produced regardless of scheduling
				m[Boottime()] = struct{}{}
				deadline := time.Now().Add(50 * time.Millisecond)
				for time.Now().Before(deadline) {
					m[Boottime()] = struct{}{}
				}
			}(seen[w])
		}
		wg.Wait()

		seenAny := false
		for _, m := range seen {
			for v := range m {
				seenAny = true
				require.Equal(t, boottime, v)
			}
		}
		require.True(t, seenAny, "no boottime value returned from any worker")
	})
}
