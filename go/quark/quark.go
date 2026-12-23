// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 Elastic NV

//go:build linux && (amd64 || arm64)

package quark

/*
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include "quark.h"

#ifdef __x86_64__
__asm__(".symver fmemopen, fmemopen@GLIBC_2.2.5");
#elif __aarch64__
__asm__(".symver fmemopen, fmemopen@GLIBC_2.17");
#else
#error Add correct desired symbol version for your arch
#endif

FILE *
__wrap_fmemopen(void *buf, size_t size, const char *mode)
{
	return fmemopen(buf, size, mode);
}

static int
get_event_as_ecs(struct quark_queue *qq, char **ecs_buf, size_t *ecs_buf_len)
{
	const struct quark_event	*qev;

	*ecs_buf = NULL;

	qev = quark_queue_get_event(qq);
	if (qev == NULL)
		return (0);

	if (quark_event_to_ecs(qq, qev, ecs_buf, ecs_buf_len) == -1) {
		*ecs_buf = NULL;
		return (-1);
	}

	return (0);

}

static int
ruleset_from_string(struct quark_ruleset *ruleset, const char *s,
    char *err_buf, size_t err_buf_len)
{
	FILE	*in;
	int	 r;

	if ((in = fmemopen((void *)s, strlen(s), "r")) == NULL) {
		snprintf(err_buf, err_buf_len, "fmemopen: %s",
		    strerror(errno));
		return (-1);
	}

	r = quark_ruleset_parse(ruleset, in, err_buf, err_buf_len);

	fclose(in);

	return (r);
}
*/
import "C"

import (
	"bytes"
	// The digest of an image reference needs sha256 linked in
	_ "crypto/sha256"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"syscall"
	"unsafe"

	"github.com/distribution/reference"
	//	"encoding/binary"
)

// Proc carries data on the state of the process. Only vaid if `Valid` is set.
type Proc struct {
	CapInheritable  uint64
	CapPermitted    uint64
	CapEffective    uint64
	CapBset         uint64
	CapAmbient      uint64
	TimeBoot        uint64
	Ppid            uint32
	Uid             uint32
	Gid             uint32
	Suid            uint32
	Sgid            uint32
	Euid            uint32
	Egid            uint32
	Pgid            uint32
	Sid             uint32
	EntryLeader     uint32
	EntryLeaderType uint32
	TtyMajor        uint32
	TtyMinor        uint32
	UtsInonum       uint32
	IpcInonum       uint32
	MntInonum       uint32
	NetInonum       uint32
	EntityID        string
	Valid           bool
	// Interactive is ECS process.interactive: the controlling terminal
	// is a pseudo terminal, a virtual console or a serial line, see
	// quark_process_interactive() in quark_queue_get_event(3). Without
	// the process data it is false, like the other members, so check
	// Valid before reading false as no terminal.
	Interactive bool
}

// Exit carries data on the exit behavior of the process. Only valid if `Valid` is set.
type Exit struct {
	ExitCode        int32
	ExitTimeProcess uint64
	Valid           bool
}

// PodInfo is a copy of the pod data. It remains valid after collection or queue close.
type PodInfo struct {
	UID   string
	Name  string
	NS    string
	Phase string
}

// ContainerInfo is a copy of the container data and its optional parent pod.
// It remains valid after collection or queue close.
type ContainerInfo struct {
	ContainerID   string
	Runtime       string // "docker", "cri-o", "containerd" or "unknown"
	Name          string
	Image         string
	ImageID       string
	ImageName     string // "nginx", see CreateContainer
	ImageFullName string // "docker.io/library/nginx"
	ImageTag      string
	ImageHash     string
	Privileged    *bool    // nil if unknown
	Pod           *PodInfo // nil if the container has no pod link
}

// Process represents a single process.
type Process struct {
	Pid       uint32 // Always present
	Proc      Proc   // Only meaningful if Proc.Valid (QUARK_F_PROC)
	Exit      Exit   // Only meaningful if Exit.Valid (QUARK_F_EXIT)
	Comm      string
	Exe       string
	Cmdline   []string
	Cwd       string
	Cgroup    string
	PoisonTag uint64         // Set by matching poison rules, zero if none matched
	Container *ContainerInfo // nil if the process is not in a container
	// The parent and leaders, with QQ_RELATIONS, nil if unknown. They are copies
	// one level deep: their own Parent and leaders are nil. EntryLeader also
	// needs QQ_ENTRY_LEADER.
	Parent        *Process
	GroupLeader   *Process
	SessionLeader *Process
	EntryLeader   *Process
}

// Passwd is a cached passwd(5) entry, see PasswdLookup.
type Passwd struct {
	Name string
	Uid  uint32
	Gid  uint32
}

// Group is a cached group(5) entry, see GroupLookup.
type Group struct {
	Name string
	Gid  uint32
}

// Socket represents a connection between two endpoints
type Socket struct {
	Local           netip.AddrPort
	Remote          netip.AddrPort
	PidOrigin       uint32
	PidLastUse      uint32
	EstablishedTime uint64
	CloseTime       uint64
	BytesSent       uint64
	BytesReceived   uint64
}

type Packet struct {
	Direction int
	Origin    int
	OrigLen   int
}

type File struct {
	Path       string
	OldPath    string
	SymTarget  string
	Inode      uint64
	Atime      uint64
	Mtime      uint64
	Ctime      uint64
	Size       uint64
	Mode       uint32
	Uid        uint32
	Gid        uint32
	OpMask     uint32
	ChangeMask uint32
}

type Ptrace struct {
	ChildPid uint32
	Request  int64
	Addr     uint64
	Data     uint64
}

// Mprotect describes an executable protection attempt observed for one VMA.
// The LSM check happens before the kernel commits the protection change.
type Mprotect struct {
	VmaStart      uint64
	VmaEnd        uint64
	PrevProt      uint64
	ReqProt       uint64
	EffectiveProt uint64
	Inode         uint64
	DevMajor      uint32
	DevMinor      uint32
	FileBacked    bool
	// Path of the backing file, usually from the root directory of the
	// process, or of its mount namespace with QQ_MNTNS_PATHS, see
	// quark_queue_open(3). Empty for anonymous mappings.
	Path string
}

type ModuleLoad struct {
	Name       string
	Version    string
	SrcVersion string
}

type ShmGet struct {
	Key    int64
	Size   uint64
	Shmflg int64
}

type MemFd struct {
	Flags uint32
	Path  string
	Kind  int
}

type ShmOpen struct {
	Path string
}

type Tty struct {
	Major     uint16
	Minor     uint16
	Cols      uint16
	Rows      uint16
	Cflag     uint32
	Iflag     uint32
	Lflag     uint32
	Oflag     uint32
	Truncated uint64
	Data      [][]byte
}

// Events is a bitmask of QUARK_EV_* and expresses what triggered this
// event, Process is the context of the Event.
type Event struct {
	Events     uint64
	Tags       []string // Tags set by tag blocks of the ruleset, nil if none
	Process    Process
	Socket     *Socket
	Packet     *Packet
	File       *File
	Ptrace     *Ptrace
	Mprotect   *Mprotect
	ModuleLoad *ModuleLoad
	Shm        *any // ShmGet, MemFd or ShmOpen
	Tty        *Tty
}

// Queue holds the state of a quark instance.
//
// A Queue is not safe for concurrent use, as with the C library (see
// quark(7)). Callers driving it from multiple goroutines must serialize
// all methods. This includes the read-like ones such as Lookup and
// Snapshot, which may update links from processes to container metadata.
// Block is the exception, it only waits on the epoll descriptor and may
// run concurrently with any method other than Close.
type Queue struct {
	quarkQueue *C.struct_quark_queue   // pointer to the queue structure
	ruleset    *C.struct_quark_ruleset // active ruleset, nil if none
	epollFd    int
	relations  bool // the queue has QQ_RELATIONS, fill Parent and leaders
}

const (
	// quark_queue_attr{} flags
	QQ_THREAD_EVENTS = int(C.QQ_THREAD_EVENTS)
	QQ_KPROBE        = int(C.QQ_KPROBE)
	QQ_EBPF          = int(C.QQ_EBPF)
	QQ_MIN_AGG       = int(C.QQ_MIN_AGG)
	QQ_ENTRY_LEADER  = int(C.QQ_ENTRY_LEADER)
	QQ_SOCK_CONN     = int(C.QQ_SOCK_CONN)
	QQ_DNS           = int(C.QQ_DNS)
	QQ_BYPASS        = int(C.QQ_BYPASS)
	QQ_FILE          = int(C.QQ_FILE)
	QQ_SHM           = int(C.QQ_SHM)
	QQ_TTY           = int(C.QQ_TTY)
	QQ_PTRACE        = int(C.QQ_PTRACE)
	QQ_MODULE_LOAD   = int(C.QQ_MODULE_LOAD)
	QQ_MPROTECT      = int(C.QQ_MPROTECT)
	QQ_MNTNS_PATHS   = int(C.QQ_MNTNS_PATHS)
	// QQ_RELATIONS keeps the parent and leaders of each process in the
	// cache while the process needs them, even after they exit, and fills
	// Process.Parent, GroupLeader, SessionLeader and EntryLeader in
	// GetEvent, Lookup and Snapshot. Each related process is copied.
	QQ_RELATIONS = int(C.QQ_RELATIONS)

	// QueueAttr.FileEvents
	QQ_FE_WRITE      = int(C.QQ_FE_WRITE)
	QQ_FE_TRUNCATE   = int(C.QQ_FE_TRUNCATE)
	QQ_FE_CHMOD      = int(C.QQ_FE_CHMOD)
	QQ_FE_CHOWN      = int(C.QQ_FE_CHOWN)
	QQ_FE_OPEN_WRITE = int(C.QQ_FE_OPEN_WRITE)
	QQ_FE_LINK       = int(C.QQ_FE_LINK)
	QQ_FE_ALL        = int(C.QQ_FE_ALL)
	QQ_FE_DEFAULT    = int(C.QQ_FE_DEFAULT)
	QQ_FE_DRIFT      = int(C.QQ_FE_DRIFT)

	// Event.events
	QUARK_EV_FORK                  = uint64(C.QUARK_EV_FORK)
	QUARK_EV_EXEC                  = uint64(C.QUARK_EV_EXEC)
	QUARK_EV_EXIT                  = uint64(C.QUARK_EV_EXIT)
	QUARK_EV_SETPROCTITLE          = uint64(C.QUARK_EV_SETPROCTITLE)
	QUARK_EV_SOCK_CONN_ESTABLISHED = uint64(C.QUARK_EV_SOCK_CONN_ESTABLISHED)
	QUARK_EV_SOCK_CONN_CLOSED      = uint64(C.QUARK_EV_SOCK_CONN_CLOSED)
	QUARK_EV_PACKET                = uint64(C.QUARK_EV_PACKET)
	QUARK_EV_BYPASS                = uint64(C.QUARK_EV_BYPASS)
	QUARK_EV_FILE                  = uint64(C.QUARK_EV_FILE)
	QUARK_EV_PTRACE                = uint64(C.QUARK_EV_PTRACE)
	QUARK_EV_MODULE_LOAD           = uint64(C.QUARK_EV_MODULE_LOAD)
	QUARK_EV_SHM                   = uint64(C.QUARK_EV_SHM)
	QUARK_EV_TTY                   = uint64(C.QUARK_EV_TTY)
	QUARK_EV_MPROTECT              = uint64(C.QUARK_EV_MPROTECT)

	// EntryLeaderType
	QUARK_ELT_UNKNOWN   = int(C.QUARK_ELT_UNKNOWN)
	QUARK_ELT_INIT      = int(C.QUARK_ELT_INIT)
	QUARK_ELT_KTHREAD   = int(C.QUARK_ELT_KTHREAD)
	QUARK_ELT_SSHD      = int(C.QUARK_ELT_SSHD)
	QUARK_ELT_SSM       = int(C.QUARK_ELT_SSM)
	QUARK_ELT_CONTAINER = int(C.QUARK_ELT_CONTAINER)
	QUARK_ELT_TERM      = int(C.QUARK_ELT_TERM)
	QUARK_ELT_CONSOLE   = int(C.QUARK_ELT_CONSOLE)

	// File.OpMask
	QUARK_FILE_OP_CREATE = uint32(C.QUARK_FILE_OP_CREATE)
	QUARK_FILE_OP_MODIFY = uint32(C.QUARK_FILE_OP_MODIFY)
	QUARK_FILE_OP_REMOVE = uint32(C.QUARK_FILE_OP_REMOVE)
	QUARK_FILE_OP_MOVE   = uint32(C.QUARK_FILE_OP_MOVE)
	QUARK_FILE_OP_LINK   = uint32(C.QUARK_FILE_OP_LINK)

	// File.ChangeMask
	QUARK_FILE_CH_CONTENT    = uint32(C.QUARK_FILE_CH_CONTENT)
	QUARK_FILE_CH_PERMS      = uint32(C.QUARK_FILE_CH_PERMS)
	QUARK_FILE_CH_OWNER      = uint32(C.QUARK_FILE_CH_OWNER)
	QUARK_FILE_CH_XATTRS     = uint32(C.QUARK_FILE_CH_XATTRS)
	QUARK_FILE_CH_OPEN_WRITE = uint32(C.QUARK_FILE_CH_OPEN_WRITE)

	// MemFd.Kind
	QUARK_SHM_MEMFD_CREATE = int(C.QUARK_SHM_MEMFD_CREATE)
	QUARK_SHM_MEMFD_OPEN   = int(C.QUARK_SHM_MEMFD_OPEN)

	// Packet.Direction
	QUARK_PACKET_DIR_INVALID = int(C.QUARK_PACKET_DIR_INVALID)
	QUARK_PACKET_DIR_EGRESS  = int(C.QUARK_PACKET_DIR_EGRESS)
	QUARK_PACKET_DIR_INGRESS = int(C.QUARK_PACKET_DIR_INGRESS)

	// Packet.Origin
	QUARK_PACKET_ORIGIN_INVALID = int(C.QUARK_PACKET_ORIGIN_INVALID)
	QUARK_PACKET_ORIGIN_DNS     = int(C.QUARK_PACKET_ORIGIN_DNS)
)

// QueueAttr defines the attributes for the Quark queue.
type QueueAttr struct {
	Flags          int
	MaxLength      int
	CacheGraceTime int
	HoldTime       int
	// RuleText is a ruleset in the rule DSL, parsed and installed on
	// the queue by OpenQueue. Empty means no rules. Processes matched
	// by poison rules carry the tag in Process.PoisonTag, and events
	// matched by tag blocks carry the tag names in Event.Tags.
	RuleText string
	// FileEvents is a mask of QQ_FE_*, the modify and link events that
	// QQ_FILE collects. Zero means QQ_FE_DEFAULT. Queue.FileEvents tells
	// which the open queue got.
	FileEvents int
}

// Documented in https://elastic.github.io/quark/quark_queue_get_stats.3.html.
type Stats struct {
	Insertions            uint64
	Removals              uint64
	Aggregations          uint64
	NonAggregations       uint64
	Lost                  uint64
	GarbageCollections    uint64
	RetainedProcesses     uint64 // Exited, kept only for the relations of others.
	StaleProcessEvents    uint64 // Events dropped, of an older process on a reused pid.
	BPFStateLost          uint64
	BPFMetadataLost       uint64
	BPFRetprobeMissed     uint64
	Stalls                uint64
	BPFRetprobeStatsValid bool // Whether the last return-probe miss refresh succeeded.
	Backend               int
}

const (
	QUARK_VL_SILENT = int(C.QUARK_VL_SILENT)
	QUARK_VL_WARN   = int(C.QUARK_VL_WARN)
	QUARK_VL_DEBUG  = int(C.QUARK_VL_DEBUG)
)

var ErrUndefined = errors.New("undefined")

func wrapErrno(err error) error {
	if err == nil {
		err = ErrUndefined
	}

	return err
}

// DefaultQueueAttr returns the default attributes for the queue.
func DefaultQueueAttr() QueueAttr {
	var attr C.struct_quark_queue_attr

	C.quark_queue_default_attr(&attr)

	return QueueAttr{
		Flags:          int(attr.flags),
		MaxLength:      int(attr.max_length),
		CacheGraceTime: int(attr.cache_grace_time),
		HoldTime:       int(attr.hold_time),
		FileEvents:     int(attr.file_events),
	}
}

// rulesetFromText parses text in the rule DSL into a C-allocated
// ruleset, which the caller owns and must release with freeRuleset.
func rulesetFromText(text string) (*C.struct_quark_ruleset, error) {
	p, err := C.calloc(C.size_t(1), C.sizeof_struct_quark_ruleset)
	if p == nil {
		return nil, wrapErrno(err)
	}
	ruleset := (*C.struct_quark_ruleset)(p)

	ctext := C.CString(text)
	defer C.free(unsafe.Pointer(ctext))
	errBuf := make([]byte, 1024)

	if C.ruleset_from_string(ruleset, ctext,
		(*C.char)(unsafe.Pointer(&errBuf[0])), C.size_t(len(errBuf))) != 0 {
		freeRuleset(ruleset)
		errStr := string(errBuf)
		if nul := bytes.IndexByte(errBuf, 0); nul != -1 {
			errStr = string(errBuf[:nul])
		}
		return nil, fmt.Errorf("can't parse ruleset: %s", errStr)
	}

	return ruleset, nil
}

// tagNames holds the names of the QUARK_TAG_* bits, by bit, from
// quark_tag_name(). A bit without a name has "".
var tagNames = func() (names [64]string) {
	for bit := range names {
		if name := C.quark_tag_name(C.u64(1) << bit); name != nil {
			names[bit] = C.GoString(name)
		}
	}

	return names
}()

// tagsFromBits returns the names of the tag bits set in bits, nil if none.
func tagsFromBits(bits uint64) []string {
	var tags []string

	for bit, name := range tagNames {
		if bits&(uint64(1)<<bit) != 0 && name != "" {
			tags = append(tags, name)
		}
	}

	return tags
}

// freeRuleset releases a ruleset allocated by rulesetFromText.
func freeRuleset(ruleset *C.struct_quark_ruleset) {
	C.quark_ruleset_clear(ruleset)
	C.free(unsafe.Pointer(ruleset))
}

// OpenQueue opens a Quark Queue with the given attributes.
func OpenQueue(attr QueueAttr) (*Queue, error) {
	var queue Queue
	var cattr C.struct_quark_queue_attr

	// C.int would drop the bits above 31, check them before
	if attr.FileEvents&^QQ_FE_ALL != 0 {
		return nil, syscall.EINVAL
	}

	C.quark_queue_default_attr(&cattr)

	if attr.RuleText != "" {
		ruleset, err := rulesetFromText(attr.RuleText)
		if err != nil {
			return nil, err
		}
		queue.ruleset = ruleset
		cattr.ruleset = ruleset
	}

	p, err := C.calloc(C.size_t(1), C.sizeof_struct_quark_queue)
	if p == nil {
		if queue.ruleset != nil {
			freeRuleset(queue.ruleset)
		}
		return nil, wrapErrno(err)
	}
	queue.quarkQueue = (*C.struct_quark_queue)(p)

	cattr.flags = C.int(attr.Flags)
	cattr.max_length = C.int(attr.MaxLength)
	cattr.cache_grace_time = C.int(attr.CacheGraceTime)
	cattr.hold_time = C.int(attr.HoldTime)
	cattr.file_events = C.int(attr.FileEvents)
	ok, err := C.quark_queue_open(queue.quarkQueue, &cattr)
	if ok == -1 {
		C.free(unsafe.Pointer(queue.quarkQueue))
		if queue.ruleset != nil {
			freeRuleset(queue.ruleset)
		}
		return nil, wrapErrno(err)
	}

	queue.epollFd = int(C.quark_queue_get_epollfd(queue.quarkQueue))
	queue.relations = attr.Flags&QQ_RELATIONS != 0

	return &queue, nil
}

// Close closes the queue.
// It is safe to call Close on a previously closed queue.
func (queue *Queue) Close() {
	if queue.quarkQueue == nil {
		// previously closed
		return
	}
	C.quark_queue_close(queue.quarkQueue)
	C.free(unsafe.Pointer(queue.quarkQueue))
	queue.quarkQueue = nil
	if queue.ruleset != nil {
		freeRuleset(queue.ruleset)
		queue.ruleset = nil
	}
}

// GetEvent returns the next event. The boolean is false if no event is
// available. An event without a process is skipped, unless it has a tag,
// then its Process is the zero value.
func (queue *Queue) GetEvent() (Event, bool) {
	var event Event

	cev := C.quark_queue_get_event(queue.quarkQueue)
	if cev == nil || (cev.process == nil && cev.tags == 0) {
		return event, false
	}

	event.Events = uint64(cev.events)
	if cev.tags != 0 {
		event.Tags = tagsFromBits(uint64(cev.tags))
	}
	event.Process = processFromC(cev.process)
	queue.relationsFromC(&event.Process, cev.process, nil)
	if cev.socket != nil {
		socket := socketFromC(cev.socket)
		event.Socket = &socket
	}
	if cev.file != nil {
		file := fileFromC(cev.file)
		event.File = &file
	}
	if event.Events&QUARK_EV_PTRACE != 0 {
		ptrace := ptraceFromC(&cev.ptrace)
		event.Ptrace = &ptrace
	}
	if event.Events&QUARK_EV_MPROTECT != 0 {
		mprotect := mprotectFromC(&cev.mprotect)
		event.Mprotect = &mprotect
	}
	if cev.module_load != nil {
		ml := moduleLoadFromC(cev.module_load)
		event.ModuleLoad = &ml
	}
	if cev.shm != nil {
		shm, err := shmFromC(cev.shm)
		if err != nil {
			return event, false
		}
		event.Shm = &shm
	}
	if cev.tty != nil {
		tty := ttyFromC(cev.tty)
		event.Tty = &tty
	}

	return event, true
}

// GetEventAsECS returns the next event serialized as ECS JSON. The boolean is
// false if no event is available.
//
// Pod metadata only reaches ECS with a kube talker: orchestrator.* is emitted
// only when the queue runs one, and container.labels come from pod labels,
// which only the talker provides. Without it, a process linked to a container
// created through CreateContainer gets only container.* from the fields given
// there, and the name and namespace of a pod created through CreatePod are
// not emitted. Use GetEvent to read Process.Container and its Pod instead.
//
// A tag block in QueueAttr.RuleText still keeps its events from being dropped,
// but the ECS JSON does not show the tags. Use GetEvent to read Event.Tags.
func (queue *Queue) GetEventAsECS() ([]byte, bool, error) {
	var ecsBuf *C.char
	var ecsLen C.size_t

	r := C.get_event_as_ecs(queue.quarkQueue, &ecsBuf, &ecsLen)

	if r == -1 {
		return nil, false, fmt.Errorf("can't make ecs")
	} else if ecsBuf == nil {
		return nil, false, nil
	}

	b := C.GoBytes(unsafe.Pointer(ecsBuf), C.int(ecsLen))
	C.free(unsafe.Pointer(ecsBuf))

	return b, true, nil
}

// Lookup returns the Process associated with PID in quark's internal cache. It
// refreshes the process link to container metadata before it returns. A process
// that exited is found until its CacheGraceTime ends.
func (queue *Queue) Lookup(pid int) (Process, bool) {
	cProcess, _ := C.quark_process_lookup(queue.quarkQueue, C.int(pid))

	if cProcess == nil {
		return Process{}, false
	}

	process := processFromC(cProcess)
	queue.relationsFromC(&process, cProcess, nil)

	return process, true
}

// SocketLookup looks up the socket identified by the local and remote
// endpoints in quark's internal socket cache, mirroring
// quark_socket_lookup(3). Sockets are only tracked when the queue was
// opened with QQ_SOCK_CONN, which requires the EBPF backend. A closed
// socket remains visible with a non-zero CloseTime until it ages out
// after the queue's CacheGraceTime. The boolean is false if no such
// socket is known.
//
// quark caches sockets under the address family the kernel reports,
// so IPv4 traffic on a dual-stack AF_INET6 socket is cached with
// IPv4-mapped IPv6 addresses (::ffff:a.b.c.d). IPv4 endpoints may be
// given in either form: the AF_INET key is tried first and the
// IPv4-mapped AF_INET6 key second. A socket found through the mapped
// key reports Local and Remote in mapped form, as quark stores them.
func (queue *Queue) SocketLookup(local, remote netip.AddrPort) (Socket, bool) {
	if socket, ok := queue.socketLookup(local, remote, false); ok {
		return socket, true
	}
	if local.Addr().Unmap().Is4() && remote.Addr().Unmap().Is4() {
		return queue.socketLookup(local, remote, true)
	}

	return Socket{}, false
}

// socketLookup performs a single quark_socket_lookup(3) call. When
// mapped is set, IPv4 endpoints are converted to their IPv4-mapped
// AF_INET6 form before the lookup.
func (queue *Queue) socketLookup(local, remote netip.AddrPort, mapped bool) (Socket, bool) {
	clocal, ok := sockaddrToC(local, mapped)
	if !ok {
		return Socket{}, false
	}
	cremote, ok := sockaddrToC(remote, mapped)
	if !ok {
		return Socket{}, false
	}

	socket, _ := C.quark_socket_lookup(queue.quarkQueue, &clocal, &cremote)
	if socket == nil {
		return Socket{}, false
	}

	return socketFromC(socket), true
}

// SocketSnapshot returns a snapshot of all sockets in the cache,
// including recently closed sockets that still wait out the queue's
// CacheGraceTime. Sockets are only tracked when the queue was opened
// with QQ_SOCK_CONN.
func (queue *Queue) SocketSnapshot() []Socket {
	var sockets []Socket
	var iter C.struct_quark_socket_iter
	var qsk *C.struct_quark_socket

	C.quark_socket_iter_init(&iter, queue.quarkQueue)
	for qsk = C.quark_socket_iter_next(&iter); qsk != nil; qsk = C.quark_socket_iter_next(&iter) {
		sockets = append(sockets, socketFromC(qsk))
	}

	return sockets
}

// PasswdLookup looks up uid in quark's passwd(5) cache, mirroring
// quark_passwd_lookup(3). The boolean is false if uid is unknown.
func (queue *Queue) PasswdLookup(uid uint32) (Passwd, bool) {
	passwd, _ := C.quark_passwd_lookup(queue.quarkQueue, C.uid_t(uid))

	if passwd == nil {
		return Passwd{}, false
	}

	return Passwd{
		Name: C.GoString(passwd.name),
		Uid:  uint32(passwd.uid),
		Gid:  uint32(passwd.gid),
	}, true
}

// GroupLookup looks up gid in quark's group(5) cache, mirroring
// quark_group_lookup(3). The boolean is false if gid is unknown.
func (queue *Queue) GroupLookup(gid uint32) (Group, bool) {
	group, _ := C.quark_group_lookup(queue.quarkQueue, C.gid_t(gid))

	if group == nil {
		return Group{}, false
	}

	return Group{
		Name: C.GoString(group.name),
		Gid:  uint32(group.gid),
	}, true
}

// Block blocks until there are events or an undefined timeout
// expires. GetEvent should be called once Block returns.
func (queue *Queue) Block() error {
	event := make([]syscall.EpollEvent, 1)
	_, err := syscall.EpollWait(queue.epollFd, event, 100)
	if err != nil && errors.Is(err, syscall.EINTR) {
		err = nil
	}
	return err
}

// Snapshot returns all processes in the cache. It refreshes each process link
// to container metadata before it copies the process into the snapshot. It
// skips exited processes kept only as the parent or leader of
// others.
func (queue *Queue) Snapshot() []Process {
	var processes []Process
	var iter C.struct_quark_process_iter
	var qp *C.struct_quark_process

	copies := make(map[*C.struct_quark_process]*Process)
	C.quark_process_iter_init(&iter, queue.quarkQueue)
	for qp = C.quark_process_iter_next(&iter); qp != nil; qp = C.quark_process_iter_next(&iter) {
		process := processFromC(qp)
		queue.relationsFromC(&process, qp, copies)
		processes = append(processes, process)
	}

	return processes
}

// FileEvents returns the QQ_FE_* classes that the file events of an open
// queue collect: QueueAttr.FileEvents, or QQ_FE_DEFAULT for zero, less
// those the kernel can't give, like QQ_FE_LINK with no link hook to probe.
// It is zero without QQ_FILE or with a backend other than QQ_EBPF.
func (queue *Queue) FileEvents() int {
	return int(queue.quarkQueue.file_events)
}

// Stats returns statistics of an active queue.
func (queue *Queue) Stats() Stats {
	var stats Stats
	var cStats C.struct_quark_queue_stats

	C.quark_queue_get_stats(queue.quarkQueue, &cStats)
	stats.Insertions = uint64(cStats.insertions)
	stats.Removals = uint64(cStats.removals)
	stats.Aggregations = uint64(cStats.aggregations)
	stats.NonAggregations = uint64(cStats.non_aggregations)
	stats.Lost = uint64(cStats.lost)
	stats.GarbageCollections = uint64(cStats.garbage_collections)
	stats.RetainedProcesses = uint64(cStats.retained_processes)
	stats.StaleProcessEvents = uint64(cStats.stale_process_events)
	stats.BPFStateLost = uint64(cStats.bpf_state_lost)
	stats.BPFMetadataLost = uint64(cStats.bpf_metadata_lost)
	stats.BPFRetprobeMissed = uint64(cStats.bpf_retprobe_missed)
	stats.Stalls = uint64(cStats.stalls)
	stats.BPFRetprobeStatsValid = cStats.bpf_retprobe_stats_valid != 0
	stats.Backend = int(cStats.backend)

	return stats
}

// Sets quark verbosity globally, not per queue.
func SetVerbose(level int) {
	C.quark_verbose = C.int(level)
}

// Boottime returns the boottime epoch: the wallclock time of boot in
// nanoseconds since the Unix epoch. Adding it to a time-since-boot, as
// in Proc.TimeBoot, Exit.ExitTimeProcess, Socket.EstablishedTime and
// Socket.CloseTime, yields nanoseconds since the Unix epoch.
//
// The value is stable across calls, only a system clock step moves it
// once the accumulated change exceeds 10ms. Such system clock steps
// are expected to be rare for most systems as they do not include
// regular clock slewing that results in 0ns difference in Boottime.
// The C counterpart is cheap, but a cgo call per event is not: fetch
// it once per batch and convert with plain addition:
//
//	epoch := quark.Boottime()
//	for _, ev := range events {
//		wallclock := ev.Process.Proc.TimeBoot + epoch
//		...
//	}
//
// Times-since-boot are immune to system clock changes, convert at the
// last moment, when a time leaves the system for display or storage.
func Boottime() uint64 {
	return uint64(C.quark_get_boottime())
}

// DisableAggregation clears every entry in Quark's aggregation matrix.
// It must be called after OpenQueue and before the queue is consumed.
func (queue *Queue) DisableAggregation() error {
	for parent := 0; parent < int(C.RAW_NUM_TYPES); parent++ {
		for child := 0; child < int(C.RAW_NUM_TYPES); child++ {
			ret, err := C.quark_queue_set_agg_matrix(queue.quarkQueue, C.int(parent), C.int(child), nil)
			if ret != 0 {
				return wrapErrno(err)
			}
		}
	}
	return nil
}

func podInfoFromC(cp *C.struct_quark_pod) PodInfo {
	return PodInfo{
		UID:   C.GoString(cp.uid),
		Name:  C.GoString(cp.name),
		NS:    C.GoString(cp.ns),
		Phase: C.GoString(cp.phase),
	}
}

func containerInfoFromC(cc *C.struct_quark_container) ContainerInfo {
	ci := ContainerInfo{
		ContainerID:   C.GoString(cc.container_id),
		Runtime:       C.GoString(cc.runtime),
		Name:          C.GoString(cc.name),
		Image:         C.GoString(cc.image),
		ImageID:       C.GoString(cc.image_id),
		ImageName:     C.GoString(cc.image_name),
		ImageFullName: C.GoString(cc.image_full_name),
		ImageTag:      C.GoString(cc.image_tag),
		ImageHash:     C.GoString(cc.image_hash),
	}
	if cc.privileged != C.QUARK_PRIV_UNKNOWN {
		p := cc.privileged == C.QUARK_PRIV_YES
		ci.Privileged = &p
	}
	if cc.pod != nil {
		pi := podInfoFromC(cc.pod)
		ci.Pod = &pi
	}
	return ci
}

// processFromC converts the C process structure to a go process.
func processFromC(cProcess *C.struct_quark_process) Process {
	var process Process

	if cProcess == nil {
		return Process{}
	}

	process.Pid = uint32(cProcess.pid)
	if cProcess.flags&C.QUARK_F_PROC != 0 {
		interactive := C.quark_process_interactive(cProcess) == 1
		process.Proc = Proc{
			CapInheritable:  uint64(cProcess.proc_cap_inheritable),
			CapPermitted:    uint64(cProcess.proc_cap_permitted),
			CapEffective:    uint64(cProcess.proc_cap_effective),
			CapBset:         uint64(cProcess.proc_cap_bset),
			CapAmbient:      uint64(cProcess.proc_cap_ambient),
			TimeBoot:        uint64(cProcess.proc_time_boot),
			Ppid:            uint32(cProcess.proc_ppid),
			Uid:             uint32(cProcess.proc_uid),
			Gid:             uint32(cProcess.proc_gid),
			Suid:            uint32(cProcess.proc_suid),
			Sgid:            uint32(cProcess.proc_sgid),
			Euid:            uint32(cProcess.proc_euid),
			Egid:            uint32(cProcess.proc_egid),
			Pgid:            uint32(cProcess.proc_pgid),
			Sid:             uint32(cProcess.proc_sid),
			EntryLeader:     uint32(cProcess.proc_entry_leader),
			EntryLeaderType: uint32(cProcess.proc_entry_leader_type),
			TtyMajor:        uint32(cProcess.proc_tty_major),
			TtyMinor:        uint32(cProcess.proc_tty_minor),
			UtsInonum:       uint32(cProcess.proc_uts_inonum),
			IpcInonum:       uint32(cProcess.proc_ipc_inonum),
			MntInonum:       uint32(cProcess.proc_mnt_inonum),
			NetInonum:       uint32(cProcess.proc_net_inonum),
			EntityID:        C.GoString(&cProcess.proc_entity_id[0]),
			Valid:           true,
			Interactive:     interactive,
		}
	}
	if cProcess.flags&C.QUARK_F_EXIT != 0 {
		process.Exit = Exit{
			ExitCode:        int32(cProcess.exit_code),
			ExitTimeProcess: uint64(cProcess.exit_time_event),
			Valid:           true,
		}
	}
	process.Comm = C.GoString(&cProcess.comm[0])
	if cProcess.exe != nil {
		process.Exe = C.GoString(cProcess.exe)
	}
	if cProcess.cmdline != nil && cProcess.cmdline_len > 0 {
		b := C.GoBytes(unsafe.Pointer(cProcess.cmdline), C.int(cProcess.cmdline_len))
		nul := string(byte(0))
		b = bytes.TrimRight(b, nul)
		process.Cmdline = strings.Split(string(b), nul)
	}
	if cProcess.cwd != nil {
		process.Cwd = C.GoString(cProcess.cwd)
	}
	if cProcess.cgroup != nil {
		process.Cgroup = C.GoString(cProcess.cgroup)
	}
	process.PoisonTag = uint64(cProcess.poison_tag)
	if cProcess.container != nil {
		ci := containerInfoFromC(cProcess.container)
		process.Container = &ci
	}

	return process
}

// relationsFromC sets the Parent, GroupLeader, SessionLeader and EntryLeader of
// process from cProcess, if the queue has QQ_RELATIONS. Each one is a copy of
// the related process, without relations of its own.
//
// The copies argument maps each C process that has been copied to its copy. A
// process that is related more than once is copied once, and its copy is
// shared. Lookup and the event path pass nil, so only the relations of this one
// process share copies, for example a parent that is also the session leader.
// Snapshot passes one map for all of its processes, so processes with the same
// parent or leader share one copy of it.
//
// The container metadata of a related process is linked through its C pointer.
// A lookup by pid, as Lookup does, could find another process: a related
// process may have exited and its pid been given to a new one.
func (queue *Queue) relationsFromC(process *Process,
	cProcess *C.struct_quark_process,
	copies map[*C.struct_quark_process]*Process) {
	if !queue.relations || cProcess == nil {
		return
	}
	relation := func(c *C.struct_quark_process) *Process {
		if c == nil {
			return nil
		}
		if p, ok := copies[c]; ok {
			return p
		}
		if copies == nil {
			copies = make(map[*C.struct_quark_process]*Process)
		}
		C.link_container_data(queue.quarkQueue, c)
		p := processFromC(c)
		copies[c] = &p
		return &p
	}

	process.Parent = relation(cProcess.parent)
	process.GroupLeader = relation(cProcess.group_leader)
	process.SessionLeader = relation(cProcess.session_leader)
	process.EntryLeader = relation(cProcess.entry_leader)
}

func addrPortFromQuarkSockaddr(csa *C.struct_quark_sockaddr) netip.AddrPort {
	var addr netip.Addr

	if csa.af == C.AF_INET {
		var addr4 [4]byte

		addr4[0] = csa.u[0]
		addr4[1] = csa.u[1]
		addr4[2] = csa.u[2]
		addr4[3] = csa.u[3]
		addr = netip.AddrFrom4(addr4)
	} else if csa.af == C.AF_INET6 {
		addr = netip.AddrFrom16(csa.u)
	}

	port := uint16(csa.port)>>8 | uint16(csa.port)<<8

	return netip.AddrPortFrom(addr, port)
}

// sockaddrToC converts a netip.AddrPort to quark's sockaddr
// representation, the inverse of addrPortFromQuarkSockaddr. IPv4
// addresses, including IPv4-mapped IPv6 ones, become AF_INET, or
// AF_INET6 in IPv4-mapped form when mapped is set. The boolean is
// false if the address is invalid.
func sockaddrToC(ap netip.AddrPort, mapped bool) (C.struct_quark_sockaddr, bool) {
	var csa C.struct_quark_sockaddr

	addr := ap.Addr().Unmap()
	switch {
	case addr.Is4() && mapped:
		csa.af = C.AF_INET6
		addr16 := addr.As16() // As16 of an IPv4 address is its IPv4-mapped form.
		copy(csa.u[:], addr16[:])
	case addr.Is4():
		csa.af = C.AF_INET
		addr4 := addr.As4()
		copy(csa.u[:4], addr4[:])
	case addr.Is6():
		csa.af = C.AF_INET6
		addr16 := addr.As16()
		copy(csa.u[:], addr16[:])
	default:
		return csa, false
	}

	// quark stores ports in network byte order.
	port := ap.Port()
	csa.port = C.u16(port>>8 | port<<8)

	return csa, true
}

func socketFromC(cSocket *C.struct_quark_socket) Socket {
	var socket Socket

	socket.Local = addrPortFromQuarkSockaddr(&cSocket.local)
	socket.Remote = addrPortFromQuarkSockaddr(&cSocket.remote)
	socket.PidOrigin = uint32(cSocket.pid_origin)
	socket.PidLastUse = uint32(cSocket.pid_last_use)
	socket.EstablishedTime = uint64(cSocket.established_time)
	socket.CloseTime = uint64(cSocket.close_time)
	socket.BytesSent = uint64(cSocket.bytes_sent)
	socket.BytesReceived = uint64(cSocket.bytes_received)

	return socket
}

func packetFromC(cPacket *C.struct_quark_packet) Packet {
	var packet Packet

	packet.Direction = int(cPacket.direction)
	packet.Origin = int(cPacket.origin)
	packet.OrigLen = int(cPacket.orig_len)

	return packet
}

func fileFromC(cFile *C.struct_quark_file) File {
	var file File

	file.Path = C.GoString(cFile.path)
	file.OldPath = C.GoString(cFile.old_path)
	file.SymTarget = C.GoString(cFile.sym_target)
	file.Inode = uint64(cFile.inode)
	file.Atime = uint64(cFile.atime)
	file.Mtime = uint64(cFile.mtime)
	file.Ctime = uint64(cFile.ctime)
	file.Size = uint64(cFile.size)
	file.Mode = uint32(cFile.mode)
	file.Uid = uint32(cFile.uid)
	file.Gid = uint32(cFile.gid)
	file.OpMask = uint32(cFile.op_mask)
	file.ChangeMask = uint32(cFile.change_mask)

	return file
}

func ptraceFromC(cPtrace *C.struct_quark_ptrace) Ptrace {
	var ptrace Ptrace

	ptrace.ChildPid = uint32(cPtrace.child_pid)
	ptrace.Request = int64(cPtrace.request)
	ptrace.Addr = uint64(cPtrace.addr)
	ptrace.Data = uint64(cPtrace.data)

	return ptrace
}

func mprotectFromC(cMprotect *C.struct_quark_mprotect) Mprotect {
	var mprotect Mprotect

	mprotect.VmaStart = uint64(cMprotect.vma_start)
	mprotect.VmaEnd = uint64(cMprotect.vma_end)
	mprotect.PrevProt = uint64(cMprotect.prev_prot)
	mprotect.ReqProt = uint64(cMprotect.req_prot)
	mprotect.EffectiveProt = uint64(cMprotect.effective_prot)
	mprotect.Inode = uint64(cMprotect.inode)
	mprotect.DevMajor = uint32(cMprotect.dev_major)
	mprotect.DevMinor = uint32(cMprotect.dev_minor)
	mprotect.FileBacked = cMprotect.file_backed != 0
	mprotect.Path = C.GoString(cMprotect.path)

	return mprotect
}

func moduleLoadFromC(cM *C.struct_quark_module_load) ModuleLoad {
	var ml ModuleLoad

	ml.Name = C.GoString(cM.name)
	ml.Version = C.GoString(cM.version)
	ml.SrcVersion = C.GoString(cM.src_version)

	return ml
}

func shmFromC(cShm *C.struct_quark_shm) (any, error) {
	switch cShm.kind {
	case C.QUARK_SHM_SHMGET:
		var shmget ShmGet

		shmget.Key = int64(cShm.shmget_key)
		shmget.Shmflg = int64(cShm.shmget_shmflg)
		shmget.Size = uint64(cShm.shmget_size)

		return shmget, nil
	case C.QUARK_SHM_SHM_OPEN:
		var shmopen ShmOpen

		shmopen.Path = C.GoString(cShm.path)

		return shmopen, nil
	case C.QUARK_SHM_MEMFD_CREATE:
		fallthrough
	case C.QUARK_SHM_MEMFD_OPEN:
		var memfd MemFd

		memfd.Flags = uint32(cShm.memfd_create_flags)
		memfd.Kind = int(cShm.kind)
		memfd.Path = C.GoString(cShm.path)

		return memfd, nil
	}

	return nil, fmt.Errorf("invalid shm kind")
}

// optCString returns a C string allocated with C.CString, or nil when s is
// empty. The result may always be passed to C.free, which ignores nil.
func optCString(s string) *C.char {
	if s == "" {
		return nil
	}
	return C.CString(s)
}

// CreatePod inserts a new pod into the queue's pod tree. Returns syscall.EEXIST
// if a pod with the same uid is already present. A pod passed to RemovePod
// stays present until the cache grace time ends, so creating the same uid
// within that window also returns syscall.EEXIST. The result is a data copy.
// Without a kube talker the pod does not appear in GetEventAsECS output, see
// there.
func (queue *Queue) CreatePod(uid, name, ns, phase string) (PodInfo, error) {
	cUID := C.CString(uid)
	defer C.free(unsafe.Pointer(cUID))
	cName := optCString(name)
	defer C.free(unsafe.Pointer(cName))
	cNS := optCString(ns)
	defer C.free(unsafe.Pointer(cNS))
	cPhase := optCString(phase)
	defer C.free(unsafe.Pointer(cPhase))

	pod, err := C.quark_pod_create(queue.quarkQueue, cUID, cName, cNS, cPhase)
	if pod == nil {
		return PodInfo{}, wrapErrno(err)
	}
	return podInfoFromC(pod), nil
}

// LookupPod returns a copy of the pod data. The boolean is false if absent.
func (queue *Queue) LookupPod(uid string) (PodInfo, bool) {
	cUID := C.CString(uid)
	defer C.free(unsafe.Pointer(cUID))

	pod := C.quark_pod_lookup(queue.quarkQueue, cUID)
	if pod == nil {
		return PodInfo{}, false
	}
	return podInfoFromC(pod), true
}

// imageParts parses an image reference as the container runtimes do, and
// returns its short name, its full name and its tag. The short name is the
// last component of the full name. A reference without a tag has the tag
// latest, a digest alone too. ok is false if the reference does not parse.
func imageParts(image string) (name, fullName, tag string, ok bool) {
	ref, err := reference.ParseNormalizedNamed(image)
	if err != nil {
		return "", "", "", false
	}
	fullName = ref.Name()
	name = fullName[strings.LastIndexByte(fullName, '/')+1:]
	tag = "latest"
	if tagged, isTagged := ref.(reference.NamedTagged); isTagged {
		tag = tagged.Tag()
	}
	return name, fullName, tag, true
}

// cContainerImage returns the image and its parts in C strings, and a
// function that frees them. An empty image is no image, nil. An image that
// does not parse has no parts.
func cContainerImage(image string) (*C.struct_quark_container_image, func()) {
	if image == "" {
		return nil, func() {}
	}
	ci := new(C.struct_quark_container_image)
	ci.raw = C.CString(image)
	if name, fullName, tag, ok := imageParts(image); ok {
		ci.name = C.CString(name)
		ci.full_name = C.CString(fullName)
		ci.tag = C.CString(tag)
	}
	return ci, func() {
		C.free(unsafe.Pointer(ci.raw))
		C.free(unsafe.Pointer(ci.name))
		C.free(unsafe.Pointer(ci.full_name))
		C.free(unsafe.Pointer(ci.tag))
	}
}

// CreateContainer inserts a new container into the queue's container tree.
// The containerID is the bare hex id. A "<runtime>://" prefix as in
// "containerd://<id>" is also accepted: the prefix is stripped and becomes
// ContainerInfo.Runtime, which is "unknown" for a container created without
// one. ContainerInfo.ContainerID is always the bare id. LookupContainer and
// RemoveContainer take either form too. If podUID is non-empty the container
// is linked to that pod, which must already
// exist. Returns syscall.EEXIST if a container with the same containerID is
// already present. A container passed to RemoveContainer, or whose pod was
// passed to RemovePod, stays present until the cache grace time ends, so
// creating the same containerID within that window also returns
// syscall.EEXIST. The result is a data copy.
//
// The image is parsed as the container runtimes do. "nginx:1.25" has
// ImageName "nginx", ImageFullName "docker.io/library/nginx" and ImageTag
// "1.25". An image without a tag has ImageTag "latest". An image that does
// not parse is kept in Image, and has no ImageName, ImageFullName or
// ImageTag. An empty image is no image.
func (queue *Queue) CreateContainer(containerID, podUID, name, image string) (ContainerInfo, error) {
	cContainerID := C.CString(containerID)
	defer C.free(unsafe.Pointer(cContainerID))
	cPodUID := optCString(podUID)
	defer C.free(unsafe.Pointer(cPodUID))
	cName := optCString(name)
	defer C.free(unsafe.Pointer(cName))
	cImage, freeImage := cContainerImage(image)
	defer freeImage()

	container, err := C.quark_container_create_with_image(queue.quarkQueue,
		cContainerID, cPodUID, cName, cImage)
	if container == nil {
		return ContainerInfo{}, wrapErrno(err)
	}
	return containerInfoFromC(container), nil
}

// SetContainerImage replaces the image of a container, parsed as in
// CreateContainer. An image that does not parse clears ImageName,
// ImageFullName and ImageTag. An empty image clears the image and its parts.
// ImageID and ImageHash stay. Returns syscall.ESRCH if the containerID is
// absent.
func (queue *Queue) SetContainerImage(containerID, image string) error {
	cContainerID := C.CString(containerID)
	defer C.free(unsafe.Pointer(cContainerID))
	cImage, freeImage := cContainerImage(image)
	defer freeImage()

	ret, err := C.quark_container_set_image(queue.quarkQueue, cContainerID,
		cImage)
	if ret == -1 {
		return wrapErrno(err)
	}
	return nil
}

// RemovePod schedules the current pod with this UID for removal after the
// cache grace time. Its child containers are also removed. Lookups keep
// succeeding until then. Removal is final and cannot be cancelled. Repeated
// calls do not extend the grace time and still succeed. Returns syscall.ESRCH
// if the UID is absent.
func (queue *Queue) RemovePod(uid string) error {
	cUID := C.CString(uid)
	defer C.free(unsafe.Pointer(cUID))

	ret, err := C.quark_pod_remove(queue.quarkQueue, cUID)
	if ret == -1 {
		return wrapErrno(err)
	}
	return nil
}

// RemoveContainer schedules the current container with this ID for removal
// after the cache grace time, independently of its pod. Lookups keep
// succeeding until then. Removal is final and cannot be cancelled. Repeated
// calls do not extend the grace time and still succeed. Returns syscall.ESRCH
// if the ID is absent.
func (queue *Queue) RemoveContainer(containerID string) error {
	cID := C.CString(containerID)
	defer C.free(unsafe.Pointer(cID))

	ret, err := C.quark_container_remove(queue.quarkQueue, cID)
	if ret == -1 {
		return wrapErrno(err)
	}
	return nil
}

// LookupContainer returns a copy of the container data. The boolean is false if absent.
func (queue *Queue) LookupContainer(containerID string) (ContainerInfo, bool) {
	cContainerID := C.CString(containerID)
	defer C.free(unsafe.Pointer(cContainerID))

	container := C.quark_container_lookup(queue.quarkQueue, cContainerID)
	if container == nil {
		return ContainerInfo{}, false
	}
	return containerInfoFromC(container), true
}

func ttyFromC(cTty *C.struct_quark_tty) Tty {
	var tty Tty
	var t *C.struct_quark_tty

	tty.Major = uint16(cTty.major)
	tty.Minor = uint16(cTty.minor)
	tty.Cols = uint16(cTty.cols)
	tty.Rows = uint16(cTty.rows)
	tty.Cflag = uint32(cTty.cflag)
	tty.Iflag = uint32(cTty.iflag)
	tty.Lflag = uint32(cTty.lflag)
	tty.Oflag = uint32(cTty.oflag)
	tty.Truncated = uint64(cTty.truncated)

	for t = cTty; t != nil; t = t.next {
		data := unsafe.Pointer(uintptr(unsafe.Pointer(t)) + unsafe.Sizeof(*t))
		chunk := C.GoBytes(data, C.int(t.data_len))
		tty.Data = append(tty.Data, chunk)
	}

	return tty
}

// newTestQueue returns a backend-less queue for tests that only exercise
// the process and container caches. cgo is not available in _test.go files,
// so this lives here, mirroring the "exported for testing only" section of
// quark.h.
func newTestQueue() *Queue {
	p := C.calloc(C.size_t(1), C.sizeof_struct_quark_queue)
	if p == nil {
		panic("cannot allocate test queue")
	}
	qq := (*C.struct_quark_queue)(p)
	C.quark_queue_init_bare(qq)
	qq.cache_grace_time = C.u64(math.MaxUint64)
	return &Queue{quarkQueue: qq, epollFd: -1}
}

// matchTestContainer returns the number of the pass or drop rule that ends
// the evaluation of the ruleset on an event of a process in the container,
// or -1 if none does. For the tests only, as newTestQueue.
func matchTestContainer(queue *Queue, ruleset *C.struct_quark_ruleset,
	containerID string) int {
	cContainerID := C.CString(containerID)
	defer C.free(unsafe.Pointer(cContainerID))
	// C memory, the event points to the process
	qp := (*C.struct_quark_process)(C.calloc(1, C.sizeof_struct_quark_process))
	defer C.free(unsafe.Pointer(qp))
	qev := (*C.struct_quark_event)(C.calloc(1, C.sizeof_struct_quark_event))
	defer C.free(unsafe.Pointer(qev))
	if qp == nil || qev == nil {
		panic("cannot allocate test event")
	}

	qp.container = C.quark_container_lookup(queue.quarkQueue, cContainerID)
	qev.process = qp
	rule := C.quark_ruleset_match(ruleset, qev)
	if rule == nil {
		return -1
	}
	return int(rule.number)
}

// expireTestGrace makes removed pods and containers collectable on the
// next GetEvent.
func expireTestGrace(queue *Queue) {
	queue.quarkQueue.cache_grace_time = 0
}
