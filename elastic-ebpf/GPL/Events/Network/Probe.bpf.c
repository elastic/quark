// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause

/*
 * Copyright (C) 2021 Elasticsearch BV
 *
 * This software is dual-licensed under the BSD 2-Clause and GPL v2 licenses.
 * You may choose either one of them if you use this software.
 */

#include "vmlinux.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "Helpers.h"
#include "Network.h"
#include "State.h"
#include "Varlen.h"

DECL_FUNC_RET(inet_csk_accept);

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 131072);
    __type(key, struct sock *);
    __type(value, u32);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} sk_to_tgid SEC(".maps");

struct dns_ctx {
    /*
     * which nest index we are, only meaningful on the first one,
     * saves having a map just to store an int
     */
    u32 nest;
    u64 scratch64;
    struct ebpf_dns_event event; /* must be last */
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(struct dns_ctx) + MAX_DNS_PACKET);
    __uint(max_entries, 3);
} dns_ctx_map SEC(".maps");

struct dns_ctx *
get_dns_ctx(void)
{
    struct dns_ctx *ctx, *zero_ctx;

    zero_ctx = bpf_map_lookup_elem(&dns_ctx_map, &(int){0});
    if (zero_ctx == NULL)
        return (NULL);
    ctx = bpf_map_lookup_elem(&dns_ctx_map, &zero_ctx->nest);
    if (ctx == NULL)
        return (NULL);
    zero_ctx->nest++;

    return (ctx);
}

void
put_dns_ctx(void)
{
	struct dns_ctx *zero_ctx;

	zero_ctx = bpf_map_lookup_elem(&dns_ctx_map, &(int){0});
	if (zero_ctx == NULL)
		return;
	zero_ctx->nest--;
}

static int inet_csk_accept__exit(struct sock *sk)
{
    if (!sk)
        goto out;
    if (ebpf_events_is_trusted_pid())
        goto out;

    struct ebpf_net_event *event = get_zeroed_event_buffer(sizeof(*event));
    if (!event)
        goto out;

    if (ebpf_network_event__fill(event, sk))
        goto out;

    event->hdr.type = EBPF_EVENT_NETWORK_CONNECTION_ACCEPTED;
    if (ebpf_ringbuf_write(&ringbuf, event, sizeof(*event), 0) == 0) {
        // Record this socket so we can emit a close
        u32 tgid = event->pids.tgid;
        (void)bpf_map_update_elem(&sk_to_tgid, &sk, &tgid, BPF_ANY);
    }

out:
    return 0;
}

SEC("fexit/inet_csk_accept")
int BPF_PROG(fexit__inet_csk_accept)
{
    struct sock *ret = FUNC_RET_READ(___type(ret), inet_csk_accept);
    int r;

    preempt_disable();
    r = inet_csk_accept__exit(ret);
    preempt_enable();

    return r;
}

SEC("kretprobe/inet_csk_accept")
int BPF_KRETPROBE(kretprobe__inet_csk_accept, struct sock *ret)
{
    int r;

    preempt_disable();
    r = inet_csk_accept__exit(ret);
    preempt_enable();

    return r;
}

static int tcp_connect(struct sock *sk, int ret)
{
    if (ret)
        goto out;
    if (ebpf_events_is_trusted_pid())
        goto out;

    struct ebpf_net_event *event = get_zeroed_event_buffer(sizeof(*event));
    if (!event)
        goto out;

    if (ebpf_network_event__fill(event, sk))
        goto out;

    event->hdr.type = EBPF_EVENT_NETWORK_CONNECTION_ATTEMPTED;
    if (ebpf_ringbuf_write(&ringbuf, event, sizeof(*event), 0) == 0) {
        // Record this socket so we can emit a close
        u32 tgid = event->pids.tgid;
        (void)bpf_map_update_elem(&sk_to_tgid, &sk, &tgid, BPF_ANY);
    }

out:
    return 0;
}

SEC("fexit/tcp_v4_connect")
int BPF_PROG(fexit__tcp_v4_connect, struct sock *sk, struct sockaddr *uaddr, int addr_len, int ret)
{
    int r;

    preempt_disable();
    r = tcp_connect(sk, ret);
    preempt_enable();

    return r;
}

SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(kprobe__tcp_v4_connect, struct sock *sk)
{
    struct ebpf_events_state state = {};
    state.tcp_v4_connect.sk        = sk;

    preempt_disable();
    if (ebpf_events_is_trusted_pid())
        goto out;
    ebpf_events_state__set(EBPF_EVENTS_STATE_TCP_V4_CONNECT, &state);

out:
    preempt_enable();
    return 0;
}

SEC("kretprobe/tcp_v4_connect")
int BPF_KRETPROBE(kretprobe__tcp_v4_connect, int ret)
{
    struct ebpf_events_state *state;
    struct sock *sk;
    int r;

    preempt_disable();
    r = 0;
    state = ebpf_events_state__get(EBPF_EVENTS_STATE_TCP_V4_CONNECT);
    if (!state)
        goto out;

    sk = state->tcp_v4_connect.sk;
    ebpf_events_state__del(EBPF_EVENTS_STATE_TCP_V4_CONNECT);
    r = tcp_connect(sk, ret);

out:
    preempt_enable();
    return r;
}

SEC("fexit/tcp_v6_connect")
int BPF_PROG(fexit__tcp_v6_connect, struct sock *sk, struct sockaddr *uaddr, int addr_len, int ret)
{
    int r;

    preempt_disable();
    r = tcp_connect(sk, ret);
    preempt_enable();

    return r;
}

SEC("kprobe/tcp_v6_connect")
int BPF_KPROBE(kprobe__tcp_v6_connect, struct sock *sk)
{
    struct ebpf_events_state state = {};
    state.tcp_v6_connect.sk        = sk;

    preempt_disable();
    if (ebpf_events_is_trusted_pid())
        goto out;
    ebpf_events_state__set(EBPF_EVENTS_STATE_TCP_V6_CONNECT, &state);

out:
    preempt_enable();
    return 0;
}

SEC("kretprobe/tcp_v6_connect")
int BPF_KRETPROBE(kretprobe__tcp_v6_connect, int ret)
{
    struct ebpf_events_state *state;
    struct sock *sk;
    int r;

    preempt_disable();
    r = 0;
    state = ebpf_events_state__get(EBPF_EVENTS_STATE_TCP_V6_CONNECT);
    if (!state)
        goto out;

    sk = state->tcp_v6_connect.sk;
    ebpf_events_state__del(EBPF_EVENTS_STATE_TCP_V6_CONNECT);
    r = tcp_connect(sk, ret);

out:
    preempt_enable();

    return r;
}

/*
 * tcp_disconnect() clears the local address and the remote port, so a
 * connection it ends must be reported from there or the close won't match the
 * connect. That happens when a blocking connect() fails, or when connect() is
 * called again on a socket whose connection failed. tcp_close() also calls it
 * on an abortive close, after reporting the close itself, so only sockets
 * still in sk_to_tgid are reported from tcp_disconnect().
 */
static int tcp_conn_closed(struct sock *sk, bool disconnect)
{
    if (ebpf_events_is_trusted_pid())
        goto out;

    struct tcp_sock *tp = (struct tcp_sock *)sk;
    u64 bytes_sent      = BPF_CORE_READ(tp, bytes_sent);
    u64 bytes_received  = BPF_CORE_READ(tp, bytes_received);

    // Only process sockets we added, but since storage is limited, fall back to
    // looking at bytes if we're full. That fallback can't be used for
    // disconnects, since tcp_disconnect() can't tell whether tcp_close()
    // already reported the socket. If the map is full, the close of a
    // disconnected socket is lost rather than reported twice.
    if (bpf_map_delete_elem(&sk_to_tgid, &sk) != 0 &&
        (disconnect || (bytes_sent == 0 && bytes_received == 0)))
        goto out;

    // Disconnected, already reported by tcp_disconnect()
    if (BPF_CORE_READ(sk, __sk_common.skc_dport) == 0)
        goto out;

    struct ebpf_net_event *event = get_zeroed_event_buffer(sizeof(*event));
    if (!event)
        goto out;

    if (ebpf_network_event__fill(event, sk))
        goto out;

    event->net.tcp.close.bytes_sent     = bytes_sent;
    event->net.tcp.close.bytes_received = bytes_received;

    event->hdr.type = EBPF_EVENT_NETWORK_CONNECTION_CLOSED;
    ebpf_ringbuf_write(&ringbuf, event, sizeof(*event), 0);

out:
    return 0;
}

SEC("fentry/tcp_close")
int BPF_PROG(fentry__tcp_close, struct sock *sk, long timeout)
{
    int r;

    preempt_disable();
    r = tcp_conn_closed(sk, false);
    preempt_enable();

    return r;
}

SEC("kprobe/tcp_close")
int BPF_KPROBE(kprobe__tcp_close, struct sock *sk, long timeout)
{
    int r;

    preempt_disable();
    r = tcp_conn_closed(sk, false);
    preempt_enable();

    return r;
}

SEC("fentry/tcp_disconnect")
int BPF_PROG(fentry__tcp_disconnect, struct sock *sk, int flags)
{
    int r;

    preempt_disable();
    r = tcp_conn_closed(sk, true);
    preempt_enable();

    return r;
}

SEC("kprobe/tcp_disconnect")
int BPF_KPROBE(kprobe__tcp_disconnect, struct sock *sk, int flags)
{
    int r;

    preempt_disable();
    r = tcp_conn_closed(sk, true);
    preempt_enable();

    return r;
}

/* linux/if_ether.h */
#define ETH_P_IP   0x0800
#define ETH_P_IPV6 0x86DD

/* linux/ipv6.h, the extension headers that may precede UDP.
 * IPv6 extension headers are optional packet headers that a
 * sender can add between the fixed IPv6 base header (40 bytes)
 * and the upper-layer header (e.g. TCP, UDP).
 */
#define NEXTHDR_HOP     0
#define NEXTHDR_UDP     17
#define NEXTHDR_ROUTING 43
#define NEXTHDR_DEST    60

/*
 * RFC 8200 recommends Hop-by-Hop, Destination Options, Routing and a second
 * Destination Options, in that order, each at most once.
 */
#define MAX_IPV6_EXTHDRS 4

/*
 * Walk the IPv6 extension header chain and return the offset of the UDP
 * header or -1 if the datagram isn't UDP / has a header we don't follow.
 *
 * Only Hop-by-Hop, Routing and Destination Options are followed. Real
 * fragments are reassembled before ingress, which removes the Fragment
 * header, and egress runs before fragmentation. An atomic fragment
 * (deprecated in RFC 8021, Linux no longer sends them) keeps its
 * Fragment header through delivery and is not captured.
 */
static int skb_ipv6_udp_offset(struct __sk_buff *skb)
{
    struct {
        u8 nexthdr;
        u8 hdrlen;
    } ext;
    u8 next;
    u32 off;
    int i;

    if (bpf_skb_load_bytes(skb, offsetof(struct ipv6hdr, nexthdr), &next,
        sizeof(next)))
        return (-1);
    off = sizeof(struct ipv6hdr);

#pragma unroll
    for (i = 0; i < MAX_IPV6_EXTHDRS; i++) {
        if (next == NEXTHDR_UDP)
            return (off);
        if (next != NEXTHDR_HOP && next != NEXTHDR_ROUTING &&
            next != NEXTHDR_DEST)
            return (-1);
        if (bpf_skb_load_bytes(skb, off, &ext, sizeof(ext)))
            return (-1);
        next = ext.nexthdr;
        /* hdrlen is in 8 octet units, not counting the first 8 */
        off += ((u32)ext.hdrlen + 1) << 3;
    }

    return (next == NEXTHDR_UDP ? (int)off : -1);
}

/*
 * Find the UDP header of the datagram.
 * Returns the offset of the UDP header, -1 if this isn't UDP.
 */
static int skb_udp_offset(struct __sk_buff *skb)
{
    if (skb->protocol == bpf_htons(ETH_P_IP)) {
        struct iphdr ip;

        if (bpf_skb_load_bytes(skb, 0, &ip, sizeof(ip)))
            return (-1);
        if (ip.protocol != IPPROTO_UDP)
            return (-1);

        return (ip.ihl << 2);
    } else if (skb->protocol == bpf_htons(ETH_P_IPV6))
        return (skb_ipv6_udp_offset(skb));

    return (-1);
}

/*
 * See cgroub_skb/egress, pretty please.
 */
static int skb_in_or_egress(struct __sk_buff *skb, int direction)
{
    struct udphdr udp;
    struct bpf_sock *sk;
    struct dns_ctx *ctx;
    u32 *tgid, cap_len;
    int l4off;
    struct ebpf_dns_event *event;

    /*
     * This function runs for every packet of the machine, TCP included,
     * and nearly all calls exit through one of the checks below. Keep
     * these checks fast and free of anything that costs.
     */
    if (skb->family != AF_INET && skb->family != AF_INET6)
        return (1);
    if ((sk = skb->sk) == NULL)
        return (1);
    if ((sk = bpf_sk_fullsock(sk)) == NULL)
        return (1);
    if (sk->protocol != IPPROTO_UDP)
        return (1);

    if ((l4off = skb_udp_offset(skb)) < 0)
        return (1);
    if (bpf_skb_load_bytes(skb, l4off, &udp, sizeof(udp)))
        return (1);

    if (bpf_ntohs(udp.dest) != 53 && bpf_ntohs(udp.source) != 53)
        return (1);

    preempt_disable();
    if ((ctx = get_dns_ctx()) == NULL)
        goto out;

    /*
     * Needed for kernels prior to cd17d38f8b28f808c368121041c0a4fa91757e0d
     * bpf: Permits pointers on stack for helper calls
     */
    ctx->scratch64 = (u64)sk;
    tgid = bpf_map_lookup_elem(&sk_to_tgid, &ctx->scratch64);
    if (tgid == NULL)
        goto ignore;

    cap_len = skb->len;
    /*
     * verifier will complain, even with a skb->len
     * check at the beginning.
     */
    if (cap_len > MAX_DNS_PACKET)
        cap_len = MAX_DNS_PACKET;

    /*
     * The minimum below is sized for IPv4, an IPv6 datagram needs 20 more
     * bytes before it can hold a DNS header. Kept as its own constant
     * comparison, see the verifier notes that follow.
     */
    if (skb->protocol == bpf_htons(ETH_P_IPV6) &&
        cap_len < (sizeof(struct ipv6hdr) + sizeof(udp) + 12))
        goto ignore;

    /*
     * Yes this code is weird, but it convinces old verifiers (5.10), don't
     * blame me, be sure to test 5.10 if you change it.  The minimal packet
     * should be iphlen + udphlen + 12(dns header size). Old verifiers
     * (5.10) are very sensitive here and a non constant right expression
     * (since iphlen is not constant due to options) fails. Do what we can
     * and filter the remaining bad packets in userland, same applies to
     * ipv6 extension headers. Also be careful with `if cap_len > 0`, as
     * clang will compile it to a JNZ, which doesn't adjust umin, causing
     * the bpf_skb_load_bytes() down below to think cap_len can be zero.
     */
    if (cap_len >= (sizeof(struct iphdr) + sizeof(udp) + 12)) {
        event = &ctx->event;

        event->hdr.type    = EBPF_EVENT_NETWORK_DNS_PKT;
        event->hdr.ts      = bpf_ktime_get_boot_ns();
        event->tgid        = *tgid;
        event->cap_len     = cap_len;
        event->orig_len    = skb->len;
        event->direction   = direction;

        /*
         * 5.10 kernels on clang-20+, for $REASONS, will result in code here
         * that loses track of cap_len, so cap_len will be unbound (R4 in
         * bpf_skb_load_bytes()).
         */
        barrier_var(cap_len);
        if (cap_len > MAX_DNS_PACKET ||
            cap_len < (__u32)(sizeof(struct iphdr) + sizeof(udp) + 12))
                goto ignore;
        if (bpf_skb_load_bytes(skb, 0, event->packet, cap_len))
            goto ignore;

        ebpf_ringbuf_write(&ringbuf, event, sizeof(*event) + cap_len, 0);
    }

ignore:
    put_dns_ctx();
out:
    preempt_enable();

    return (1);
}

/*
 * This probe can and will trigger from softirq as well as process context!
 * Which means it actually interrupts and runs interleaved with whatever probe
 * the cpu happened to be running. This also means egress/ingress can nest onto
 * *anything*, including another egress/ingress, or a fork, exec or
 * *anything*. Therefore you *MUST* not use any of the per cpu data structures
 * that the others probes do *DON'T* use get_event_buffer(). Use get_dns_ctx()
 * and put_dns_ctx() to properly nest it.
 */
SEC("cgroup_skb/egress")
int skb_egress(struct __sk_buff *skb)
{
    return (skb_in_or_egress(skb, EBPF_NETWORK_DIR_EGRESS));
}

/*
 * See cgroub_skb/egress, pretty please.
 */
SEC("cgroup_skb/ingress")
int skb_ingress(struct __sk_buff *skb)
{
    return (skb_in_or_egress(skb, EBPF_NETWORK_DIR_INGRESS));
}

static int sk_maybe_save_tgid(struct bpf_sock *sk)
{
    u32 tgid, *old;
    struct dns_ctx *ctx;

    if (sk->protocol != IPPROTO_UDP)
        return (1);

    tgid = bpf_get_current_pid_tgid() >> 32;

    /*
     * Needed for kernels prior to f79efcb0075a20633cbf9b47759f2c0d538f78d8
     * bpf: Permits pointers on stack for helper calls
     */
    ctx = get_dns_ctx();
    if (ctx == NULL)
        return (1);
    ctx->scratch64 = (u64)sk;
    /*
     * Only write if the owner changed. We get here on every sendto() and
     * recvfrom(), from every thread sharing the socket, and an update takes
     * a lock to swap in a new element, while a lookup is lockless.
     *
     * Checking for a trusted PID costs another lookup, so we only do so
     * when there is something to write.
     */
    old = bpf_map_lookup_elem(&sk_to_tgid, &ctx->scratch64);
    if ((old == NULL || *old != tgid) && !ebpf_events_is_trusted_pid())
        bpf_map_update_elem(&sk_to_tgid, &ctx->scratch64, &tgid, BPF_ANY);
    put_dns_ctx();

    return (1);
}

/*
 * We save tgid again in send/recv/connect as the file descriptor might have
 * been passed to another process.
 */
static int sockaddr_hook(struct bpf_sock_addr *sa)
{
    int r;

    preempt_disable();
    r = sk_maybe_save_tgid(sa->sk);
    preempt_enable();

    return r;
}

SEC("cgroup/sendmsg4")
int sendmsg4(struct bpf_sock_addr *sa)
{
    return sockaddr_hook(sa);
}

SEC("cgroup/recvmsg4")
int recvmsg4(struct bpf_sock_addr *sa)
{
    return sockaddr_hook(sa);
}

SEC("cgroup/connect4")
int connect4(struct bpf_sock_addr *sa)
{
    return sockaddr_hook(sa);
}

SEC("cgroup/sendmsg6")
int sendmsg6(struct bpf_sock_addr *sa)
{
    return sockaddr_hook(sa);
}

SEC("cgroup/recvmsg6")
int recvmsg6(struct bpf_sock_addr *sa)
{
    return sockaddr_hook(sa);
}

SEC("cgroup/connect6")
int connect6(struct bpf_sock_addr *sa)
{
    return sockaddr_hook(sa);
}

SEC("cgroup/sock_create")
int sock_create(struct bpf_sock *sk)
{
    int r;

    preempt_disable();
    r = sk_maybe_save_tgid(sk);
    preempt_enable();

    return r;
}

SEC("cgroup/sock_release")
int sock_release(struct bpf_sock *sk)
{
    struct dns_ctx *ctx;

    preempt_disable();
    if (sk->protocol != IPPROTO_UDP)
        goto out;

    /*
     * Needed for kernels prior to f79efcb0075a20633cbf9b47759f2c0d538f78d8
     * bpf: Permits pointers on stack for helper calls
     */
    ctx = get_dns_ctx();
    if (ctx == NULL)
        goto out;
    ctx->scratch64 = (u64)sk;
    bpf_map_delete_elem(&sk_to_tgid, &ctx->scratch64);
    put_dns_ctx();

out:
    preempt_enable();

    return (1);
}
