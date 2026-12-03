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

/*
 * Value stored in sk_to_tgid for a UDP socket that is owned by a trusted PID
 * (not a valid PID). We can't check for a trusted OUD when the datagram is
 * processed, as ingress runs in softirq where the current task is unrelated
 * to the socket, so we mark the socket instead.
 */
#define SK_TGID_TRUSTED 0xffffffff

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

/*
 * Set from userspace before load.
 */
const volatile int dns_enabled      = 0;
const volatile int udp_flow_enabled = 0;

/*
 * UDP flow accounting lives in two identical hash maps. Programs update the
 * one selected by the low bit of udp_flow_gen, userspace bumps the generation
 * every aggregation period, waits for in-flight programs to finish and then
 * drains the map nobody writes to anymore. That is what makes the drain
 * lossless: a lookup, copy and delete of a live entry would drop whatever
 * a program adds in between.
 *
 * max_entries is set from userspace, to the real size when flows are enabled,
 * '1' otherwise since the programs still reference the maps.
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, struct ebpf_udp_flow_key);
    __type(value, struct ebpf_udp_flow_val);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} udp_flows0 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, struct ebpf_udp_flow_key);
    __type(value, struct ebpf_udp_flow_val);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} udp_flows1 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u32);
} udp_flow_gen SEC(".maps");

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
 * What the flow and DNS paths need out of the datagram headers.
 */
struct udp_hdrs {
    struct udphdr udp;
    u8 saddr[16];
    u8 daddr[16];
    u32 l4off;
    u16 family; /* enum ebpf_net_info_af */
};

/*
 * Parse the IP and UDP headers of the datagram, if it is one.
 * Returns 0 and fills h, returns -1 if this isn't UDP.
 */
static int skb_parse_udp(struct __sk_buff *skb, struct udp_hdrs *h)
{
    int l4off;

    /*
     * IPv4 fills only the first four bytes of each address and verifiers
     * before 6.4 reject reading stack that was never written, so the flow
     * key copy below needs the whole thing initialized.
     */
    __builtin_memset(h, 0, sizeof(*h));

    if (skb->protocol == bpf_htons(ETH_P_IP)) {
        struct iphdr ip;

        if (bpf_skb_load_bytes(skb, 0, &ip, sizeof(ip)))
            return (-1);
        if (ip.protocol != IPPROTO_UDP)
            return (-1);
        __builtin_memcpy(h->saddr, &ip.saddr, 4);
        __builtin_memcpy(h->daddr, &ip.daddr, 4);
        h->family = EBPF_NETWORK_EVENT_AF_INET;
        l4off = ip.ihl << 2;
    } else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
        if ((l4off = skb_ipv6_udp_offset(skb)) < 0)
            return (-1);
        /*
         * Only the flow key reads the addresses, with DNS alone spare
         * every IPv6 datagram the two helper calls.
         */
        if (udp_flow_enabled) {
            if (bpf_skb_load_bytes(skb, offsetof(struct ipv6hdr, saddr),
                h->saddr, sizeof(h->saddr)))
                return (-1);
            if (bpf_skb_load_bytes(skb, offsetof(struct ipv6hdr, daddr),
                h->daddr, sizeof(h->daddr)))
                return (-1);
        }
        h->family = EBPF_NETWORK_EVENT_AF_INET6;
    } else
        return (-1);

    if (bpf_skb_load_bytes(skb, l4off, &h->udp, sizeof(h->udp)))
        return (-1);
    h->l4off = l4off;

    return (0);
}

/*
 * Atomic add without fetch, the pre-5.12 xadd encoding. __sync_fetch_and_add
 * lowers to atomic_fetch_add on cpu v3, clang's default since 20, and
 * kernels before 5.12 reject that encoding when they scan the program,
 * before dead code is removed, so the whole cgroup_skb program fails to
 * load whether or not flows are on. Nobody reads the old value here.
 */
static __always_inline void udp_flow_add64(u64 *p, u64 v)
{
    asm volatile("lock *(u64 *)(%0 + 0) += %1" : : "r"(p), "r"(v) : "memory");
}

/*
 * Add one datagram to its flow in map. Counters are added atomically since
 * the same flow can be worked on by several cpus at once, unconnected sockets
 * in particular are shared across threads. The timestamps are plain stores:
 * first_ns is written once by whoever inserts, last_ns is sampled only after
 * a lookup returned a live entry, so it never predates first_ns. Concurrent
 * writers can still leave it a few ns short of the true last datagram, which
 * costs nothing.
 */
static __always_inline void udp_flow_account1(void *map,
    struct ebpf_udp_flow_key *key, u64 bytes, int direction, u32 tgid)
{
    struct ebpf_udp_flow_val *v, nv;

    v = bpf_map_lookup_elem(map, key);
    if (v == NULL) {
        __builtin_memset(&nv, 0, sizeof(nv));
        nv.first_ns = bpf_ktime_get_boot_ns();
        nv.last_ns  = nv.first_ns;
        nv.tgid     = tgid;
        if (direction == EBPF_NETWORK_DIR_EGRESS) {
            nv.packets_sent = 1;
            nv.bytes_sent   = bytes;
        } else {
            nv.packets_received = 1;
            nv.bytes_received   = bytes;
        }
        if (bpf_map_update_elem(map, key, &nv, BPF_NOEXIST) == 0)
            return;
        /*
         * Another cpu inserted first, fall through to atomic adds.
         * If the map is full, the datagram is lost and counted.
         */
        v = bpf_map_lookup_elem(map, key);
        if (v == NULL) {
            struct ebpf_event_stats *ees;
            u32 zero = 0;

            ees = bpf_map_lookup_elem(&ringbuf_stats, &zero);
            if (ees != NULL)
                ees->udp_flow_lost++;
            return;
        }
    }

    if (direction == EBPF_NETWORK_DIR_EGRESS) {
        udp_flow_add64(&v->packets_sent, 1);
        udp_flow_add64(&v->bytes_sent, bytes);
    } else {
        udp_flow_add64(&v->packets_received, 1);
        udp_flow_add64(&v->bytes_received, bytes);
    }
    v->last_ns = bpf_ktime_get_boot_ns();
    /*
     * The descriptor may have moved to another process since the flow
     * started, keep the last owner we know of.
     */
    if (tgid != 0)
        v->tgid = tgid;
}

/*
 * The tuple as the socket sees it.
 *
 * bpf_sock's dst_port is a __u32 in the contrib vmlinux.h the probe is
 * compiled with and a __be16 plus padding in the 5.18+ uapi. The port sits
 * in the low 16 bits of the same 4 bytes either way. Every verifier takes a
 * 4 byte load there, older ones reject a 2 byte one, and clang narrows the
 * load when the truncation follows it directly, hence the barrier_var.
 */
static __always_inline u16 sk_dst_port(struct bpf_sock *sk)
{
    u32 dport;

    dport = sk->dst_port;
    barrier_var(dport);

    return (u16)dport;
}

static __always_inline void udp_flow_key_from_sock(
    struct ebpf_udp_flow_key *key, struct bpf_sock *sk)
{
    u32 l[4], r[4];

    /*
     * The context fields are loaded one by one into locals and copied
     * from there: the verifier rewrites each bpf_sock access and refuses
     * arithmetic on the context pointer, and the key's address bytes are
     * u8 arrays that must not be written through a u32 lvalue.
     */
    if (sk->family == AF_INET) {
        key->family = EBPF_NETWORK_EVENT_AF_INET;
        l[0] = sk->src_ip4;
        r[0] = sk->dst_ip4;
        __builtin_memcpy(key->laddr, l, 4);
        __builtin_memcpy(key->raddr, r, 4);
    } else {
        key->family = EBPF_NETWORK_EVENT_AF_INET6;
        l[0] = sk->src_ip6[0];
        l[1] = sk->src_ip6[1];
        l[2] = sk->src_ip6[2];
        l[3] = sk->src_ip6[3];
        r[0] = sk->dst_ip6[0];
        r[1] = sk->dst_ip6[1];
        r[2] = sk->dst_ip6[2];
        r[3] = sk->dst_ip6[3];
        __builtin_memcpy(key->laddr, l, 16);
        __builtin_memcpy(key->raddr, r, 16);
    }
    key->lport = bpf_htons((u16)sk->src_port);
    key->rport = sk_dst_port(sk);
}

/*
 * The tuple as it is on the wire. Normalize addresses so datagrams
 * from both directions generate the same key.
 */
static __always_inline void udp_flow_key_from_hdrs(
    struct ebpf_udp_flow_key *key, struct udp_hdrs *h, int direction)
{
    key->family = h->family;
    /*
     * Normalization: Always put the local endpoint in laddr/lport
     * and the peer in raddr/rport.
     */
    if (direction == EBPF_NETWORK_DIR_EGRESS) {
        __builtin_memcpy(key->laddr, h->saddr, sizeof(key->laddr));
        __builtin_memcpy(key->raddr, h->daddr, sizeof(key->raddr));
        key->lport = h->udp.source;
        key->rport = h->udp.dest;
    } else {
        /* INGRESS */
        __builtin_memcpy(key->laddr, h->daddr, sizeof(key->laddr));
        __builtin_memcpy(key->raddr, h->saddr, sizeof(key->raddr));
        key->lport = h->udp.dest;
        key->rport = h->udp.source;
    }
}

/*
 * Account the datagram to the (socket, 5-tuple) flow it belongs to, in the
 * map of the current generation.
 *
 * The tuple comes from the socket when it is connected and from the
 * datagram headers otherwise. Egress runs after the OUTPUT DNAT and
 * POSTROUTING SNAT rewrote the addresses while ingress runs after
 * PREROUTING translated the reply back, so a header key would split a
 * NATed conversation (e.g. a resolver connected to a kube-dns ClusterIP),
 * into two one-way flows under two peers. The socket's view is the same in
 * both directions. An unconnected socket has no peer to ask, the headers
 * are all there is, and under DNAT its two directions stay separate.
 */
static void udp_flow_account(struct __sk_buff *skb, struct bpf_sock *sk,
    struct udp_hdrs *h, int direction, u32 tgid)
{
    struct ebpf_udp_flow_key key;
    u32 *gen, hlen;
    u64 bytes;

    gen = bpf_map_lookup_elem(&udp_flow_gen, &(u32){0});
    if (gen == NULL)
        return;

    __builtin_memset(&key, 0, sizeof(key));
    key.cookie = bpf_get_socket_cookie(skb);
    if (sk_dst_port(sk) != 0)
        udp_flow_key_from_sock(&key, sk);
    else
        udp_flow_key_from_hdrs(&key, h, direction);

    /*
     * skb->len starts at the network header in both directions, payload is
     * what's left after the IP and UDP headers. Matches what tcp_sock's
     * bytes_sent/bytes_received count for TCP.
     *
     * A packet is one skb as the stack hands it to the socket layer. With
     * segmentation offload (UDP_SEGMENT on send, UDP_GRO on receive) one
     * skb carries several datagrams, so packets undercount while bytes
     * stay right.
     */
    hlen = h->l4off + sizeof(struct udphdr);
    bytes = skb->len > hlen ? skb->len - hlen : 0;

    if (*gen & 1)
        udp_flow_account1(&udp_flows1, &key, bytes, direction, tgid);
    else
        udp_flow_account1(&udp_flows0, &key, bytes, direction, tgid);
}

/*
 * See cgroub_skb/egress, pretty please.
 */
static int skb_in_or_egress(struct __sk_buff *skb, int direction)
{
    struct udp_hdrs h;
    struct bpf_sock *sk;
    struct dns_ctx *ctx;
    u32 *tgid, cap_len;
    int is_dns;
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

    if (skb_parse_udp(skb, &h))
        return (1);

    is_dns = dns_enabled &&
        (bpf_ntohs(h.udp.dest) == 53 || bpf_ntohs(h.udp.source) == 53);
    if (!udp_flow_enabled && !is_dns)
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
    /* Socket is owned by a trusted PID, don't report its flows or DNS */
    if (tgid != NULL && *tgid == SK_TGID_TRUSTED)
        goto ignore;

    /*
     * Flows are accounted even when we don't know the owner: a socket we
     * never saw created or used (tgid:0) is still traffic that's
     * worth reporting as an event.
     */
    if (udp_flow_enabled)
        udp_flow_account(skb, sk, &h, direction,
            tgid != NULL ? *tgid : 0);

    if (!is_dns || tgid == NULL)
	/*
	 * A DNS event is a captured packet and a tgid, thus without a
	 * tgid the event is unattributable as userspace does the
	 * attribution by looking it up in the process cache.
	 */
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
        cap_len < (sizeof(struct ipv6hdr) + sizeof(struct udphdr) + 12))
        goto ignore;

    /*
     * Yes this code is weird, but it convinces old verifiers (5.10), don't
     * blame me, be sure to test 5.10 if you change it.  The minimal packet
     * should be iphlen + udphlen + 12(dns header size). Old verifiers
     * (5.10) are very sensitive here and a non constant right expression
     * (since iphlen is not constant due to options) fails. Do what we can
     * and filter the remaining bad packets in userspace, same applies to
     * ipv6 extension headers. Also be careful with `if cap_len > 0`, as
     * clang will compile it to a JNZ, which doesn't adjust umin, causing
     * the bpf_skb_load_bytes() down below to think cap_len can be zero.
     */
    if (cap_len >= (sizeof(struct iphdr) + sizeof(struct udphdr) + 12)) {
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
            cap_len < (__u32)(sizeof(struct iphdr) + sizeof(struct udphdr) + 12))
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
    u32 tgid, have, owner, *old;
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
     * when there is something to write. If the owner is a trusted PID we
     * store SK_TGID_TRUSTED instead of its tgid, so that skb_in_or_egress()
     * can skip the socket. Otherwise it would look like a socket with an
     * unknown owner and its flows would be reported.
     */
    old = bpf_map_lookup_elem(&sk_to_tgid, &ctx->scratch64);
    have = old != NULL ? *old : 0;
    if (have != tgid) {
        owner = ebpf_events_is_trusted_pid() ? SK_TGID_TRUSTED : tgid;
        if (have != owner)
            bpf_map_update_elem(&sk_to_tgid, &ctx->scratch64, &owner, BPF_ANY);
    }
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
