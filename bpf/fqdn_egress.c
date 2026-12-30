// SPDX-License-Identifier: (GPL-2.0-only OR MIT)
// Copyright (c) 2026 nirnx
/*
 * fqdn-egress: two tcx programs for the host side of a pod's veth.
 *
 * They run before the classic tc filters the AWS VPC CNI's network policy
 * agent attaches there, and any verdict of theirs other than TCX_NEXT ends the
 * hook, so the classic filters do not see the packet. They pass or step aside,
 * and a pod without these programs has exactly what its NetworkPolicies give
 * it. One thing is dropped: a packet a pod sends from port 53 under a trusted
 * resolver's address, which can only be a forged DNS answer.
 *
 *   fqdn_from_pod (tcx ingress of the veth: what the pod sends)
 *     - a DNS query to a trusted resolver is remembered: its port, id,
 *       resolver and question;
 *     - a packet from port 53 in a trusted resolver's name is dropped;
 *     - TCP to an address and port that a DNS answer to this pod held for a
 *       name its policy allows is passed, and the flow remembered.
 *   fqdn_to_pod (tcx egress of the veth: what reaches the pod)
 *     - TCP of a remembered flow is passed, except a SYN, which no flow of
 *       the pod's own making begins with;
 *     - a DNS answer from the resolver a remembered query went to, to that
 *       query's question, is read: if the question is an allowed name, the A
 *       records of that name and of the aliases that lead from it become
 *       allowed addresses for the name's ports until the record's TTL has
 *       passed. The answer itself is not passed: the policy engine still
 *       judges it.
 *
 * Every map entry carries the interface index, so one set of maps serves all
 * pods of the node and a pod only ever sees its own names and addresses.
 *
 * What was learned for a rule counts only while fqdn_live holds that rule with
 * the port. So the agent takes a name or a port away with one delete or one
 * write there, and never has to change an entry these programs also write.
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define NAME_LEN     256		/* a name or wildcard suffix in a rule, in wire format: as long as a name can be */
#define LABEL_LEN    64		/* one label of a name, which is 63 bytes at most */
#define MAX_QLABELS  16		/* a question with more labels matches no rule; a power of two */
#define MAX_PORTS    8
#define MAX_ANSWERS  32		/* records of an answer that are read, and addresses kept; a power of two */
#define MAX_CHAIN    8		/* the question and the aliases that lead from it; a power of two */
#define MAX_STEPS    136		/* labels and compression pointers in one name: 127 of the one, 8 of the other, the root */
#define MAX_JUMPS    8		/* compression pointers in one name */
#define SLOTS        4		/* rules that can vouch for one address and port at a time; a power of two */
#define DNS_HDR      12
#define NS_PER_S     1000000000ULL
#define MIX          0x9e3779b97f4a7c15ULL

/* Set by the agent when it loads the programs. */
const volatile __u64 flow_idle_ns = 900 * NS_PER_S;	/* a silent flow is forgotten after this */
const volatile __u64 flow_linger_ns = 60 * NS_PER_S;	/* and one that either side closed, after this */
const volatile __u64 flow_recheck_ns = NS_PER_S / 4;	/* a flow's rule is looked up again after this */
const volatile __u64 query_wait_ns = 10 * NS_PER_S;	/* an answer later than this is ignored */
const volatile __u32 min_hold_s = 120;			/* an address stays at least this long */
const volatile __u32 max_hold_s = 86400;		/* and at most this long */

struct name_key {
	__u32 ifindex;
	__u8 wildcard;		/* 1: the name is what follows "*." */
	__u8 name[NAME_LEN];	/* wire format, lower case, zero padded */
	__u8 pad[3];
};

struct name_val {
	__u32 rule;			/* the agent's number for this rule */
	__be16 ports[MAX_PORTS];	/* zero ends the list */
};

struct allow_key {
	__u32 ifindex;
	__be32 addr;
	__be16 port;
	__u16 pad;
};

/* Several names can resolve to one address. Each rule that vouches for it has
 * a slot, so that a rule that goes away takes only its own word along. A slot
 * counts while its time has not run out and its rule is in fqdn_live. With all
 * slots taken by such rules, one more rule displaces the one whose time runs
 * out first, and that one is back with its name's next lookup. */
struct allow_val {
	__u64 until[SLOTS];	/* clock() at which the slot stops counting; 0: empty */
	__u32 rule[SLOTS];	/* the rule whose name the address was learned for */
};

struct flow_key {
	__u32 ifindex;
	__be32 pod_addr;
	__be32 peer_addr;
	__be16 pod_port;
	__be16 peer_port;
};

/* Sixteen bytes: with its key and the table's own fields an entry is 80 bytes,
 * which lies on two cache lines wherever it starts, and a larger one would at
 * times lie on three. */
struct flow_val {
	__u64 expires;		/* clock() at which the flow is forgotten */
	__u32 seen;		/* bit 0: a FIN or RST was seen. The rest: ticks() when its
				 * rule was last seen to count */
	__u32 rule;		/* the rule that passed its first packet */
};

#define FLOW_CLOSING 1U
#define TICK_SHIFT   22		/* a tick is 2^22 ns, about 4 ms */

/* A query is known by everything its answer has to repeat, so that two
 * questions a client sends under one id each wait for their own answer. */
struct query_key {
	__u32 ifindex;
	__be16 port;		/* the pod's source port */
	__be16 id;
	__u64 question;		/* a hash of the question's name, type and class */
	__be32 resolver;	/* where it went: a client may ask several the same thing at once */
	__u32 pad;
};

struct query_val {
	__u64 asked;		/* clock() at which the query left */
};

/* A rule an interface has now, by its number. */
struct live_key {
	__u32 ifindex;
	__u32 rule;
};

struct live_val {
	__be16 ports[MAX_PORTS];	/* zero ends the list */
};

struct cidr_key {
	__u32 prefixlen;
	__be32 addr;
};

/* The pod an interface's entries belong to, as the agent names it. The
 * programs do not read it: it is here so that it lives and dies with the maps. */
struct owner_val {
	__u8 id[16];
};

enum counter {
	C_OUT_NEW,		/* connections passed at their SYN */
	C_OUT_RESUMED,		/* flows picked up without a SYN */
	C_OUT_PACKETS,		/* later packets of passed flows, from the pod */
	C_IN_PACKETS,		/* packets of passed flows, to the pod */
	C_DNS_QUERIES,		/* queries to a trusted resolver */
	C_DNS_ANSWERS,		/* answers read */
	C_DNS_MATCHED,		/* answers whose question a rule allows */
	C_DNS_WILDCARD,		/* of those, by a wildcard */
	C_DNS_ADDRS,		/* addresses stored */
	C_DNS_DENIED,		/* addresses refused: in a denied range */
	C_DNS_UNSOLICITED,	/* answers no query of this pod asked for */
	C_DNS_TRUNCATED,	/* answers with the TC flag: the client asks again over TCP, unseen */
	C_DNS_UNPARSED,		/* answers this parser gives up on: nothing is learned from them */
	C_DNS_HAIRPIN,		/* answers that came from the pod itself, ignored */
	C_SPOOFED,		/* packets a pod sent from port 53 in a resolver's name, dropped */
	C_DNS_UNRELATED,	/* records that belong to neither the question nor an alias of it, ignored */
	C_MAX,
};

/* Rules: what a pod may reach by name. Written by the agent. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct name_key);
	__type(value, struct name_val);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} fqdn_names SEC(".maps");

/* The rules each interface has now, by number, with their ports. Written by the
 * agent; an address learned for a rule opens nothing once the rule or the port
 * is gone from here. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct live_key);
	__type(value, struct live_val);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} fqdn_live SEC(".maps");

/* Addresses learned from DNS answers. Only these programs write the entries of
 * an interface that has a pod: the agent deletes those of interfaces that are
 * gone and of addresses in a range that became denied. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct allow_key);
	__type(value, struct allow_val);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} fqdn_allowed SEC(".maps");

/* Flows these programs passed. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct flow_key);
	__type(value, struct flow_val);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} fqdn_flows SEC(".maps");

/* DNS queries waiting for their answer. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct query_key);
	__type(value, struct query_val);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} fqdn_queries SEC(".maps");

/* Resolvers whose answers are believed. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __be32);
	__type(value, __u8);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} fqdn_resolvers SEC(".maps");

/* Ranges no DNS answer may open. The longest prefix that holds an address
 * decides, and a value of 0 is an exception inside a denied range. */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 256);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct cidr_key);
	__type(value, __u8);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} fqdn_denied SEC(".maps");

/* Whose entries an interface's are. Written and read by the agent alone. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, struct owner_val);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} fqdn_owners SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, C_MAX);
	__type(key, __u32);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} fqdn_counters SEC(".maps");

/* What reading one DNS message needs: more than a program's stack holds. A
 * tcx program is not interrupted by another on its CPU, so one per CPU does. */
struct dns_work {
	/* The message. */
	__u32 base;		/* where it starts in the packet */
	__u32 limit;		/* its length, by the UDP header */

	/* The name being walked. Offsets are in the message. */
	__u32 pos;		/* where the walk stands */
	__u32 end;		/* just past the name where it was written; 0 until known */
	__u32 len;		/* its length in wire format so far, without the root */
	__u32 jumps;		/* compression pointers followed */
	__u32 labels;
	__u32 ok;		/* the root was reached */
	__u64 hash;		/* of its labels, in lower case */
	__u64 label[LABEL_LEN / 8];
	__u8 starts[MAX_QLABELS];	/* where each of its first labels begins in the name */

	/* The question. */
	__u64 qname;		/* the hash of its name */
	__u64 question;		/* and of name, type and class */
	__u32 qlabels;
	__u32 qlen;		/* its name's length with the root */
	__be16 qtype;
	__be16 qclass;
	__u64 name[NAME_LEN / 8];	/* the name a rule is looked up by: the question's, or the end of it */
	struct name_key nk;

	/* The answer. */
	__u64 now;
	__u32 ifindex;
	__u32 rule;
	__u32 off;		/* the next record */
	__u32 bad;		/* a record could not be read */
	__u32 links;		/* names in chain */
	__u32 addrs;		/* addresses in addr */
	__u64 chain[MAX_CHAIN];	/* hashes of the question's name and of the aliases that lead from it */
	__be32 addr[MAX_ANSWERS];
	__u32 ttl[MAX_ANSWERS];
	__be16 ports[MAX_PORTS];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct dns_work);
} fqdn_work SEC(".maps");

/* What a bpf_loop callback is handed. */
struct loop_arg {
	struct __sk_buff *skb;
	struct dns_work *w;
};

struct dns_hdr {
	__be16 id, flags, qd, an, ns, ar;
};

struct dns_rr {
	__be16 type, class;
	__be32 ttl;
	__be16 rdlen;
} __attribute__((packed));

/* The time everything here is dated by: CLOCK_MONOTONIC as of the last tick. Lifetimes
 * are seconds and more, so a tick's precision is plenty, and reading it costs a few
 * nanoseconds on every packet where the exact clock costs tens. */
static __always_inline __u64 clock(void)
{
	return bpf_ktime_get_coarse_ns();
}

static __always_inline void count(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&fqdn_counters, &idx);

	if (v)
		(*v)++;
}

/* Whether an interface still has a rule, for a port. Verified once, on its own:
 * it is called from loops. */
__attribute__((noinline)) int fqdn_alive(__u32 ifindex, __u32 rule, __u32 port)
{
	struct live_key lk = { .ifindex = ifindex, .rule = rule };
	struct live_val *lv;
	__u32 i;

	if (!port)
		return 0;
	lv = bpf_map_lookup_elem(&fqdn_live, &lk);
	if (!lv)
		return 0;
	for (i = 0; i < MAX_PORTS; i++)
		if (lv->ports[i] == (__be16)port)
			return 1;
	return 0;
}

static __always_inline struct dns_work *work(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&fqdn_work, &zero);
}

/* A flow goes by the rule it was opened through for as long as that rule counts.
 * The agent deletes a rule's flows when it takes the rule away, but the programs
 * do not rely on that: a pod can fill the table, and the agent can stop halfway.
 * They look the rule up themselves, once every flow_recheck_ns of a flow's life
 * and not for every packet: that keeps a second map out of the path of each
 * one. So a connection outlives its rule by that long at most, whatever the
 * agent does. A clock another CPU read later only makes this look sooner.
 *
 * The time of the last look is kept in 31 bits of ticks, which wrap after 104
 * days. A flow is looked at whenever a packet comes more than flow_recheck_ns
 * after the last look, and one that is silent for flow_idle_ns is gone, so the
 * ticks of a flow in the table are never older than the idle time, which Load
 * keeps far below the wrap. */
static __always_inline __u32 ticks(__u64 now)
{
	return (__u32)(now >> TICK_SHIFT) << 1;
}

static __always_inline int flow_counts(__u32 ifindex, struct flow_val *f, __be16 port, __u64 now)
{
	__u32 seen = f->seen, t = ticks(now);

	if ((t - (seen & ~FLOW_CLOSING)) >> 1 < (__u32)(flow_recheck_ns >> TICK_SHIFT))
		return 1;
	if (!fqdn_alive(ifindex, f->rule, port))
		return 0;
	/* Both directions write this word, on different CPUs. If it changed since
	 * it was read, the other one's look or its FIN stands, and the next packet
	 * looks again. */
	__sync_val_compare_and_swap(&f->seen, seen, t | (seen & FLOW_CLOSING));
	return 1;
}

/* A flow lives while its packets keep coming, and only briefly once either
 * side has closed it. f is in the table. */
static __always_inline void touch(struct flow_val *f, const struct tcphdr *tcp, __u64 now)
{
	if (tcp->fin || tcp->rst)
		__sync_fetch_and_or(&f->seen, FLOW_CLOSING);
	f->expires = now + ((f->seen & FLOW_CLOSING) ? flow_linger_ns : flow_idle_ns);
}

/* Lower-cases eight bytes at once, without a branch. A label's length byte is
 * at most 63, below 'A', so it stays as it is. */
static __always_inline __u64 lower8(__u64 x)
{
	const __u64 ones = 0x0101010101010101ULL;
	__u64 low7 = x & (0x7f * ones);
	__u64 ge_a = low7 + (0x80 - 'A') * ones;	/* bit 7 where the byte is 'A' or above */
	__u64 gt_z = low7 + (0x7f - 'Z') * ones;	/* bit 7 where the byte is above 'Z' */
	__u64 upper = ge_a & ~gt_z & ~x & (0x80 * ones);

	return x | (upper >> 2);
}

/* One step of a name: a label, a compression pointer, or the root that ends
 * it. A loop over a name's bytes costs the verifier more than it allows, so
 * bpf_loop calls this once a step and each label is read in one piece. */
static long walk_step(__u64 step, void *arg)
{
	struct loop_arg *a = arg;
	struct dns_work *w = a->w;
	__u32 pos = w->pos, n, target, i;
	__u64 h;
	__u8 b[2];

	if (pos + 1 > w->limit || bpf_skb_load_bytes(a->skb, w->base + pos, b, 1) < 0)
		return 1;
	n = b[0];
	if (!n) {
		if (!w->end)
			w->end = pos + 1;
		w->ok = 1;
		return 1;
	}
	if ((n & 0xc0) == 0xc0) {
		if (pos + 2 > w->limit || bpf_skb_load_bytes(a->skb, w->base + pos, b, 2) < 0)
			return 1;
		target = ((n & 0x3f) << 8) | b[1];
		/* Only backwards and never into the header, so no walk goes round. */
		if (target < DNS_HDR || target >= pos || ++w->jumps > MAX_JUMPS)
			return 1;
		if (!w->end)
			w->end = pos + 2;
		w->pos = target;
		return 0;
	}
	barrier_var(n);
	if (n < 1 || n > 63 || pos + 1 + n > w->limit || w->len + 1 + n > 254)
		return 1;
	if (w->labels < MAX_QLABELS)
		w->starts[w->labels & (MAX_QLABELS - 1)] = w->len;
	w->labels++;
	w->len += 1 + n;
	for (i = 0; i < LABEL_LEN / 8; i++)
		w->label[i] = 0;
	if (bpf_skb_load_bytes(a->skb, w->base + pos + 1, w->label, n) < 0)
		return 1;
	h = (w->hash ^ n) * MIX;
	for (i = 0; i < LABEL_LEN / 8; i++) {
		h = (h ^ lower8(w->label[i])) * MIX;
		h ^= h >> 29;
	}
	w->hash = h;
	w->pos = pos + 1 + n;
	return 0;
}

/* Walks the name at from, through its compression pointers. Afterwards w->ok
 * says whether it is a whole name, w->hash is the same for the same name
 * however it was written, and w->end is where the message goes on. */
static __always_inline void walk(struct __sk_buff *skb, struct dns_work *w, __u32 from)
{
	struct loop_arg a = { .skb = skb, .w = w };

	w->pos = from;
	w->end = 0;
	w->len = 0;
	w->jumps = 0;
	w->labels = 0;
	w->ok = 0;
	w->hash = MIX;
	bpf_loop(MAX_STEPS, walk_step, &a, 0);
}

/* Reads the one question of a message. Its name is written out, as nothing
 * comes before it that a pointer could lead to. */
static __always_inline int question(struct __sk_buff *skb, struct dns_work *w)
{
	struct {
		__be16 type, class;
	} q;

	walk(skb, w, DNS_HDR);
	if (!w->ok || w->jumps || !w->labels)
		return -1;
	if (w->end + sizeof(q) > w->limit || bpf_skb_load_bytes(skb, w->base + w->end, &q, sizeof(q)) < 0)
		return -1;
	w->qname = w->hash;
	w->question = (w->hash ^ ((__u64)q.type << 16 | q.class)) * MIX;
	w->qlabels = w->labels;
	w->qlen = w->len + 1;
	w->qtype = q.type;
	w->qclass = q.class;
	w->off = w->end + sizeof(q);
	return 0;
}

/* Where the DNS message of a UDP datagram is. A datagram that came in pieces
 * or is shorter than it says teaches nothing. */
static __always_inline int dns_message(struct __sk_buff *skb, const struct iphdr *ip,
				       const struct udphdr *udp, __u32 l4, struct dns_work *w)
{
	__u32 len = bpf_ntohs(udp->len);

	if (ip->frag_off & bpf_htons(0x3fff))
		return 0;
	if (len < sizeof(*udp) + DNS_HDR || bpf_ntohs(ip->tot_len) < ip->ihl * 4 + len || l4 + len > skb->len)
		return 0;
	w->base = l4 + sizeof(*udp);
	w->limit = len - sizeof(*udp);
	return 1;
}

/* The rule for the question's name, or for the longest wildcard that covers
 * it. Each candidate is read from the packet in one piece. */
static __always_inline struct name_val *find_rule(struct __sk_buff *skb, struct dns_work *w)
{
	__u32 labels = w->qlabels, total = w->qlen;
	struct name_val *nv;
	__u32 i, j, start, len;

	w->nk.ifindex = skb->ifindex;
	for (i = 0; i < MAX_QLABELS; i++) {
		/* A wildcard stands for at least one label and is never a top-level domain alone. */
		if (i && i + 1 >= labels)
			return 0;
		start = w->starts[i];
		len = total - start;
		barrier_var(len);
		if (len < 2 || len > NAME_LEN)
			continue;
		for (j = 0; j < NAME_LEN / 8; j++)
			w->name[j] = 0;
		if (bpf_skb_load_bytes(skb, w->base + DNS_HDR + start, w->name, len) < 0)
			return 0;
		for (j = 0; j < NAME_LEN / 8; j++)
			w->name[j] = lower8(w->name[j]);
		__builtin_memcpy(w->nk.name, w->name, NAME_LEN);
		w->nk.wildcard = i ? 1 : 0;
		nv = bpf_map_lookup_elem(&fqdn_names, &w->nk);
		if (nv) {
			if (i)
				count(C_DNS_WILDCARD);
			return nv;
		}
	}
	return 0;
}

/* One record of the answer section. An address counts when its record's owner
 * is the question's name or an alias that leads from it; what else an answer
 * holds is not what was asked for. */
static long read_record(__u64 idx, void *arg)
{
	struct loop_arg *a = arg;
	struct dns_work *w = a->w;
	struct dns_rr rr;
	__u32 rd, rdlen, i, n, related = 0;
	__u64 owner;

	w->bad = 1;	/* until the record has been read whole */
	walk(a->skb, w, w->off);
	if (!w->ok)
		return 1;
	owner = w->hash;
	rd = w->end + sizeof(rr);
	if (rd > w->limit || bpf_skb_load_bytes(a->skb, w->base + w->end, &rr, sizeof(rr)) < 0)
		return 1;
	rdlen = bpf_ntohs(rr.rdlen);
	if (rd + rdlen > w->limit)
		return 1;
	w->off = rd + rdlen;

	for (i = 0; i < MAX_CHAIN; i++)
		if (i < w->links && w->chain[i] == owner)
			related = 1;

	if (rr.class == bpf_htons(1) && rr.type == bpf_htons(5)) {	/* CNAME */
		walk(a->skb, w, rd);
		if (!w->ok || w->end != rd + rdlen)
			return 1;
		w->bad = 0;
		if (!related) {
			count(C_DNS_UNRELATED);
			return 0;
		}
		n = w->links;
		if (n < MAX_CHAIN) {
			w->chain[n & (MAX_CHAIN - 1)] = w->hash;
			w->links = n + 1;
		}
		return 0;
	}
	if (rr.class == bpf_htons(1) && rr.type == bpf_htons(1)) {	/* A */
		if (rdlen != 4)
			return 1;
		w->bad = 0;
		if (!related) {
			count(C_DNS_UNRELATED);
			return 0;
		}
		n = w->addrs;
		if (n < MAX_ANSWERS) {
			if (bpf_skb_load_bytes(a->skb, w->base + rd, &w->addr[n & (MAX_ANSWERS - 1)], 4) < 0) {
				w->bad = 1;
				return 1;
			}
			w->ttl[n & (MAX_ANSWERS - 1)] = bpf_ntohl(rr.ttl);
			w->addrs = n + 1;
		}
		return 0;
	}
	w->bad = 0;
	return 0;
}

/* What fqdn_vouch is told besides the entry: a function takes five arguments at most. */
struct vouch_arg {
	__u64 until;
	__u64 now;
	__u32 ifindex;
	__u32 rule;
	__u32 port;
	__u32 pad;
};

/* Gives a rule its slot of an address that is already known. Answers for one
 * pod can be read on several CPUs at once, so a slot is taken with a
 * compare-and-swap: two rules never end up in one, and a slot that another
 * answer for this same rule took in the meantime is this rule's too. (Two
 * answers for one rule that disagree, at the instant another slot runs out,
 * about which slot is free can still take one each. That costs the address a
 * slot until one of the two runs out, and opens nothing.) Verified once, on
 * its own, like fqdn_alive: it runs for every port of every address of an
 * answer. */
__attribute__((noinline)) int fqdn_vouch(struct allow_val *av, struct vouch_arg *a)
{
	__u64 least = ~0ULL;
	__u32 i, old, won, victim = 0;

	if (!av || !a)
		return 0;
	for (i = 0; i < SLOTS; i++) {
		if (av->rule[i] == a->rule) {
			/* An earlier answer's promise holds as long as it said. */
			if (av->until[i] < a->until)
				av->until[i] = a->until;
			return 0;
		}
	}
	/* A slot that is empty, has run out, or belongs to a rule that is gone. */
	for (i = 0; i < SLOTS; i++) {
		old = av->rule[i];
		if (old != a->rule) {
			if (old && av->until[i] >= a->now && fqdn_alive(a->ifindex, old, a->port)) {
				if (av->until[i] < least) {
					least = av->until[i];
					victim = i;
				}
				continue;
			}
			won = __sync_val_compare_and_swap(&av->rule[i], old, a->rule);
			if (won != old && won != a->rule)
				continue;	/* another rule's answer took it this instant */
		}
		/* Taken now, or by another answer for this rule since the look above. */
		if (av->until[i] < a->until || old != a->rule)
			av->until[i] = a->until;
		return 0;
	}
	/* Every slot holds a rule that counts: the one that runs out first gives way. */
	av->rule[victim & (SLOTS - 1)] = a->rule;
	av->until[victim & (SLOTS - 1)] = a->until;
	return 0;
}

/* Stores one address of an answer that was read whole. */
static long keep_address(__u64 idx, void *arg)
{
	struct loop_arg *a = arg;
	struct dns_work *w = a->w;
	struct allow_key ak = { .ifindex = w->ifindex };
	struct cidr_key ck = { .prefixlen = 32 };
	struct allow_val *av, fresh = {};
	struct vouch_arg va = {};
	__u64 until;
	__u32 i, hold;
	__u8 *deny;

	if (idx >= w->addrs)
		return 1;
	ak.addr = w->addr[idx & (MAX_ANSWERS - 1)];
	ck.addr = ak.addr;
	deny = bpf_map_lookup_elem(&fqdn_denied, &ck);
	if (deny && *deny) {
		count(C_DNS_DENIED);
		return 0;
	}
	hold = w->ttl[idx & (MAX_ANSWERS - 1)];
	if (hold & 0x80000000)	/* RFC 2181, section 8: such a TTL is zero */
		hold = 0;
	if (hold < min_hold_s)
		hold = min_hold_s;
	if (hold > max_hold_s)
		hold = max_hold_s;
	until = w->now + hold * NS_PER_S;
	fresh.until[0] = until;
	fresh.rule[0] = w->rule;
	va.until = until;
	va.now = w->now;
	va.ifindex = w->ifindex;
	va.rule = w->rule;
	for (i = 0; i < MAX_PORTS; i++) {
		if (!w->ports[i])
			break;
		ak.port = w->ports[i];
		av = bpf_map_lookup_elem(&fqdn_allowed, &ak);
		if (!av) {
			/* Not over an entry another answer made meanwhile. */
			if (!bpf_map_update_elem(&fqdn_allowed, &ak, &fresh, BPF_NOEXIST))
				continue;
			av = bpf_map_lookup_elem(&fqdn_allowed, &ak);
			if (!av)
				continue;
		}
		va.port = ak.port;
		fqdn_vouch(av, &va);
	}
	count(C_DNS_ADDRS);
	return 0;
}

/* Reads an answer from a trusted resolver. Nothing is stored before the whole
 * answer section has been read. */
static __always_inline void learn_dns(struct __sk_buff *skb, struct dns_work *w, __be16 pod_port,
				      __be32 resolver, __u64 now)
{
	struct loop_arg a = { .skb = skb, .w = w };
	struct query_key qk = { .ifindex = skb->ifindex, .port = pod_port, .resolver = resolver };
	struct query_val *asked;
	struct name_val *nv;
	struct dns_hdr h;
	__u16 flags, an;

	if (bpf_skb_load_bytes(skb, w->base, &h, sizeof(h)) < 0)
		return;
	flags = bpf_ntohs(h.flags);
	if (!(flags & 0x8000))
		return;
	if (h.qd != bpf_htons(1) || question(skb, w) < 0) {
		count(C_DNS_UNPARSED);
		return;
	}

	/* Only the answer to this question as this pod sent it from this port,
	 * from the resolver it sent it to, and in time. */
	qk.id = h.id;
	qk.question = w->question;
	asked = bpf_map_lookup_elem(&fqdn_queries, &qk);
	if (!asked || now - asked->asked > query_wait_ns) {
		count(C_DNS_UNSOLICITED);
		return;
	}
	/* A query is answered once: whoever takes it away has the answer. */
	if (bpf_map_delete_elem(&fqdn_queries, &qk))
		return;
	count(C_DNS_ANSWERS);

	if (flags & 0x0200) {
		count(C_DNS_TRUNCATED);
		return;
	}
	an = bpf_ntohs(h.an);
	if ((flags & 0x000f) || !an)
		return;
	if (w->qtype != bpf_htons(1) || w->qclass != bpf_htons(1))
		return;
	if (w->qlabels > MAX_QLABELS) {
		count(C_DNS_UNPARSED);
		return;
	}

	nv = find_rule(skb, w);
	if (!nv)
		return;
	count(C_DNS_MATCHED);
	__builtin_memcpy(w->ports, nv->ports, sizeof(w->ports));
	w->rule = nv->rule;
	w->ifindex = skb->ifindex;
	w->now = now;
	w->chain[0] = w->qname;
	w->links = 1;
	w->addrs = 0;
	w->bad = 0;

	if (an > MAX_ANSWERS)
		an = MAX_ANSWERS;
	bpf_loop(an, read_record, &a, 0);
	if (w->bad) {
		count(C_DNS_UNPARSED);
		return;
	}
	bpf_loop(MAX_ANSWERS, keep_address, &a, 0);
}

/* Makes sure the first len bytes of the packet can be read directly. The
 * caller reads skb->data again afterwards. */
static __always_inline void linear(struct __sk_buff *skb, __u32 len)
{
	if ((void *)(long)skb->data + len > (void *)(long)skb->data_end && skb->len >= len)
		bpf_skb_pull_data(skb, len);
}

SEC("tcx/ingress")
int fqdn_from_pod(struct __sk_buff *skb)
{
	void *data, *end;
	struct ethhdr *eth;
	struct iphdr *ip;
	struct allow_key ak = {};
	struct flow_key fk = {};
	struct flow_val *f, fresh = {};
	struct allow_val *av;
	struct tcphdr *tcp;
	__u64 now, until = 0;
	__u32 l4, i;

	linear(skb, sizeof(*eth) + sizeof(*ip));
	data = (void *)(long)skb->data;
	end = (void *)(long)skb->data_end;
	eth = data;
	ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > end || eth->h_proto != bpf_htons(ETH_P_IP) || ip->ihl < 5)
		return TCX_NEXT;
	/* Later fragments carry no ports. */
	if (ip->frag_off & bpf_htons(0x1fff))
		return TCX_NEXT;
	l4 = sizeof(*eth) + ip->ihl * 4;

	if (ip->protocol == IPPROTO_UDP) {
		struct query_key qk = { .ifindex = skb->ifindex };
		struct query_val qv = {};
		struct dns_work *w;
		struct udphdr *udp;
		struct dns_hdr h;
		__be32 addr;

		linear(skb, l4 + sizeof(*udp));
		data = (void *)(long)skb->data;
		end = (void *)(long)skb->data_end;
		ip = data + sizeof(*eth);
		if ((void *)(ip + 1) > end)
			return TCX_NEXT;
		udp = data + l4;
		if ((void *)(udp + 1) > end)
			return TCX_NEXT;
		if (udp->source == bpf_htons(53)) {
			/* No pod has a resolver's address: this is a forged answer, for the
			 * pod itself by way of the host or for a neighbour on the node. */
			addr = ip->saddr;
			if (bpf_map_lookup_elem(&fqdn_resolvers, &addr)) {
				count(C_SPOOFED);
				return TCX_DROP;
			}
		}
		if (udp->dest != bpf_htons(53))
			return TCX_NEXT;
		addr = ip->daddr;
		if (!bpf_map_lookup_elem(&fqdn_resolvers, &addr))
			return TCX_NEXT;
		w = work();
		if (!w || !dns_message(skb, ip, udp, l4, w))
			return TCX_NEXT;
		qk.port = udp->source;
		qk.resolver = addr;
		/* A standard query with one question. Anything else has no answer to learn from. */
		if (bpf_skb_load_bytes(skb, w->base, &h, sizeof(h)) < 0)
			return TCX_NEXT;
		if ((h.flags & bpf_htons(0xf800)) || h.qd != bpf_htons(1) || question(skb, w) < 0)
			return TCX_NEXT;
		qk.id = h.id;
		qk.question = w->question;
		qv.asked = clock();
		bpf_map_update_elem(&fqdn_queries, &qk, &qv, BPF_ANY);
		count(C_DNS_QUERIES);
		return TCX_NEXT;
	}
	if (ip->protocol != IPPROTO_TCP)
		return TCX_NEXT;
	linear(skb, l4 + sizeof(*tcp));
	data = (void *)(long)skb->data;
	end = (void *)(long)skb->data_end;
	ip = data + sizeof(*eth);
	if ((void *)(ip + 1) > end)
		return TCX_NEXT;
	tcp = data + l4;
	if ((void *)(tcp + 1) > end)
		return TCX_NEXT;

	now = clock();
	fk.ifindex = skb->ifindex;
	fk.pod_addr = ip->saddr;
	fk.pod_port = tcp->source;
	fk.peer_addr = ip->daddr;
	fk.peer_port = tcp->dest;
	f = bpf_map_lookup_elem(&fqdn_flows, &fk);
	/* A SYN starts over: an earlier flow on the same ports does not vouch for it. */
	if (f && now < f->expires && !(tcp->syn && !tcp->ack) &&
	    flow_counts(skb->ifindex, f, tcp->dest, now)) {
		touch(f, tcp, now);
		count(C_OUT_PACKETS);
		return TCX_PASS;
	}

	ak.ifindex = skb->ifindex;
	ak.addr = ip->daddr;
	ak.port = tcp->dest;
	av = bpf_map_lookup_elem(&fqdn_allowed, &ak);
	if (!av)
		return TCX_NEXT;
	/* Of the rules that still count, the one whose word lasts longest is the one
	 * the flow goes by. */
	for (i = 0; i < SLOTS; i++) {
		__u64 u = av->until[i];
		__u32 rule = av->rule[i];

		if (u < now || u <= until || !fqdn_alive(skb->ifindex, rule, tcp->dest))
			continue;
		until = u;
		fresh.rule = rule;
	}
	/* A flow that is there stays as it is: a SYN sent again after the address
	 * ran out must not take away the flow its first one opened, and a flow whose
	 * rule is gone is passed by neither program and goes at the agent's sweep. */
	if (!until)
		return TCX_NEXT;
	fresh.seen = ticks(now);
	if (tcp->fin || tcp->rst)
		fresh.seen |= FLOW_CLOSING;
	fresh.expires = now + ((fresh.seen & FLOW_CLOSING) ? flow_linger_ns : flow_idle_ns);
	bpf_map_update_elem(&fqdn_flows, &fk, &fresh, BPF_ANY);
	count(tcp->syn && !tcp->ack ? C_OUT_NEW : C_OUT_RESUMED);
	return TCX_PASS;
}

SEC("tcx/egress")
int fqdn_to_pod(struct __sk_buff *skb)
{
	void *data, *end;
	struct ethhdr *eth;
	struct iphdr *ip;
	struct flow_val *f;
	__u64 now;
	__u32 l4;

	linear(skb, sizeof(*eth) + sizeof(*ip));
	data = (void *)(long)skb->data;
	end = (void *)(long)skb->data_end;
	eth = data;
	ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > end || eth->h_proto != bpf_htons(ETH_P_IP) || ip->ihl < 5)
		return TCX_NEXT;
	if (ip->frag_off & bpf_htons(0x1fff))
		return TCX_NEXT;
	l4 = sizeof(*eth) + ip->ihl * 4;

	if (ip->protocol == IPPROTO_TCP) {
		struct flow_key fk = {};
		struct tcphdr *tcp;

		linear(skb, l4 + sizeof(*tcp));
		data = (void *)(long)skb->data;
		end = (void *)(long)skb->data_end;
		ip = data + sizeof(*eth);
		if ((void *)(ip + 1) > end)
			return TCX_NEXT;
		tcp = data + l4;
		if ((void *)(tcp + 1) > end)
			return TCX_NEXT;
		/* A flow here is one the pod began. A SYN from the other side begins
		 * another, whatever its ports: the policy engine judges it. */
		if (tcp->syn && !tcp->ack)
			return TCX_NEXT;
		now = clock();
		fk.ifindex = skb->ifindex;
		fk.pod_addr = ip->daddr;
		fk.pod_port = tcp->dest;
		fk.peer_addr = ip->saddr;
		fk.peer_port = tcp->source;
		f = bpf_map_lookup_elem(&fqdn_flows, &fk);
		if (f && now < f->expires && flow_counts(skb->ifindex, f, tcp->source, now)) {
			touch(f, tcp, now);
			count(C_IN_PACKETS);
			return TCX_PASS;
		}
	} else if (ip->protocol == IPPROTO_UDP) {
		struct dns_work *w;
		struct udphdr *udp;
		__be32 resolver;
		__be16 port;

		linear(skb, l4 + sizeof(*udp));
		data = (void *)(long)skb->data;
		end = (void *)(long)skb->data_end;
		ip = data + sizeof(*eth);
		if ((void *)(ip + 1) > end)
			return TCX_NEXT;
		udp = data + l4;
		if ((void *)(udp + 1) > end || udp->source != bpf_htons(53))
			return TCX_NEXT;
		resolver = ip->saddr;
		if (!bpf_map_lookup_elem(&fqdn_resolvers, &resolver))
			return TCX_NEXT;
		/* What the pod sent and the host turned around is not a resolver's word. */
		if (skb->ingress_ifindex == skb->ifindex) {
			count(C_DNS_HAIRPIN);
			return TCX_NEXT;
		}
		w = work();
		if (!w)
			return TCX_NEXT;
		if (!dns_message(skb, ip, udp, l4, w)) {
			count(C_DNS_UNPARSED);
			return TCX_NEXT;
		}
		port = udp->dest;
		learn_dns(skb, w, port, resolver, clock());
	}
	return TCX_NEXT;
}

char _license[] SEC("license") = "Dual MIT/GPL";
