// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * fqdn-egress: two tcx programs for the host side of a pod's veth.
 *
 * They run before the classic tc filters a CNI's policy engine attaches there
 * (the AWS VPC CNI's network policy agent does), and any verdict of theirs
 * other than TCX_NEXT ends the hook, so the classic filters do not see the
 * packet. They pass or step aside, and a pod without these programs has
 * exactly what its NetworkPolicies give it. One thing is dropped: a packet a
 * pod sends from port 53 under a trusted resolver's address, which can only be
 * a forged DNS answer.
 *
 *   fqdn_from_pod (tcx ingress of the veth: what the pod sends)
 *     - a DNS query to a trusted resolver is remembered (port and id);
 *     - a packet from port 53 in a trusted resolver's name is dropped;
 *     - TCP to an address and port that a DNS answer to this pod held for a
 *       name its policy allows is passed, and the flow remembered.
 *   fqdn_to_pod (tcx egress of the veth: what reaches the pod)
 *     - TCP of a remembered flow is passed;
 *     - a DNS answer from a trusted resolver to a remembered query is read: if
 *       its question is an allowed name, its A records become allowed
 *       addresses for the name's ports until the record's TTL has passed.
 *       The answer itself is not passed: the policy engine still judges it.
 *
 * Every map entry carries the interface index, so one set of maps serves all
 * pods of the node and a pod only ever sees its own names and addresses.
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define NAME_LEN     64		/* longest name or wildcard suffix in a rule, in wire format */
#define QNAME_LEN    255	/* longest name in a question (RFC 1035) */
#define MAX_QLABELS  16		/* a question with more labels is not read */
#define MAX_PORTS    8
#define MAX_ANSWERS  24
#define MAX_LABELS   32		/* of a record's owner name, which is only skipped */
#define NS_PER_S     1000000000ULL

/* Set by the agent when it loads the programs. */
const volatile __u64 flow_idle_ns = 900 * NS_PER_S;	/* a silent flow is forgotten after this */
const volatile __u64 flow_linger_ns = 60 * NS_PER_S;	/* and one that either side closed, after this */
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

struct allow_val {
	__u64 until;		/* bpf_ktime_get_ns() at which the address stops counting */
	__u32 rule;		/* the rule whose name the address was learned for */
	__u32 pad;
};

struct flow_key {
	__u32 ifindex;
	__be32 pod_addr;
	__be32 peer_addr;
	__be16 pod_port;
	__be16 peer_port;
};

struct flow_val {
	__u64 expires;		/* bpf_ktime_get_ns() at which the flow is forgotten */
	__u32 closing;		/* a FIN or RST was seen */
	__u32 rule;		/* the rule that passed its first packet */
};

struct query_key {
	__u32 ifindex;
	__be16 port;		/* the pod's source port */
	__be16 id;
};

struct cidr_key {
	__u32 prefixlen;
	__be32 addr;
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
	C_DNS_UNPARSED,		/* answers this parser gives up on */
	C_DNS_HAIRPIN,		/* answers that came from the pod itself, ignored */
	C_SPOOFED,		/* packets a pod sent from port 53 in a resolver's name, dropped */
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

/* Addresses learned from DNS answers. A rule that goes away takes its entries
 * here and in fqdn_flows with it: the agent deletes them by the rule's number. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct allow_key);
	__type(value, struct allow_val);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} fqdn_allowed SEC(".maps");

/* Flows these programs passed; the value is when a packet was last seen. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct flow_key);
	__type(value, struct flow_val);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} fqdn_flows SEC(".maps");

/* DNS queries waiting for their answer; the value is when the query left. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct query_key);
	__type(value, __u64);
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

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, C_MAX);
	__type(key, __u32);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} fqdn_counters SEC(".maps");

static __always_inline void count(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&fqdn_counters, &idx);

	if (v)
		(*v)++;
}

/* A flow lives while its packets keep coming, and only briefly once either
 * side has closed it. */
static __always_inline void touch(struct flow_val *f, const struct tcphdr *tcp, __u64 now)
{
	if (tcp->fin || tcp->rst)
		f->closing = 1;
	f->expires = now + (f->closing ? flow_linger_ns : flow_idle_ns);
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

/* The rule for the question's name, or for the longest wildcard that covers it.
 * The name starts at qoff in the packet and is total bytes long with its
 * terminator; starts[i] is where label i begins. Each candidate is read from
 * the packet in one piece: a loop over its bytes costs the verifier too much. */
static __always_inline struct name_val *find_rule(struct __sk_buff *skb, __u32 qoff,
						  const __u8 *starts, __u32 labels, __u32 total)
{
	struct name_val *nv;
	__u32 i, j, start, len;

	for (i = 0; i < MAX_QLABELS; i++) {
		struct name_key nk = { .ifindex = skb->ifindex, .wildcard = i ? 1 : 0 };
		__u64 w[NAME_LEN / 8] = {};

		/* A wildcard stands for at least one label and is never a top-level domain alone. */
		if (i && i + 1 >= labels)
			return 0;
		start = starts[i];
		len = total - start;
		barrier_var(len);
		if (len < 2 || len > NAME_LEN)
			continue;
		if (bpf_skb_load_bytes(skb, qoff + start, w, len) < 0)
			return 0;
		for (j = 0; j < NAME_LEN / 8; j++)
			w[j] = lower8(w[j]);
		__builtin_memcpy(nk.name, w, NAME_LEN);
		nv = bpf_map_lookup_elem(&fqdn_names, &nk);
		if (nv) {
			if (i)
				count(C_DNS_WILDCARD);
			return nv;
		}
	}
	return 0;
}

static __always_inline void learn_dns(struct __sk_buff *skb, __u32 off, __be16 pod_port, __u64 now)
{
	struct { __be16 id, flags, qd, an, ns, ar; } h;
	struct { __be16 type, class; } q;
	struct query_key qk = { .ifindex = skb->ifindex, .port = pod_port };
	__u8 starts[MAX_QLABELS] = {};
	__be16 ports[MAX_PORTS];
	struct name_val *nv;
	__u32 i, pos = 0, labels = 0, total = 0, rule;
	__u16 flags, an;
	__u64 *asked;
	__u8 c;

	if (bpf_skb_load_bytes(skb, off, &h, sizeof(h)) < 0)
		return;
	flags = bpf_ntohs(h.flags);
	if (!(flags & 0x8000))
		return;

	/* Only the answer to a question this pod sent from this port. */
	qk.id = h.id;
	asked = bpf_map_lookup_elem(&fqdn_queries, &qk);
	if (!asked || now - *asked > query_wait_ns) {
		count(C_DNS_UNSOLICITED);
		return;
	}
	bpf_map_delete_elem(&fqdn_queries, &qk);
	count(C_DNS_ANSWERS);

	if (flags & 0x0200) {
		count(C_DNS_TRUNCATED);
		return;
	}
	an = bpf_ntohs(h.an);
	if ((flags & 0x000f) || h.qd != bpf_htons(1) || an == 0)
		return;
	off += sizeof(h);

	/* The question's name: where its labels begin and how long it is. */
	for (i = 0; i <= MAX_QLABELS; i++) {
		if (bpf_skb_load_bytes(skb, off + pos, &c, 1) < 0)
			return;
		if (c == 0) {
			total = pos + 1;
			break;
		}
		if (c > 63 || i == MAX_QLABELS)
			goto unparsed;
		starts[i] = pos;
		labels = i + 1;
		pos += 1 + c;
		if (pos >= QNAME_LEN)
			goto unparsed;
	}
	if (!total || !labels)
		goto unparsed;

	if (bpf_skb_load_bytes(skb, off + total, &q, sizeof(q)) < 0)
		return;
	if (q.type != bpf_htons(1) || q.class != bpf_htons(1))
		return;

	if (total > QNAME_LEN)
		goto unparsed;

	nv = find_rule(skb, off, starts, labels, total);
	if (!nv)
		return;
	count(C_DNS_MATCHED);
	__builtin_memcpy(ports, nv->ports, sizeof(ports));
	rule = nv->rule;
	off += total + sizeof(q);

	for (i = 0; i < MAX_ANSWERS; i++) {
		struct { __be16 type, class; __be32 ttl; __be16 rdlen; } __attribute__((packed)) rr;
		__u32 l, p, ok = 0;

		if (i >= an)
			break;
		for (l = 0; l < MAX_LABELS; l++) {	/* the record's owner name */
			if (bpf_skb_load_bytes(skb, off, &c, 1) < 0)
				return;
			if (c == 0) {
				off += 1;
				ok = 1;
				break;
			}
			if ((c & 0xc0) == 0xc0) {
				off += 2;
				ok = 1;
				break;
			}
			off += 1 + c;
		}
		if (!ok)
			goto unparsed;
		if (bpf_skb_load_bytes(skb, off, &rr, sizeof(rr)) < 0)
			return;
		off += sizeof(rr);
		if (rr.type == bpf_htons(1) && rr.class == bpf_htons(1) && rr.rdlen == bpf_htons(4)) {
			struct allow_key ak = { .ifindex = skb->ifindex };
			struct cidr_key ck = { .prefixlen = 32 };
			__u32 hold = bpf_ntohl(rr.ttl);
			struct allow_val av = { .rule = rule };
			__u8 *deny;

			if (bpf_skb_load_bytes(skb, off, &ak.addr, 4) < 0)
				return;
			ck.addr = ak.addr;
			deny = bpf_map_lookup_elem(&fqdn_denied, &ck);
			if (deny && *deny) {
				count(C_DNS_DENIED);
			} else {
				if (hold < min_hold_s)
					hold = min_hold_s;
				if (hold > max_hold_s)
					hold = max_hold_s;
				av.until = now + hold * NS_PER_S;
				for (p = 0; p < MAX_PORTS; p++) {
					if (!ports[p])
						break;
					ak.port = ports[p];
					bpf_map_update_elem(&fqdn_allowed, &ak, &av, BPF_ANY);
				}
				count(C_DNS_ADDRS);
			}
		}
		off += bpf_ntohs(rr.rdlen);
	}
	return;
unparsed:
	count(C_DNS_UNPARSED);
}

SEC("tcx/ingress")
int fqdn_from_pod(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data, *end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	struct iphdr *ip = (void *)(eth + 1);
	struct allow_key ak = {};
	struct flow_key fk = {};
	struct flow_val *f, fresh = {};
	struct tcphdr *tcp;
	struct allow_val *av;
	__u64 now;
	__u32 l4;

	if ((void *)(ip + 1) > end || eth->h_proto != bpf_htons(ETH_P_IP) || ip->ihl < 5)
		return TCX_NEXT;
	/* Later fragments carry no ports. */
	if (ip->frag_off & bpf_htons(0x1fff))
		return TCX_NEXT;
	l4 = sizeof(*eth) + ip->ihl * 4;

	if (ip->protocol == IPPROTO_UDP) {
		struct udphdr *udp = (void *)ip + ip->ihl * 4;
		struct query_key qk = { .ifindex = skb->ifindex };
		__be32 addr;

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
		qk.port = udp->source;
		if (bpf_skb_load_bytes(skb, l4 + sizeof(*udp), &qk.id, sizeof(qk.id)) < 0)
			return TCX_NEXT;
		now = bpf_ktime_get_ns();
		bpf_map_update_elem(&fqdn_queries, &qk, &now, BPF_ANY);
		count(C_DNS_QUERIES);
		return TCX_NEXT;
	}
	if (ip->protocol != IPPROTO_TCP)
		return TCX_NEXT;
	tcp = (void *)ip + ip->ihl * 4;
	if ((void *)(tcp + 1) > end)
		return TCX_NEXT;

	now = bpf_ktime_get_ns();
	fk.ifindex = skb->ifindex;
	fk.pod_addr = ip->saddr;
	fk.pod_port = tcp->source;
	fk.peer_addr = ip->daddr;
	fk.peer_port = tcp->dest;
	f = bpf_map_lookup_elem(&fqdn_flows, &fk);
	/* A SYN starts over: an earlier flow on the same ports does not vouch for it. */
	if (f && now < f->expires && !(tcp->syn && !tcp->ack)) {
		touch(f, tcp, now);
		count(C_OUT_PACKETS);
		return TCX_PASS;
	}

	ak.ifindex = skb->ifindex;
	ak.addr = ip->daddr;
	ak.port = tcp->dest;
	av = bpf_map_lookup_elem(&fqdn_allowed, &ak);
	if (!av || av->until < now)
		return TCX_NEXT;
	fresh.rule = av->rule;
	touch(&fresh, tcp, now);
	bpf_map_update_elem(&fqdn_flows, &fk, &fresh, BPF_ANY);
	count(tcp->syn && !tcp->ack ? C_OUT_NEW : C_OUT_RESUMED);
	return TCX_PASS;
}

SEC("tcx/egress")
int fqdn_to_pod(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data, *end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	struct iphdr *ip = (void *)(eth + 1);
	struct flow_val *f;
	__u64 now;
	__u32 l4;

	if ((void *)(ip + 1) > end || eth->h_proto != bpf_htons(ETH_P_IP) || ip->ihl < 5)
		return TCX_NEXT;
	if (ip->frag_off & bpf_htons(0x1fff))
		return TCX_NEXT;
	l4 = sizeof(*eth) + ip->ihl * 4;

	if (ip->protocol == IPPROTO_TCP) {
		struct tcphdr *tcp = (void *)ip + ip->ihl * 4;
		struct flow_key fk = {};

		if ((void *)(tcp + 1) > end)
			return TCX_NEXT;
		now = bpf_ktime_get_ns();
		fk.ifindex = skb->ifindex;
		fk.pod_addr = ip->daddr;
		fk.pod_port = tcp->dest;
		fk.peer_addr = ip->saddr;
		fk.peer_port = tcp->source;
		f = bpf_map_lookup_elem(&fqdn_flows, &fk);
		if (f && now < f->expires) {
			touch(f, tcp, now);
			count(C_IN_PACKETS);
			return TCX_PASS;
		}
	} else if (ip->protocol == IPPROTO_UDP) {
		struct udphdr *udp = (void *)ip + ip->ihl * 4;
		__be32 resolver = ip->saddr;

		if ((void *)(udp + 1) > end || udp->source != bpf_htons(53))
			return TCX_NEXT;
		if (!bpf_map_lookup_elem(&fqdn_resolvers, &resolver))
			return TCX_NEXT;
		/* What the pod sent and the host turned around is not a resolver's word. */
		if (skb->ingress_ifindex == skb->ifindex) {
			count(C_DNS_HAIRPIN);
			return TCX_NEXT;
		}
		learn_dns(skb, l4 + sizeof(*udp), udp->dest, bpf_ktime_get_ns());
	}
	return TCX_NEXT;
}

char _license[] SEC("license") = "Dual BSD/GPL";
