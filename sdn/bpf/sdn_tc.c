// Identity-based east-west enforcement for the SDN overlay.
// Attached (TCX ingress) to the host side of each endpoint's veth: the interface
// index resolves to an identity number, and the identity's policy decides whether
// the packet may leave towards its destination.
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>

#define MAX_IDENT 65536
#define MAX_POLICY 1048576

struct pol_key {
	__u32 id;
	__u32 dst;  /* network byte order word, as read from iphdr */
	__u32 port; /* host byte order, 0 = any port */
};

struct stats_val {
	__u64 pkts;
	__u64 bytes;
	__u64 drops;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_IDENT);
	__type(key, __u32);   /* host-side veth ifindex */
	__type(value, __u32); /* identity number */
} ident_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_POLICY);
	__type(key, struct pol_key);
	__type(value, __u8);
} policy_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_IDENT);
	__type(key, __u32);   /* identity number */
	__type(value, __u32); /* egress mask: bit0 tcp/80, bit1 tcp/443 */
} egress_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, MAX_IDENT);
	__type(key, __u32);
	__type(value, struct stats_val);
} stats_map SEC(".maps");

SEC("tc")
int from_endpoint(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	__u32 ifidx = skb->ifindex;
	__u32 *idp = bpf_map_lookup_elem(&ident_map, &ifidx);

	if (!idp)
		return TC_ACT_OK;
	__u32 id = *idp;
	struct stats_val *st = bpf_map_lookup_elem(&stats_map, &id);

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return TC_ACT_OK;
	if (eth->h_proto != __builtin_bswap16(ETH_P_IP))
		return TC_ACT_OK; /* IPv6 is not used by the overlay */
	struct iphdr *ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > data_end)
		return TC_ACT_OK;

	__u32 dst = ip->daddr;
	__u32 port = 0;
	__u32 sport = 0;
	void *l4 = (void *)ip + (__u32)ip->ihl * 4;
	if (ip->protocol == IPPROTO_TCP) {
		struct tcphdr *t = l4;
		if ((void *)(t + 1) > data_end)
			return TC_ACT_OK;
		port = __builtin_bswap16(t->dest);
		sport = __builtin_bswap16(t->source);
	} else if (ip->protocol == IPPROTO_UDP) {
		struct udphdr *u = l4;
		if ((void *)(u + 1) > data_end)
			return TC_ACT_OK;
		port = __builtin_bswap16(u->dest);
		sport = __builtin_bswap16(u->source);
	}

	if (st) {
		st->pkts += 1;
		st->bytes += skb->len;
	}

	if (ip->protocol == IPPROTO_TCP && (port == 80 || port == 443)) {
		__u32 *mask = bpf_map_lookup_elem(&egress_map, &id);
		if (mask && ((port == 80 && (*mask & 1)) || (port == 443 && (*mask & 2))))
			return TC_ACT_OK;
	}

	struct pol_key k = { .id = id, .dst = dst, .port = port };
	if (bpf_map_lookup_elem(&policy_map, &k))
		return TC_ACT_OK;
	k.port = 0;
	if (bpf_map_lookup_elem(&policy_map, &k))
		return TC_ACT_OK;
	/* reply rule: the endpoint answers on the port it was reached on */
	k.port = sport | 0x80000000u;
	if (bpf_map_lookup_elem(&policy_map, &k))
		return TC_ACT_OK;

	if (st)
		st->drops += 1;
	return TC_ACT_SHOT;
}

char LICENSE[] SEC("license") = "GPL";
