package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

type polKey struct {
	ID   uint32
	Dst  uint32
	Port uint32
}

type ebpfCounters struct {
	Pkts  uint64 `json:"pkts"`
	Bytes uint64 `json:"bytes"`
	Drops uint64 `json:"drops"`
}

type ebpfBackend struct {
	coll       *ebpf.Collection
	ident      *ebpf.Map
	policy     *ebpf.Map
	egress     *ebpf.Map
	stats      *ebpf.Map
	prog       *ebpf.Program
	links      map[string]link.Link
	linkIfi    map[string]int
	polKeys    map[polKey]bool
	polEntries int
	egrEntries int
	identEntry int
	phase      map[string]int64
}

func newEbpfBackend(objPath string) (*ebpfBackend, error) {
	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		return nil, err
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, err
	}
	b := &ebpfBackend{coll: coll, links: map[string]link.Link{}, linkIfi: map[string]int{}}
	b.ident = coll.Maps["ident_map"]
	b.policy = coll.Maps["policy_map"]
	b.egress = coll.Maps["egress_map"]
	b.stats = coll.Maps["stats_map"]
	b.prog = coll.Programs["from_endpoint"]
	if b.ident == nil || b.policy == nil || b.egress == nil || b.stats == nil || b.prog == nil {
		coll.Close()
		return nil, fmt.Errorf("bpf object is missing expected maps/program")
	}
	return b, nil
}

func (b *ebpfBackend) close() {
	for id, l := range b.links {
		l.Close()
		delete(b.links, id)
		delete(b.linkIfi, id)
	}
	b.coll.Close()
}

func clearU32Map(m *ebpf.Map) {
	iter := m.Iterate()
	var k uint32
	var v uint32
	var keys []uint32
	for iter.Next(&k, &v) {
		keys = append(keys, k)
	}
	for _, k := range keys {
		_ = m.Delete(&k)
	}
}

func ipWord(ip string) uint32 {
	p := net.ParseIP(ip).To4()
	if p == nil {
		return 0
	}
	// the BPF program compares the raw 32-bit word read from iphdr.daddr
	return binary.LittleEndian.Uint32(p)
}

func (b *ebpfBackend) reconcile(ns NodeState) error {
	t0 := time.Now()
	mark := func(k string) {
		if b.phase == nil {
			b.phase = map[string]int64{}
		}
		now := time.Now()
		b.phase[k] = now.Sub(t0).Milliseconds()
		t0 = now
	}
	want := map[string]bool{}
	for _, ep := range ns.Endpoints {
		want[ep.ID] = true
	}
	for id, l := range b.links {
		if !want[id] {
			l.Close()
			delete(b.links, id)
			delete(b.linkIfi, id)
		}
	}
	// InterfaceByName dumps every netlink interface, so it runs only when a
	// link is new: a policy-only change reuses the cached index.
	type attached struct {
		num uint32
		ifi int
	}
	var live []attached
	for _, ep := range ns.Endpoints {
		if _, ok := b.links[ep.ID]; ok {
			live = append(live, attached{num: ep.Num, ifi: b.linkIfi[ep.ID]})
			continue
		}
		ifi, err := net.InterfaceByName(ep.Veth)
		if err != nil {
			return fmt.Errorf("veth %s: %v", ep.Veth, err)
		}
		l, err := link.AttachTCX(link.TCXOptions{Interface: ifi.Index, Program: b.prog, Attach: ebpf.AttachTCXIngress})
		if err != nil {
			return fmt.Errorf("tcx attach %s: %v", ep.Veth, err)
		}
		b.links[ep.ID] = l
		b.linkIfi[ep.ID] = ifi.Index
		live = append(live, attached{num: ep.Num, ifi: ifi.Index})
	}
	mark("links")
	clearU32Map(b.ident)
	for _, a := range live {
		if err := b.ident.Put(uint32(a.ifi), a.num); err != nil {
			return err
		}
	}
	mark("ident")
	clearU32Map(b.egress)
	for num, mask := range ns.EbpEgress {
		if err := b.egress.Put(num, mask); err != nil {
			return err
		}
	}
	mark("egress")
	// per-CPU counter slots must exist before the classifier increments them:
	// bpf_map_lookup_elem on a per-CPU hash map does not allocate an entry.
	ncpu := ebpf.MustPossibleCPU()
	for _, a := range live {
		if err := b.stats.Put(a.num, make([]ebpfCounters, ncpu)); err != nil {
			return err
		}
	}
	mark("stats")
	// delta update: only touch the entries that changed. A full clear+rewrite
	// of the 7.3k entries at 120 local endpoints cost ~50 ms; a policy toggle
	// changes a few dozen entries (~6 ms measured).
	wantPol := make(map[polKey]bool, len(ns.EbpAllows))
	for _, a := range ns.EbpAllows {
		wantPol[polKey{ID: a.ID, Dst: ipWord(a.Dst), Port: a.Port}] = true
	}
	if b.polKeys == nil {
		b.polKeys = map[polKey]bool{}
	}
	for k := range b.polKeys {
		if !wantPol[k] {
			if err := b.policy.Delete(&k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return err
			}
		}
	}
	for k := range wantPol {
		if !b.polKeys[k] {
			kk := k
			if err := b.policy.Put(&kk, uint8(1)); err != nil {
				return err
			}
		}
	}
	mark("policy")
	b.polKeys = wantPol
	b.polEntries = len(ns.EbpAllows)
	b.egrEntries = len(ns.EbpEgress)
	b.identEntry = len(live)
	return nil
}

func mapMemlock(m *ebpf.Map) uint64 {
	if m == nil {
		return 0
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", m.FD()))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "memlock:") {
			v, _ := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "memlock:")), 10, 64)
			return v
		}
	}
	return 0
}

func (b *ebpfBackend) info() map[string]any {
	mem := map[string]uint64{
		"ident_map":  mapMemlock(b.ident),
		"policy_map": mapMemlock(b.policy),
		"egress_map": mapMemlock(b.egress),
		"stats_map":  mapMemlock(b.stats),
	}
	var total uint64
	for _, v := range mem {
		total += v
	}
	return map[string]any{
		"links": b.links3(), "policy_entries": b.polEntries, "egress_entries": b.egrEntries,
		"ident_entries": b.identEntry, "memlock_bytes": total, "map_memlock_bytes": mem,
		"phase_ms": b.phase,
	}
}

func (b *ebpfBackend) links3() int { return len(b.links) }

func (b *ebpfBackend) readStats() map[string]ebpfCounters {
	out := map[string]ebpfCounters{}
	if b.stats == nil {
		return out
	}
	iter := b.stats.Iterate()
	var k uint32
	vals := make([]ebpfCounters, ebpf.MustPossibleCPU())
	for iter.Next(&k, &vals) {
		var sum ebpfCounters
		for _, v := range vals {
			sum.Pkts += v.Pkts
			sum.Bytes += v.Bytes
			sum.Drops += v.Drops
		}
		out[fmt.Sprintf("%d", k)] = sum
	}
	return out
}
