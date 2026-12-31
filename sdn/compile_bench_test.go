package main

import (
	"fmt"
	"testing"
)

func benchState(tenants, per int) *Controller {
	c := &Controller{state: &PersistState{Identities: map[string]*Identity{}, Alloc: map[string]int{}}, nodeStatus: map[string]NodeStatus{}}
	c.nodes = []NodeInfo{
		{Name: "egress-a", Addr: "10.46.203.232", Base: "10.210", Bridge: "10.210.0.254/16"},
		{Name: "egress-b", Addr: "10.35.55.243", Base: "10.211", Bridge: "10.211.0.254/16"},
	}
	names := []string{}
	segs := map[string]Segment{}
	for t := 0; t < tenants; t++ {
		name := fmt.Sprintf("t%d", t)
		names = append(names, name)
		segs[name] = Segment{Base: 30 + t, VNI: 200 + t}
		for k := 0; k < per; k++ {
			id := fmt.Sprintf("%s:ep-%d", name, k)
			c.state.Identities[id] = &Identity{ID: id, Tenant: name, Node: c.nodes[k%2].Name,
				IP: fmt.Sprintf("10.%d.%d.%d", 210+k%2, 30+t, 10+k)}
		}
	}
	c.state.Intent = Intent{Tenants: names, Segments: segs, Reachability: []ReachRule{{From: "t0", To: "t1", Ports: []int{5432}}},
		Services: []ServiceDef{{Name: "db", Tenant: "t0", VIP: "10.210.30.250", Port: 5432, Backends: []string{"t0:ep-0"}}}}
	return c
}

func BenchmarkCompile240Nftables(b *testing.B) {
	c := benchState(4, 60)
	c.state.Intent.Backend = "nftables"
	for i := 0; i < b.N; i++ {
		ns := c.compile("egress-a")
		_ = ns.AclAccept
	}
}

func BenchmarkCompile240Ebpff(b *testing.B) {
	c := benchState(4, 60)
	c.state.Intent.Backend = "ebpf"
	for i := 0; i < b.N; i++ {
		ns := c.compile("egress-a")
		_ = ns.EbpAllows
	}
}
