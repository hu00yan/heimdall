package main

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

var nftLineOK = regexp.MustCompile(`^(table ip sdn \{|\}|chain preroute \{|chain fwdfilter \{|` +
	`type nat hook prerouting priority dstnat; policy accept;|type filter hook forward priority filter; policy accept;|` +
	`iifname "br-sdn" ip daddr [0-9.]+ tcp dport [0-9]+ dnat to [0-9.]+:[0-9]+|` +
	`iifname "br-sdn" ip saddr [0-9./]+( ip daddr != \{ [0-9./, ]+ \})? meta l4proto (udp udp dport 53|tcp tcp dport 53) redirect to :5353|` +
	`iifname "br-sdn" ip saddr [0-9./]+( ip daddr != \{ [0-9./, ]+ \})? meta l4proto tcp tcp dport \{ 80, 443 \} redirect to :15000|` +
	`ct state \{ established, related \} counter accept|` +
	`ip saddr \{ [0-9./, ]+ \} ip daddr \{ [0-9./, ]+ \}( tcp dport \{ [0-9, ]+ \})? counter accept|` +
	`ip saddr \{ [0-9./, ]+ \} counter drop)$`)

// checkNftScript asserts the invariant the agent relies on: every emitted line is
// one of the known rule shapes, braces balance, and no user string introduced a
// second statement or line.
func checkNftScript(t *testing.T, script string) {
	t.Helper()
	depth := 0
	for _, ln := range strings.Split(script, "\n") {
		if ln == "" {
			continue
		}
		trimmed := strings.TrimSpace(ln)
		if !nftLineOK.MatchString(trimmed) {
			t.Fatalf("unexpected nft line %q", ln)
		}
		depth += strings.Count(trimmed, "{") - strings.Count(trimmed, "}")
		if depth < 0 {
			t.Fatalf("unbalanced braces at %q", trimmed)
		}
	}
	if depth != 0 {
		t.Fatalf("unbalanced braces at end: %d", depth)
	}
}

func testControllerForFuzz(it Intent) *Controller {
	c := &Controller{
		state: &PersistState{
			Intent: it,
			Identities: map[string]*Identity{
				"t0:a": {ID: "t0:a", Tenant: "t0", Node: "egress-a", IP: "10.210.30.5"},
				"t1:a": {ID: "t1:a", Tenant: "t1", Node: "egress-a", IP: "10.210.31.5"},
			},
			Alloc: map[string]int{},
		},
		nodeStatus: map[string]NodeStatus{},
	}
	c.nodes = []NodeInfo{
		{Name: "egress-a", Addr: "127.0.0.1", Base: "10.210", Bridge: "10.210.0.254/16"},
		{Name: "egress-b", Addr: "127.0.0.2", Base: "10.211", Bridge: "10.211.0.254/16"},
	}
	return c
}

func FuzzCompileAndRender(f *testing.F) {
	f.Add([]byte(`{"tenants":["t0","t1"],"segments":{"t0":{"base":30,"vni":1},"t1":{"base":31,"vni":2}},"reachability":[{"from":"t0","to":"t1","ports":[5432]}],"services":[{"name":"db","tenant":"t0","vip":"10.210.30.10","port":5432,"backends":["t0:a"],"target_port":5432}],"egress":{},"backend":"nftables"}`))
	f.Add([]byte(`{"tenants":["t0"],"segments":{"t0":{"base":30,"vni":1}},"services":[{"name":"x","vip":"1.2.3.4\n tcp dport 22 accept","port":80,"backends":["t0:a"]}],"backend":"nftables"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var it Intent
		if json.Unmarshal(data, &it) != nil {
			return
		}
		if len(it.Tenants) > 8 || len(it.Services) > 16 || len(it.Reachability) > 16 {
			return
		}
		c := testControllerForFuzz(it)
		for _, be := range []string{"nftables", "ebpf"} {
			c.state.Intent.Backend = be
			ns := c.compile("egress-a")
			a := &Agent{}
			checkNftScript(t, a.buildNft(ns))
			_ = a.statusLocked()
		}
	})
}

func FuzzGrantConsume(f *testing.F) {
	f.Add([]byte(`{"tenant":"acme","session":"s1","phase":"prepare","operation":"fetch_manifest_item","resource":"a.txt","ttl_seconds":60,"max_uses":1,"max_bytes":4096}`),
		"prepare", "fetch_manifest_item", "a.txt", "s1", "")
	f.Add([]byte(`{"tenant":"acme","session":"s1","phase":"deliver","operation":"deliver_snapshot","audience":"alice","ttl_seconds":60,"max_uses":1}`),
		"deliver", "deliver_snapshot", "s1", "s1", "alice")
	f.Fuzz(func(t *testing.T, data []byte, phase, op, resource, session, audience string) {
		var g Grant
		if json.Unmarshal(data, &g) != nil {
			return
		}
		g.GrantID = "g"
		if g.TTLSeconds > 0 && g.ExpiresAtMS == 0 {
			g.ExpiresAtMS = 1 << 62 // never expires in this run unless the payload set it
		}
		b := &Broker{grants: map[string]*Grant{"g": &g}, counters: map[string]int64{}}
		got, err := b.consume("g", session, phase, op, resource, audience)
		if err != nil {
			return
		}
		if got.Phase != phase || got.Operation != op {
			t.Fatalf("consume allowed phase/op mismatch: %q/%q vs %q/%q", got.Phase, got.Operation, phase, op)
		}
		if got.Resource != "" && got.Resource != resource {
			t.Fatalf("consume allowed resource mismatch: %q vs %q", got.Resource, resource)
		}
		if got.Audience != "" && got.Audience != audience {
			t.Fatalf("consume allowed audience mismatch: %q vs %q", got.Audience, audience)
		}
		if got.Session != "" && session != "" && got.Session != session {
			t.Fatalf("consume allowed session mismatch")
		}
		if got.MaxUses > 0 && got.Used > got.MaxUses {
			t.Fatalf("consume allowed over max_uses")
		}
	})
}
