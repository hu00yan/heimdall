package main

import "testing"

func dev(allows []PolicyAllow) PolicyDevice {
	return PolicyDevice{Device: "net-dev-1", CIDR: "10.210.10.0/24", Allows: allows,
		Domains: []DomainAllow{{Host: "allowed.lab.test", Ports: []int{443}}}}
}

func TestEmptyAllowsIsNothing(t *testing.T) {
	e, err := CompileVirtax(dev(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !e.Nothing || len(e.Rules) != 0 {
		t.Fatalf("expected virtax Egress=False, got %+v", e)
	}
	if VirtaxAllows(e, "198.51.100.10", "tcp", 443) {
		t.Fatal("nothing must allow nothing")
	}
}

func TestDenyTailIsLast(t *testing.T) {
	e, err := CompileVirtax(dev([]PolicyAllow{
		{CIDR: "10.210.12.0/24", Protocol: "tcp", FromPort: 5432},
		{CIDR: "10.211.10.0/24"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Rules) != 3 {
		t.Fatalf("expected 2 allows + deny tail, got %d", len(e.Rules))
	}
	tail := e.Rules[len(e.Rules)-1]
	if tail.Action != "deny" || tail.To != "0.0.0.0/0" {
		t.Fatalf("last rule must be the deny tail, got %+v", tail)
	}
}

func TestFirstMatchSemantics(t *testing.T) {
	e, err := CompileVirtax(dev([]PolicyAllow{
		{CIDR: "10.210.12.0/24", Protocol: "tcp", FromPort: 5432},
		{CIDR: "10.211.10.0/24"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		dst, proto string
		port       int
		want       bool
	}{
		{"10.210.12.5", "tcp", 5432, true},   // reachability allow
		{"10.210.12.5", "tcp", 5433, false},  // same host, wrong port -> deny tail
		{"10.211.10.7", "icmp", 0, true},     // same-tenant any port
		{"10.211.11.7", "tcp", 5432, false},  // other tenant -> deny tail
		{"198.51.100.10", "tcp", 443, false}, // internet -> deny tail (domain policy is separate)
	}
	for _, c := range cases {
		if got := VirtaxAllows(e, c.dst, c.proto, c.port); got != c.want {
			t.Errorf("%s %s:%d = %v, want %v", c.proto, c.dst, c.port, got, c.want)
		}
	}
}

func TestRuleCap(t *testing.T) {
	var ok []PolicyAllow
	for i := 0; i < VirtaxMaxRules-1; i++ {
		ok = append(ok, PolicyAllow{CIDR: "10.210.12.0/24", Protocol: "tcp", FromPort: 1000 + i})
	}
	e, err := CompileVirtax(dev(ok))
	if err != nil {
		t.Fatalf("31 allows + tail must fit: %v", err)
	}
	if len(e.Rules) != VirtaxMaxRules {
		t.Fatalf("expected %d rules, got %d", VirtaxMaxRules, len(e.Rules))
	}
	var over []PolicyAllow
	for i := 0; i < VirtaxMaxRules; i++ {
		over = append(over, PolicyAllow{CIDR: "10.210.12.0/24", Protocol: "tcp", FromPort: 1000 + i})
	}
	if _, err := CompileVirtax(dev(over)); err != ErrVirtaxRuleOverflow {
		t.Fatalf("32 allows must overflow, got %v", err)
	}
}

func TestDomainPolicyIsSeparate(t *testing.T) {
	e, err := CompileVirtax(dev([]PolicyAllow{{CIDR: "10.210.12.0/24"}}))
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Domains) != 1 || e.Domains[0].Host != "allowed.lab.test" {
		t.Fatalf("domain allowlist must be returned separately, got %+v", e.Domains)
	}
	for _, r := range e.Rules {
		if r.Action == "allow" && r.To == "198.51.100.10/32" {
			t.Fatal("a domain must never be compiled into a plain CIDR allow rule")
		}
	}
}
