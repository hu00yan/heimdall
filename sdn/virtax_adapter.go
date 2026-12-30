package main

// virtax adapter: pure translation from the compiled policy model to virtax's
// own net-device egress shape (sdk/python _types/machine.py):
//
//   Rule(action: "allow"|"deny", to: <CIDR block>, protocol: "tcp"|"udp"|"icmp", ports: (first,last))
//   Egress = bool | tuple[Rule, ...]     -- rules tried in order, first match decides,
//                                           and what no rule matches MAY LEAVE
//   MOST_RULES = 32 per net device
//
// Two consequences for the compiler, both enforced here:
//   - every non-empty rule list ends with an explicit deny-all tail, so virtax's
//     "unmatched allows" becomes the same default-deny the standalone dataplane has;
//   - the list has to fit 32 rules, so 31 allows maximum (the 32nd slot is the tail).
// Domain/SNI policy is NOT expressible in a virtax Rule and is returned separately:
// it is enforced at the egress hop (see docs/sdn-v2/three-layers and egressd).

import (
	"encoding/json"
	"fmt"
)

const VirtaxMaxRules = 32

type PolicyAllow struct {
	CIDR     string `json:"cidr"`
	Protocol string `json:"protocol"` // tcp | udp | icmp | any
	FromPort int    `json:"from_port,omitempty"`
	ToPort   int    `json:"to_port,omitempty"`
}

type DomainAllow struct {
	Host  string `json:"host"`
	Ports []int  `json:"ports"`
}

type PolicyDevice struct {
	Device  string        `json:"device"`
	CIDR    string        `json:"cidr"`
	Allows  []PolicyAllow `json:"allows"`
	Domains []DomainAllow `json:"domains"`
}

type VxPortRange struct {
	First int `json:"first"`
	Last  int `json:"last"`
}

type VxRule struct {
	Action   string        `json:"action"`
	To       string        `json:"to"`
	Protocol string        `json:"protocol,omitempty"`
	Ports    []VxPortRange `json:"ports,omitempty"`
}

// VirtaxEgress is what the adapter hands to virtax: either the `everything` /
// `nothing` booleans the SDK accepts, or the ordered rule tuple plus the domain
// policy that has to live at the egress hop.
type VirtaxEgress struct {
	Everything bool          `json:"everything,omitempty"`
	Nothing    bool          `json:"nothing,omitempty"`
	Rules      []VxRule      `json:"rules,omitempty"`
	Domains    []DomainAllow `json:"domains,omitempty"`
}

var ErrVirtaxRuleOverflow = fmt.Errorf("virtax: more than %d rules for one net device (31 allows + deny tail)", VirtaxMaxRules)

// CompileVirtax translates one device policy into virtax's Rule list shape.
func CompileVirtax(dev PolicyDevice) (VirtaxEgress, error) {
	out := VirtaxEgress{Domains: dev.Domains}
	if len(dev.Allows) == 0 {
		// virtax Egress=False: what may send nothing finds no name of the outside either
		out.Nothing = true
		return out, nil
	}
	if len(dev.Allows) >= VirtaxMaxRules {
		return out, ErrVirtaxRuleOverflow
	}
	for _, a := range dev.Allows {
		proto := a.Protocol
		if proto == "" || proto == "any" {
			proto = ""
		}
		r := VxRule{Action: "allow", To: a.CIDR, Protocol: proto}
		if a.FromPort != 0 || a.ToPort != 0 {
			first, last := a.FromPort, a.ToPort
			if last == 0 {
				last = first
			}
			if first == 0 {
				first = last
			}
			r.Ports = []VxPortRange{{First: first, Last: last}}
		}
		out.Rules = append(out.Rules, r)
	}
	// explicit deny tail: everything the allows did not match is denied
	out.Rules = append(out.Rules, VxRule{Action: "deny", To: "0.0.0.0/0"})
	return out, nil
}

// VirtaxAllows mirrors virtax's own first-match evaluation (worker/ebpf egress.rs)
// so the adapter can be tested against the SDK's semantics without a cluster.
func VirtaxAllows(e VirtaxEgress, dst string, proto string, port int) bool {
	if e.Nothing {
		return false
	}
	if e.Everything {
		return true
	}
	for _, r := range e.Rules {
		if vxWithin(dst, r.To) && (r.Protocol == "" || r.Protocol == proto) && vxPort(r, proto, port) {
			return r.Action == "allow"
		}
	}
	return true // virtax: what no rule matches may leave
}

func vxPort(r VxRule, proto string, port int) bool {
	if len(r.Ports) == 0 {
		return true
	}
	for _, p := range r.Ports {
		if port >= p.First && port <= p.Last {
			return true
		}
	}
	return false
}

func vxWithin(dst, block string) bool {
	d, b := parseCIDR4(dst), parseCIDR4(block)
	if b == nil {
		return false
	}
	if d == nil {
		return false
	}
	mask := ^uint32(0)
	if b.bits < 32 {
		mask = ^(uint32(1)<<(32-b.bits) - 1)
	}
	if b.bits == 0 {
		mask = 0
	}
	return d.addr&mask == b.addr&mask
}

type cidr4 struct {
	addr uint32
	bits int
}

func parseCIDR4(s string) *cidr4 {
	var a, b, c, d int
	var bits int
	if n, err := fmt.Sscanf(s, "%d.%d.%d.%d/%d", &a, &b, &c, &d, &bits); err == nil && n == 5 {
		addr := uint32(a)<<24 | uint32(b)<<16 | uint32(c)<<8 | uint32(d)
		return &cidr4{addr: addr, bits: bits}
	}
	if n, err := fmt.Sscanf(s, "%d.%d.%d.%d", &a, &b, &c, &d); err == nil && n == 4 {
		addr := uint32(a)<<24 | uint32(b)<<16 | uint32(c)<<8 | uint32(d)
		return &cidr4{addr: addr, bits: 32}
	}
	return nil
}

func (v VirtaxEgress) JSON() string {
	b, _ := json.Marshal(v)
	return string(b)
}
