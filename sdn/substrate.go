package main

// Substrate contract: the sandbox control layer (sandbox.go) never talks to a
// VMM, a cloud or a kernel directly. It compiles the tenant's SDN intent into
// one neutral PolicyDevice, then asks a Substrate to enforce it and to place
// the workload. virtax is one substrate; the local netns dataplane is another.
//
//   Apply(policy)   compile the neutral device policy into this substrate's
//                   own enforcement shape and report what it compiled to
//   Observe(p)      read back what the substrate actually holds for a placement
//   Start(spec, p)  place the workload under that policy
//   Deliver(p, path) read a file out of the workload
//   Stop(p)         tear the placement down
//
// Point capture (clone-from-snapshot) is a capability, not part of the
// contract: a substrate that can snapshot implements PointCapturer.

import "fmt"

type SandboxSpec struct {
	Session   string
	Tenant    string
	Owner     string
	Task      string
	Point     string
	InputPath string
	Policy    PolicyDevice
}

// AppliedPolicy is the substrate's own compiled form of a tenant policy.
type AppliedPolicy struct {
	Substrate string        `json:"substrate"`
	Rules     []string      `json:"rules"`
	Domains   []DomainAllow `json:"domains,omitempty"`
	Native    any           `json:"-"`
}

// Placement is where a substrate put one sandbox and how to reach it again.
type Placement struct {
	Substrate string            `json:"substrate"`
	Ref       string            `json:"ref"`
	Extra     map[string]string `json:"extra,omitempty"`
}

type Substrate interface {
	Name() string
	Apply(policy PolicyDevice) (AppliedPolicy, error)
	Start(spec SandboxSpec, pol AppliedPolicy) (Placement, error)
	Observe(p Placement) (map[string]any, error)
	Deliver(p Placement, path string) ([]byte, error)
	Stop(p Placement) error
}

// PointCapturer is the optional snapshot/clone capability.
type PointCapturer interface {
	Capture(p Placement, name string) (string, error)
}

type substrateRegistry struct {
	order []string
	byKey map[string]Substrate
}

func newSubstrateRegistry() *substrateRegistry {
	return &substrateRegistry{byKey: map[string]Substrate{}}
}

func (r *substrateRegistry) add(s Substrate) {
	if _, ok := r.byKey[s.Name()]; !ok {
		r.order = append(r.order, s.Name())
	}
	r.byKey[s.Name()] = s
}

func (r *substrateRegistry) get(name string) (Substrate, error) {
	s, ok := r.byKey[name]
	if !ok {
		return nil, fmt.Errorf("unknown substrate %q (have %v)", name, r.order)
	}
	return s, nil
}

func (r *substrateRegistry) describe() []map[string]any {
	out := make([]map[string]any, 0, len(r.order))
	for _, n := range r.order {
		s := r.byKey[n]
		_, capture := s.(PointCapturer)
		out = append(out, map[string]any{"name": n, "point_capture": capture})
	}
	return out
}
