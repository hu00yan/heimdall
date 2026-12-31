package main

// virtax substrate: the SDN policy becomes virtax net-device egress rules (the
// adapter in virtax_adapter.go), and the workload is an OCI machine on a
// per-session virtax network. The vx CLI is reached over SSH to the guest that
// runs the single-node cluster (see docs/sdn-virtax-live.md).

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type virtaxSubstrate struct {
	vmSSH    string
	vmPort   string
	bootDisk string
}

func (v *virtaxSubstrate) Name() string { return "virtax" }

func (v *virtaxSubstrate) Apply(policy PolicyDevice) (AppliedPolicy, error) {
	eg, err := CompileVirtax(policy)
	if err != nil {
		return AppliedPolicy{}, err
	}
	out := AppliedPolicy{Substrate: "virtax", Domains: policy.Domains, Native: eg}
	for _, r := range eg.Rules {
		out.Rules = append(out.Rules, ruleWord(r))
	}
	return out, nil
}

func shq(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (v *virtaxSubstrate) vx(args ...string) (string, error) {
	return v.vxStdin(nil, args...)
}

func (v *virtaxSubstrate) vxStdin(stdin io.Reader, args ...string) (string, error) {
	quoted := make([]string, 0, len(args))
	for _, a := range args {
		quoted = append(quoted, shq(a))
	}
	remote := "export PATH=$HOME/.local/bin:$PATH VIRTAX_API=10.0.2.15 VIRTAX_API_KEY=$(cat ~/virtax-one/.virtax-state/api-key); vx " + strings.Join(quoted, " ")
	cmd := exec.Command("ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-p", v.vmPort, v.vmSSH, remote)
	if stdin != nil {
		cmd.Stdin = stdin
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("vx %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// insertJSON puts --json before the "--" that separates a machine's command.
func insertJSON(args []string) []string {
	for i, a := range args {
		if a == "--" {
			out := append([]string{}, args[:i]...)
			out = append(out, "--json")
			return append(out, args[i:]...)
		}
	}
	return append(append([]string{}, args...), "--json")
}

// vxJSON runs a vx command with --json and decodes the JSON object in its output
// (the CLI prints a progress line before the JSON).
func (v *virtaxSubstrate) vxJSON(args ...string) (map[string]any, error) {
	out, err := v.vx(insertJSON(args)...)
	if err != nil {
		return nil, err
	}
	i := strings.Index(out, "{")
	if i < 0 {
		return nil, fmt.Errorf("no json in vx output: %s", strings.TrimSpace(out))
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out[i:]), &m); err != nil {
		return nil, fmt.Errorf("vx json: %v: %s", err, out[i:])
	}
	return m, nil
}

func (v *virtaxSubstrate) Start(spec SandboxSpec, pol AppliedPolicy) (Placement, error) {
	eg, _ := pol.Native.(VirtaxEgress)
	net, err := v.vxJSON("network", "create", "--name", "sdn-"+spec.Session)
	if err != nil {
		return Placement{}, err
	}
	pl := Placement{Substrate: "virtax", Extra: map[string]string{"network": str(net["id"])}}

	// a clone needs a disk of its own: the point carries memory and the frozen
	// disks, and the boot disk is copied so the source sandbox keeps running
	disk := v.bootDisk
	if spec.Point != "" {
		cp, err := v.vxJSON("disk", "copy", v.bootDisk, "--name", spec.Session+"-disk")
		if err != nil {
			return pl, err
		}
		disk = str(cp["id"])
	}
	args := []string{"machine", "create", disk}
	if spec.Point != "" {
		args = append(args, "--point", spec.Point)
	}
	args = append(args, "--name", spec.Session, "--net", "eth0="+pl.Extra["network"])
	for _, r := range eg.Rules {
		args = append(args, "--egress", "eth0="+ruleWord(r))
	}
	args = append(args, "--wait")
	if spec.Point == "" {
		// a machine made from a point runs what the point's machine ran
		args = append(args, "--", "sh", "-c", spec.Task)
	}
	m, err := v.vxJSON(args...)
	if err != nil {
		return pl, err
	}
	pl.Ref = str(m["id"])

	// prepare: push the prepared input file into the sandbox (read-only)
	if spec.InputPath != "" {
		f, err := os.Open(spec.InputPath)
		if err != nil {
			return pl, fmt.Errorf("open input: %v", err)
		}
		_, werr := v.vxStdin(f, "machine", "fs", "write", pl.Ref, "/input/"+filepath.Base(spec.InputPath), "--mode", "444")
		f.Close()
		if werr != nil {
			return pl, fmt.Errorf("push input: %v", werr)
		}
	}
	return pl, nil
}

func (v *virtaxSubstrate) Observe(p Placement) (map[string]any, error) {
	m, err := v.vxJSON("machine", "get", p.Ref)
	if err != nil {
		return nil, err
	}
	return m, nil
}

func (v *virtaxSubstrate) Deliver(p Placement, path string) ([]byte, error) {
	out, err := v.vx("machine", "fs", "read", p.Ref, path)
	if err != nil {
		return nil, err
	}
	return []byte(out), nil
}

func (v *virtaxSubstrate) Capture(p Placement, name string) (string, error) {
	c, err := v.vxJSON("machine", "capture", p.Ref, "--name", name)
	if err != nil {
		return "", err
	}
	return str(c["id"]), nil
}

func (v *virtaxSubstrate) Stop(p Placement) error {
	_, _ = v.vx("machine", "stop", p.Ref)
	for i := 0; i < 60; i++ {
		m, err := v.vxJSON("machine", "get", p.Ref)
		if err == nil && str(m["phase"]) == "stopped" {
			_, _ = v.vx("machine", "remove", p.Ref)
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	return nil
}

func ruleWord(r VxRule) string {
	parts := []string{r.Action, r.To}
	if r.Protocol != "" {
		parts = append(parts, r.Protocol)
	}
	var ports []string
	for _, p := range r.Ports {
		if p.First == p.Last {
			ports = append(ports, fmt.Sprintf("%d", p.First))
		} else {
			ports = append(ports, fmt.Sprintf("%d-%d", p.First, p.Last))
		}
	}
	if len(ports) > 0 {
		parts = append(parts, strings.Join(ports, ","))
	}
	return strings.Join(parts, " ")
}

func str(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprintf("%v", v)
}
