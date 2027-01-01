package main

// netns substrate: the same neutral device policy compiled to nftables inside a
// per-session network namespace -- the repo's own standalone dataplane instead
// of a VMM. A namespace gets a veth pair, a /24 of its own with masquerade on
// the host uplink, and an output chain whose policy is drop with the compiled
// allows above it. Everything per-session (namespace, veth, subnet, NAT table)
// is uniquely named, so sandboxes coexist. No snapshot/clone: this substrate is
// the small one.

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

type netnsSubstrate struct {
	mu       sync.Mutex
	stateDir string
	wg       sync.WaitGroup
}

func (n *netnsSubstrate) Name() string { return "netns" }

// EnforcesDomains: with domain allows the sandbox runs behind its own egressd
// (Start takes the L7 path), so the policy's domains are enforced, not carried.
func (n *netnsSubstrate) EnforcesDomains() bool { return true }

func randHex(nbytes int) string {
	b := make([]byte, nbytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", os.Getpid())
	}
	return hex.EncodeToString(b)
}

func nftAllowLine(a PolicyAllow) string {
	if a.Protocol == "" || a.Protocol == "any" {
		return fmt.Sprintf("    ip daddr %s accept", a.CIDR)
	}
	proto := a.Protocol
	if proto != "tcp" && proto != "udp" {
		return fmt.Sprintf("    ip daddr %s ip protocol %s accept", a.CIDR, proto)
	}
	if a.FromPort == 0 && a.ToPort == 0 {
		return fmt.Sprintf("    ip daddr %s %s accept", a.CIDR, proto)
	}
	first, last := a.FromPort, a.ToPort
	if last == 0 {
		last = first
	}
	if first == 0 {
		first = last
	}
	if first == last {
		return fmt.Sprintf("    ip daddr %s %s dport %d accept", a.CIDR, proto, first)
	}
	return fmt.Sprintf("    ip daddr %s %s dport %d-%d accept", a.CIDR, proto, first, last)
}

func ruleSummary(a PolicyAllow) string {
	parts := []string{"allow", a.CIDR}
	if a.Protocol != "" && a.Protocol != "any" {
		parts = append(parts, a.Protocol)
	}
	if a.FromPort != 0 || a.ToPort != 0 {
		first, last := a.FromPort, a.ToPort
		if last == 0 {
			last = first
		}
		if first == 0 {
			first = last
		}
		if first == last {
			parts = append(parts, strconv.Itoa(first))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", first, last))
		}
	}
	return strings.Join(parts, " ")
}

// CompileNft renders the neutral device policy as an nftables script for one
// sandbox namespace. Same rules, same tail: what no allow matches is dropped.
func CompileNft(policy PolicyDevice) (string, []string) {
	var b strings.Builder
	b.WriteString("table ip sdn_sbx {\n  chain out {\n")
	b.WriteString("    type filter hook output priority filter - 10; policy drop;\n")
	b.WriteString("    oif \"lo\" accept\n")
	b.WriteString("    ct state established,related accept\n")
	rules := make([]string, 0, len(policy.Allows)+1)
	for _, a := range policy.Allows {
		b.WriteString(nftAllowLine(a) + "\n")
		rules = append(rules, ruleSummary(a))
	}
	b.WriteString("  }\n}\n")
	rules = append(rules, "deny 0.0.0.0/0")
	return b.String(), rules
}

func (n *netnsSubstrate) Apply(policy PolicyDevice) (AppliedPolicy, error) {
	script, rules := CompileNft(policy)
	return AppliedPolicy{Substrate: "netns", Rules: rules, Domains: policy.Domains, Native: script}, nil
}

func sudo(args ...string) (string, error) {
	cmd := exec.Command("sudo", append([]string{"-n"}, args...)...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func upLink() string {
	out, err := exec.Command("sh", "-c", "ip route show default | awk '{print $5; exit}'").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func (n *netnsSubstrate) Start(spec SandboxSpec, pol AppliedPolicy) (Placement, error) {
	script, _ := pol.Native.(string)
	// a free /24: the host route table is authoritative for what is in use
	tag := randHex(4)
	octet := 1
	for i := 0; i < 40; i++ {
		tag = randHex(4)
		v, err := strconv.ParseUint(tag, 16, 32)
		if err != nil {
			continue
		}
		octet = int(v%250) + 1
		out, _ := exec.Command("sh", "-c", fmt.Sprintf("ip route show | grep -c '10.231.%d[.]'", octet)).Output()
		if strings.TrimSpace(string(out)) == "0" {
			break
		}
	}
	ns := "sbx-" + sanitize(spec.Session) + "-" + tag[:4]
	hostEnd, nsEnd := "sbxv"+tag, "sbxn"+tag
	natTable := "sdnnat" + tag
	subnet := fmt.Sprintf("10.231.%d.0/24", octet)
	gw, ip := fmt.Sprintf("10.231.%d.1", octet), fmt.Sprintf("10.231.%d.2", octet)
	link := upLink()
	if link == "" {
		return Placement{}, fmt.Errorf("netns: no default route to masquerade behind")
	}
	pl := Placement{Substrate: "netns", Ref: ns,
		Extra: map[string]string{"netns": ns, "ip": ip, "gw": gw, "subnet": subnet, "uplink": link, "veth": hostEnd, "nat": natTable}}

	teardown := func() {
		n.stopL7(pl)
		_, _ = sudo("nft", "delete", "table", "ip", natTable)
		_, _ = sudo("ip", "netns", "del", ns)
		_, _ = sudo("ip", "link", "del", hostEnd)
	}
	steps := [][]string{
		{"ip", "netns", "add", ns},
		{"ip", "link", "add", hostEnd, "type", "veth", "peer", "name", nsEnd},
		{"ip", "link", "set", nsEnd, "netns", ns},
		{"ip", "addr", "add", gw + "/24", "dev", hostEnd},
		{"ip", "link", "set", hostEnd, "up"},
		{"ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up"},
		{"ip", "netns", "exec", ns, "ip", "link", "set", nsEnd, "up"},
		{"ip", "netns", "exec", ns, "ip", "addr", "add", ip + "/24", "dev", nsEnd},
		{"ip", "netns", "exec", ns, "ip", "route", "add", "default", "via", gw},
		{"sysctl", "-q", "-w", "net.ipv4.ip_forward=1"},
		{"nft", "add", "table", "ip", natTable},
		{"nft", "add", "chain", "ip", natTable, "post", "{", "type", "nat", "hook", "postrouting", "priority", "srcnat", ";", "}"},
		{"nft", "add", "rule", "ip", natTable, "post", "oifname", link, "ip", "saddr", subnet, "masquerade"},
	}
	for _, st := range steps {
		if out, err := sudo(st...); err != nil {
			teardown()
			return pl, fmt.Errorf("netns setup %v: %v: %s", st, err, strings.TrimSpace(out))
		}
	}

	work := filepath.Join(n.stateDir, "netns", sanitize(spec.Session)+"-"+tag[:4])
	if err := os.MkdirAll(work, 0o755); err != nil {
		teardown()
		return pl, err
	}
	pl.Extra["work"] = work

	// the compiled policy goes in before the workload exists. Without domain
	// allows that is the nftables output chain; with them the sandbox sits
	// behind its own egressd (Host/SNI + DNS binding, and the L4 port rule)
	// and the host redirects its TCP there, dropping anything else.
	if len(spec.Policy.Domains) > 0 {
		if _, err := n.startL7(spec, &pl, tag, hostEnd, subnet, ip, link, work); err != nil {
			teardown()
			return pl, err
		}
	} else {
		cmd := exec.Command("sudo", "-n", "ip", "netns", "exec", ns, "nft", "-f", "-")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			teardown()
			return pl, fmt.Errorf("netns nft apply: %v: %s", err, strings.TrimSpace(string(out)))
		}
	}

	// prepare: the prepared input is copied into the session dir, read-only,
	// and its path is exported to the task (this substrate shares the host fs)
	task := spec.Task
	if spec.InputPath != "" {
		inDir := filepath.Join(work, "input")
		dst := filepath.Join(inDir, filepath.Base(spec.InputPath))
		if b, err := os.ReadFile(spec.InputPath); err == nil {
			if err := os.MkdirAll(inDir, 0o755); err == nil {
				_ = os.Chmod(dst, 0o644)
				if err := os.WriteFile(dst, b, 0o444); err != nil {
					teardown()
					return pl, fmt.Errorf("netns input: %v", err)
				}
			}
		} else {
			teardown()
			return pl, fmt.Errorf("netns input: %v", err)
		}
		task = "export SDN_INPUT=" + shq(dst) + "; " + task
		pl.Extra["input"] = dst
	}

	run := exec.Command("sudo", "-n", "ip", "netns", "exec", ns, "sh", "-c", task)
	run.Dir = work
	run.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	logf, err := os.Create(filepath.Join(work, "task.log"))
	if err != nil {
		teardown()
		return pl, err
	}
	run.Stdout, run.Stderr = logf, logf
	if err := run.Start(); err != nil {
		logf.Close()
		teardown()
		return pl, fmt.Errorf("netns task start: %v", err)
	}
	pid := run.Process.Pid
	pl.Extra["pid"] = strconv.Itoa(pid)
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		_ = run.Wait()
		logf.Close()
	}()
	return pl, nil
}

func (n *netnsSubstrate) Observe(p Placement) (map[string]any, error) {
	ns := p.Extra["netns"]
	rules, err := sudo("ip", "netns", "exec", ns, "nft", "list", "table", "ip", "sdn_sbx")
	if err != nil {
		return nil, fmt.Errorf("netns observe: %v: %s", err, strings.TrimSpace(rules))
	}
	addrs, _ := sudo("ip", "netns", "exec", ns, "ip", "-o", "addr", "show")
	pid, _ := strconv.Atoi(p.Extra["pid"])
	alive := false
	if pid > 0 {
		alive = syscall.Kill(pid, 0) == nil
	}
	return map[string]any{"substrate": "netns", "netns": ns, "ip": p.Extra["ip"], "subnet": p.Extra["subnet"],
		"task_alive": alive, "nft": strings.TrimSpace(rules), "addr": strings.TrimSpace(addrs)}, nil
}

func (n *netnsSubstrate) Deliver(p Placement, path string) ([]byte, error) {
	// this substrate shares the host filesystem: only the session's own work
	// directory is deliverable, not an arbitrary host path (RTQ-S2)
	work := p.Extra["work"]
	clean := filepath.Clean(path)
	if work == "" || !strings.HasPrefix(clean, work+"/") {
		return nil, fmt.Errorf("netns deliver: %s is outside the session work directory", path)
	}
	return os.ReadFile(clean)
}

func (n *netnsSubstrate) Stop(p Placement) error {
	n.stopL7(p)
	ns := p.Extra["netns"]
	if pid, err := strconv.Atoi(p.Extra["pid"]); err == nil && pid > 0 {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
	if t := p.Extra["nat"]; t != "" {
		_, _ = sudo("nft", "delete", "table", "ip", t)
	}
	_, _ = sudo("ip", "netns", "del", ns)
	if v := p.Extra["veth"]; v != "" {
		_, _ = sudo("ip", "link", "del", v)
	}
	return nil
}
