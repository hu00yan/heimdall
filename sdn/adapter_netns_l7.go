package main

// netns substrate, domain/SNI mode: when the tenant policy carries domain
// allows, the sandbox is put behind the repository's own egress proxy (egressd):
// a per-sandbox egressd instance holds that sandbox's allowlist and answers DNS,
// the host redirects the sandbox's TCP to it, and every flow gets a recorded
// decision (Host/SNI + DNS binding for 80/443, DNS binding + allowlisted port
// for any other port). What is not redirected is dropped.

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func egressdBin() string {
	if b := os.Getenv("SDN_EGRESSD_BIN"); b != "" {
		return b
	}
	for _, p := range []string{"/home/boxd/egress/repo/heimdall/egressd", "./egressd"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "egressd"
}

func resolvUpstream() string {
	b, err := os.ReadFile("/etc/resolv.conf")
	if err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) == 2 && f[0] == "nameserver" {
				return f[1] + ":53"
			}
		}
	}
	return "1.1.1.1:53"
}

// labZone reads an optional name -> [ip] map for the sandbox DNS (a lab hook,
// the same shape egressd's own `zone` config uses).
func labZone() map[string]any {
	z := map[string]any{}
	raw := os.Getenv("SDN_SBX_ZONE")
	if raw == "" {
		return z
	}
	var m map[string][]string
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return z
	}
	for name, ips := range m {
		z[name] = map[string]any{"ttl": 60, "a": ips}
	}
	return z
}

type l7Proc struct {
	cmd     *exec.Cmd
	port    string
	dnsPort string
	apiPort string
}

// startL7 puts the sandbox behind a per-sandbox egressd and the host-side
// redirect/drop rules. It returns the extra placement data and the nft table
// name so Stop can clean it up.
func (n *netnsSubstrate) startL7(spec SandboxSpec, pl *Placement, tag string, hostEnd, subnet, ip, link, work string) (*l7Proc, error) {
	gw := pl.Extra["gw"]
	base := 20000 + int(tag[0])*97 + int(tag[1]) // per-sandbox ports, kept apart
	proxyPort := fmt.Sprintf("%d", base)
	dnsPort := fmt.Sprintf("%d", base+1)
	apiPort := fmt.Sprintf("%d", base+2)

	rules := make([]map[string]any, 0, len(spec.Policy.Domains))
	for _, d := range spec.Policy.Domains {
		rules = append(rules, map[string]any{"host": d.Host, "ports": d.Ports})
	}
	cfg := map[string]any{
		"lab_cidr":           "10.0.0.0/8",
		"proxy_listen":       gw + ":" + proxyPort,
		"dns_listen":         gw + ":" + dnsPort,
		"api_listen":         "127.0.0.1:" + apiPort,
		"upstream":           resolvUpstream(),
		"dns_allowlist_only": true,
		"bind_ttl":           60,
		"zone":               labZone(),
		"policy":             map[string]any{"default": []any{}, "sandboxes": map[string]any{ip: rules}},
	}
	cfgPath := work + "/egressd.json"
	b, _ := json.MarshalIndent(cfg, "", " ")
	if err := os.WriteFile(cfgPath, b, 0o644); err != nil {
		return nil, err
	}

	cmd := exec.Command("sudo", "-n", egressdBin(), "--config", cfgPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	logf, err := os.Create(work + "/egressd.log")
	if err != nil {
		return nil, err
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		logf.Close()
		return nil, fmt.Errorf("egressd start: %v", err)
	}
	go func() { _ = cmd.Wait(); logf.Close() }()

	// wait for its API to answer
	ready := false
	for i := 0; i < 40; i++ {
		out, err := exec.Command("sh", "-c", "curl -sf http://127.0.0.1:"+apiPort+"/status >/dev/null").CombinedOutput()
		if err == nil {
			ready = true
			break
		}
		_ = out
		time.Sleep(150 * time.Millisecond)
	}
	if !ready {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		return nil, fmt.Errorf("egressd did not become ready (see %s/egressd.log)", work)
	}

	table := "sdnsbx" + tag
	script := fmt.Sprintf(`table ip %s {
  chain preroute {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "%s" ip saddr %s udp dport 53 redirect to :%s
    iifname "%s" ip saddr %s tcp dport 53 redirect to :%s
    iifname "%s" ip saddr %s meta l4proto tcp redirect to :%s
  }
  chain post {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "%s" ip saddr %s masquerade
  }
  chain fwdfilter {
    type filter hook forward priority filter; policy accept;
    ct state established,related accept
    ip saddr %s drop
  }
}
`, table, hostEnd, ip, dnsPort, hostEnd, ip, dnsPort, hostEnd, ip, proxyPort, link, subnet, subnet)
	ap := exec.Command("sudo", "-n", "nft", "-f", "-")
	ap.Stdin = strings.NewReader(script)
	if out, err := ap.CombinedOutput(); err != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		return nil, fmt.Errorf("l7 nft apply: %v: %s", err, strings.TrimSpace(string(out)))
	}

	// the sandbox resolves through its egressd (inside the sandbox ns the
	// redirect happens in the host's preroute chain, so DNS must be addressed
	// to the gateway first: /etc/netns/<ns>/resolv.conf)
	nsName := pl.Extra["netns"]
	rc := fmt.Sprintf("nameserver %s\\noptions timeout:2 attempts:1\\n", pl.Extra["gw"])
	if out, err := sudo("sh", "-c", "mkdir -p /etc/netns/"+nsName+" && printf '"+rc+"' > /etc/netns/"+nsName+"/resolv.conf"); err != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		return nil, fmt.Errorf("netns resolv.conf: %v: %s", err, strings.TrimSpace(out))
	}

	pl.Extra["l7"] = "egressd:" + proxyPort
	pl.Extra["egressd_pid"] = strconv.Itoa(cmd.Process.Pid)
	pl.Extra["l7_table"] = table
	pl.Extra["l7_api"] = "http://127.0.0.1:" + apiPort
	pl.Extra["egressd_log"] = work + "/egressd.log"
	return &l7Proc{cmd: cmd, port: proxyPort, dnsPort: dnsPort, apiPort: apiPort}, nil
}

func (n *netnsSubstrate) stopL7(p Placement) {
	if t := p.Extra["l7_table"]; t != "" {
		_, _ = sudo("nft", "delete", "table", "ip", t)
	}
	if pid, err := strconv.Atoi(p.Extra["egressd_pid"]); err == nil && pid > 0 {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
	if ns := p.Extra["netns"]; ns != "" {
		_, _ = sudo("rm", "-rf", "/etc/netns/"+ns)
	}
}
