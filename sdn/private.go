package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// The compute workload runs unprivileged, in its own mount namespace, with the
// kernel surfaces that could rewrite the enforcement masked. A network
// namespace is not a privilege boundary: without this the workload keeps the
// capabilities that can enumerate and modify global BPF objects, and can mount
// over the guard (the rule ginit applies in a guest: protect the enforcement
// objects before the workload exists).
const sandboxUID, sandboxGID = 65534, 65534

const guardMask = `mount --make-rprivate / 2>/dev/null; ` +
	`mkdir -p /sys/fs/bpf /sys/kernel/debug 2>/dev/null; ` +
	`mount -t tmpfs -o size=4k tmpfs /sys/fs/bpf 2>/dev/null; ` +
	`mount -t tmpfs -o size=4k tmpfs /sys/kernel/debug 2>/dev/null; ` +
	`exec setpriv --reuid 65534 --regid 65534 --clear-groups --inh-caps=-all --bounding-set=-all --no-new-privs -- "$@"`

// sandboxExec wraps a workload argv so it starts in the sandbox namespace,
// under its own mount namespace, with the guard masked and no capabilities.
func sandboxExec(ns string, argv []string) []string {
	out := []string{"netns", "exec", ns, "unshare", "-m", "sh", "-c", guardMask, "sh"}
	return append(out, argv...)
}

// Private session mode (docs/sdn-v3-plan.md §4): a compute-phase sandbox that has
// no external interface at all, with the host deny installed before the workload
// process is started.

type privateSession struct {
	Session         string   `json:"session"`
	Netns           string   `json:"netns"`
	Block           string   `json:"reserved_block"`
	Phase           string   `json:"phase"`
	Argv            []string `json:"argv"`
	PID             int      `json:"pid"`
	DenyInstalledMS int64    `json:"deny_installed_ms"`
	StartedMS       int64    `json:"started_ms"`
	DenyBeforeStart bool     `json:"deny_before_start"`
	proc            *exec.Cmd
}

type privateMgr struct {
	mu       sync.Mutex
	sessions map[string]*privateSession
	seq      int
}

func newPrivateMgr() *privateMgr {
	return &privateMgr{sessions: map[string]*privateSession{}}
}

func privNetns(session string) string {
	return "sdn-prv-" + sanitize(session)
}

// buildDeny renders the host-side deny table for every private session block:
// nothing may be forwarded or reach a host service from a private session block.
func (p *privateMgr) buildDeny() string {
	var b strings.Builder
	b.WriteString("table ip sdnpriv {\n")
	b.WriteString("  chain forward {\n    type filter hook forward priority filter - 10; policy accept;\n")
	for _, s := range p.sessions {
		b.WriteString(fmt.Sprintf("    ip saddr %s counter drop\n", s.Block))
		b.WriteString(fmt.Sprintf("    ip daddr %s counter drop\n", s.Block))
	}
	b.WriteString("  }\n  chain input {\n    type filter hook input priority filter - 10; policy accept;\n")
	for _, s := range p.sessions {
		b.WriteString(fmt.Sprintf("    ip saddr %s counter drop\n", s.Block))
	}
	b.WriteString("  }\n}\n")
	return b.String()
}

func (p *privateMgr) applyDeny() error {
	runCmd("nft", "delete", "table", "ip", "sdnpriv")
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(p.buildDeny())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft sdnpriv: %v: %s", err, string(out))
	}
	return nil
}

func (p *privateMgr) start(session string, argv []string) (*privateSession, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.sessions[session]; ok {
		return nil, fmt.Errorf("session %s already running", session)
	}
	if len(argv) == 0 {
		return nil, fmt.Errorf("argv is empty")
	}
	p.seq++
	ns := privNetns(session)
	block := fmt.Sprintf("10.240.%d.0/24", p.seq)

	// 1. namespace with loopback only: no veth, no route out
	runCmd("ip", "netns", "del", ns)
	if out, err := runCmd("ip", "netns", "add", ns); err != nil {
		return nil, fmt.Errorf("netns add: %v %s", err, out)
	}
	if out, err := runCmd("ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up"); err != nil {
		return nil, fmt.Errorf("lo up: %v %s", err, out)
	}
	ifaces, err := listNetnsIfaces(ns)
	if err != nil {
		return nil, err
	}
	if len(ifaces) != 1 || ifaces[0] != "lo" {
		runCmd("ip", "netns", "del", ns)
		return nil, fmt.Errorf("private namespace has unexpected interfaces: %v", ifaces)
	}

	// 2. host deny, installed before the workload exists
	s := &privateSession{Session: session, Netns: ns, Block: block, Phase: "compute", Argv: argv,
		DenyInstalledMS: time.Now().UnixMilli()}
	p.sessions[session] = s
	if err := p.applyDeny(); err != nil {
		delete(p.sessions, session)
		runCmd("ip", "netns", "del", ns)
		return nil, err
	}
	s.DenyInstalledMS = time.Now().UnixMilli()

	// 3. start the workload inside the namespace, from its own work directory
	sessDir := sdnStateDir + "/sessions/" + sanitize(session)
	runCmd("mkdir", "-p", sessDir+"/work", sessDir+"/snapshot")
	// session names must not be listable from inside a sandbox (RTQ-C3)
	_ = os.Chmod(sdnStateDir+"/sessions", 0o700)
	for _, d := range []string{sessDir + "/work", sessDir + "/snapshot"} {
		_ = os.Chown(d, sandboxUID, sandboxGID)
	}
	cmd := exec.Command("ip", sandboxExec(ns, argv)...)
	cmd.Dir = sessDir + "/work"
	if err := cmd.Start(); err != nil {
		delete(p.sessions, session)
		_ = p.applyDeny()
		runCmd("ip", "netns", "del", ns)
		return nil, fmt.Errorf("start workload: %v", err)
	}
	s.proc = cmd
	s.PID = cmd.Process.Pid
	s.StartedMS = time.Now().UnixMilli()
	s.DenyBeforeStart = s.DenyInstalledMS <= s.StartedMS
	go func() { _ = cmd.Wait() }()
	return s, nil
}

func (p *privateMgr) stop(session string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.sessions[session]
	if !ok {
		return fmt.Errorf("unknown session %s", session)
	}
	if s.proc != nil && s.proc.Process != nil {
		_ = s.proc.Process.Kill()
	}
	runCmd("ip", "netns", "del", s.Netns)
	delete(p.sessions, session)
	_ = p.applyDeny()
	return nil
}

func (p *privateMgr) status(session string) map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[string]any{"sessions": len(p.sessions)}
	s, ok := p.sessions[session]
	if !ok {
		out["running"] = false
		return out
	}
	ifaces, _ := listNetnsIfaces(s.Netns)
	out["running"] = true
	out["session"] = s.Session
	out["netns"] = s.Netns
	out["phase"] = s.Phase
	out["pid"] = s.PID
	out["block"] = s.Block
	out["interfaces"] = ifaces
	out["deny_before_start"] = s.DenyBeforeStart
	out["deny_installed_ms"] = s.DenyInstalledMS
	out["started_ms"] = s.StartedMS
	return out
}

func listNetnsIfaces(ns string) ([]string, error) {
	out, err := runCmd("ip", "netns", "exec", ns, "ip", "-o", "link", "show")
	if err != nil {
		return nil, fmt.Errorf("list %s: %v %s", ns, err, out)
	}
	var names []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) < 2 {
			continue
		}
		n := parts[1]
		if i := strings.Index(n, "@"); i >= 0 {
			n = n[:i]
		}
		names = append(names, strings.TrimSpace(n))
	}
	return names, nil
}

func (p *privateMgr) register(mux *http.ServeMux) {
	mux.HandleFunc("/private/start", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Session string   `json:"session"`
			Argv    []string `json:"argv"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		s, err := p.start(req.Session, req.Argv)
		if err != nil {
			jsonOut(w, map[string]any{"error": err.Error()})
			return
		}
		jsonOut(w, s)
	})
	mux.HandleFunc("/private/stop", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Session string `json:"session"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if err := p.stop(req.Session); err != nil {
			jsonOut(w, map[string]any{"error": err.Error()})
			return
		}
		jsonOut(w, map[string]any{"stopped": req.Session})
	})
	mux.HandleFunc("/private/status", func(w http.ResponseWriter, r *http.Request) {
		jsonOut(w, p.status(r.URL.Query().Get("session")))
	})
}
