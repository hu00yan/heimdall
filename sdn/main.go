package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// ---------------- shared types ----------------

type Segment struct {
	Base int `json:"base"`
	VNI  int `json:"vni"`
}

type ReachRule struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Ports []int  `json:"ports"`
}

type ServiceDef struct {
	Name       string   `json:"name"`
	Tenant     string   `json:"tenant"`
	VIP        string   `json:"vip"`
	Port       int      `json:"port"`
	Backends   []string `json:"backends"`
	TargetPort int      `json:"target_port"`
}

type EgressRule struct {
	Host  string `json:"host"`
	Ports []int  `json:"ports"`
}

type Intent struct {
	Tenants      []string                `json:"tenants"`
	Segments     map[string]Segment      `json:"segments"`
	Reachability []ReachRule             `json:"reachability"`
	Services     []ServiceDef            `json:"services"`
	Egress       map[string][]EgressRule `json:"egress"`
	Backend      string                  `json:"backend"` // nftables (default) | ebpf
}

type Identity struct {
	ID      string `json:"id"`
	Tenant  string `json:"tenant"`
	Node    string `json:"node"`
	Segment string `json:"segment"`
	IP      string `json:"ip"`
	MAC     string `json:"mac"`
	Netns   string `json:"netns"`
	Veth    string `json:"veth"`
	Peer    string `json:"peer"`
}

type EndpointSpec struct {
	ID     string `json:"id"`
	Tenant string `json:"tenant"`
	IP     string `json:"ip"`
	Netns  string `json:"netns"`
	Veth   string `json:"veth"`
	Peer   string `json:"peer"`
	Num    uint32 `json:"num"` // eBPF identity number (local to the node)
}

type EbpAllow struct {
	ID   uint32 `json:"id"`
	Dst  uint32 `json:"dst"`  // IPv4 word as the BPF program reads iphdr.daddr
	Port uint32 `json:"port"` // 0 = any
}

// packAllows serialises the allow list as 12-byte little-endian triples in base64:
// 7.3k entries at 120 local endpoints are ~88 KB on the wire instead of ~520 KB of JSON.
func packAllows(as []EbpAllow) string {
	buf := make([]byte, 0, len(as)*12)
	for _, a := range as {
		buf = binary.LittleEndian.AppendUint32(buf, a.ID)
		buf = binary.LittleEndian.AppendUint32(buf, a.Dst)
		buf = binary.LittleEndian.AppendUint32(buf, a.Port)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

func unpackAllows(s string) []EbpAllow {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw)%12 != 0 {
		return nil
	}
	out := make([]EbpAllow, 0, len(raw)/12)
	for i := 0; i < len(raw); i += 12 {
		out = append(out, EbpAllow{ID: binary.LittleEndian.Uint32(raw[i:]), Dst: binary.LittleEndian.Uint32(raw[i+4:]),
			Port: binary.LittleEndian.Uint32(raw[i+8:])})
	}
	return out
}

type ServiceCompiled struct {
	Name       string `json:"name"`
	VIP        string `json:"vip"`
	Port       int    `json:"port"`
	BackendIP  string `json:"backend_ip"`
	TargetPort int    `json:"target_port"`
}

type NodeState struct {
	Version       int64                   `json:"version"`
	Node          string                  `json:"node"`
	BridgeCIDR    string                  `json:"bridge_cidr"`
	BridgeIP      string                  `json:"bridge_ip"`
	Endpoints     []EndpointSpec          `json:"endpoints"`
	LocalSubnets  map[string]string       `json:"local_subnets"`  // tenant -> local /24
	TenantSubnets map[string][]string     `json:"tenant_subnets"` // tenant -> all /24s
	AllSubnets    []string                `json:"all_subnets"`
	AclAccept     []string                `json:"acl_accept"` // nft rule fragments for fwd chain
	Services      []ServiceCompiled       `json:"services"`
	Egress        map[string][]EgressRule `json:"egress"`       // tenant -> rules
	EndpointIPs   map[string]string       `json:"endpoint_ips"` // ip -> tenant
	Backend       string                  `json:"backend"`
	GwIP          string                  `json:"gw_ip"`
	EbpAllows     []EbpAllow              `json:"-"`
	EbpBlob       string                  `json:"ebp_blob,omitempty"`
	EbpEgress     map[uint32]uint32       `json:"ebp_egress"` // identity num -> egress mask (bit0 :80, bit1 :443)
}

type NodeInfo struct {
	Name   string `json:"name"`
	Addr   string `json:"addr"`
	Base   string `json:"base"`   // 10.210
	Bridge string `json:"bridge"` // 10.210.0.1/16
}

type PersistState struct {
	Version    int64                `json:"version"`
	Intent     Intent               `json:"intent"`
	Identities map[string]*Identity `json:"identities"`
	Alloc      map[string]int       `json:"alloc"` // tenant/node -> next host octet
}

type NodeStatus struct {
	Node         string `json:"node"`
	Version      int64  `json:"version"`
	AppliedAtMS  int64  `json:"applied_at_ms"`
	Endpoints    int    `json:"endpoints"`
	RuleLines    int    `json:"rule_lines"`
	EgressdOK    bool   `json:"egressd_ok"`
	LastApplyMS  int64  `json:"last_apply_ms"`
	LeaseUntilMS int64  `json:"lease_until_ms"`
	ConfirmedMS  int64  `json:"confirmed_ms"`
}

// ---------------- helpers ----------------

var (
	authToken         = os.Getenv("SDN_AUTH_TOKEN")           // full access: controller, agents, ops
	authTokenPrev     = os.Getenv("SDN_AUTH_TOKEN_PREV")      // previous admin token, rotation grace
	authReadToken     = os.Getenv("SDN_AUTH_READ_TOKEN")      // read-only: GET on the observability paths
	authReadTokenPrev = os.Getenv("SDN_AUTH_READ_TOKEN_PREV") // previous read token
	tenantTokens      = os.Getenv("SDN_TENANT_TOKENS")        // "acme=tok1,beta=tok2"
	tenantTokensPrev  = os.Getenv("SDN_TENANT_TOKENS_PREV")   // previous tenant tokens
)

type principal struct {
	role   string // admin | read | tenant
	tenant string
}

type principalKey struct{}

func principalOf(r *http.Request) principal {
	if p, ok := r.Context().Value(principalKey{}).(principal); ok {
		return p
	}
	return principal{role: "admin"} // open development mode
}

// readPaths are the GET endpoints a read-only token may call.
var readPaths = map[string]bool{
	"/status": true, "/stats": true, "/identities": true, "/grants": true,
	"/audit": true, "/audit/export": true, "/private/status": true,
}

// tenantPaths are the endpoints a per-tenant token may call; the broker scopes
// the data to the token's own tenant.
var tenantPaths = map[string]bool{"/grants": true, "/grants/revoke": true, "/prepare": true, "/deliver": true}

func parseTenantTokens(spec string) map[string]string {
	out := map[string]string{}
	for _, pair := range strings.Split(spec, ",") {
		pair = strings.TrimSpace(pair)
		i := strings.LastIndex(pair, "=")
		if i <= 0 || i == len(pair)-1 {
			continue
		}
		out[strings.TrimSpace(pair[i+1:])] = strings.TrimSpace(pair[:i])
	}
	return out
}

// tokenTable maps every accepted bearer token to its principal. A *_PREV value is
// accepted alongside the current one so a token can be rotated without downtime:
// set the new token, keep the old in *_PREV for the grace period, then drop it.
func tokenTable() map[string]principal {
	m := map[string]principal{}
	add := func(tok, role, tenant string) {
		if tok != "" {
			m[tok] = principal{role: role, tenant: tenant}
		}
	}
	add(authToken, "admin", "")
	add(authTokenPrev, "admin", "")
	add(authReadToken, "read", "")
	add(authReadTokenPrev, "read", "")
	for _, spec := range []string{tenantTokens, tenantTokensPrev} {
		for tok, tenant := range parseTenantTokens(spec) {
			add(tok, "tenant", tenant)
		}
	}
	return m
}

// requireAuth: /health is open; with no token configured the API is open (development);
// otherwise the admin token may call everything, the read token only GETs the
// observability paths, and a tenant token only the broker paths (scoped to its tenant).
// Request bodies are capped at 8 MiB.
func requireAuth(mux *http.ServeMux) http.Handler {
	table := tokenTable()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			mux.ServeHTTP(w, r)
			return
		}
		if len(table) == 0 {
			mux.ServeHTTP(w, r)
			return
		}
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		var p principal
		found := false
		for tok, pr := range table {
			if subtle.ConstantTimeCompare([]byte(got), []byte(tok)) == 1 {
				p, found = pr, true
				break
			}
		}
		if !found {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch p.role {
		case "read":
			if !(r.Method == "GET" && readPaths[r.URL.Path]) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		case "tenant":
			if !tenantPaths[r.URL.Path] {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}
		if r.Body != nil && r.Method != "GET" && r.Method != "HEAD" {
			r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
		}
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
	})
}

// nodeScheme/nodeClient are what the controller uses to reach a worker agent.
func nodeScheme() string {
	if os.Getenv("SDN_TLS_CERT") != "" {
		return "https"
	}
	return "http"
}

func nodeClient() *http.Client {
	tr := &http.Transport{}
	if ca := os.Getenv("SDN_TLS_CA"); ca != "" {
		if pem, err := os.ReadFile(ca); err == nil {
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(pem)
			tr.TLSClientConfig = &tls.Config{RootCAs: pool}
		}
	}
	return &http.Client{Timeout: 20 * time.Second, Transport: tr}
}

func serveHTTP(listen string, mux *http.ServeMux) error {
	srv := &http.Server{Addr: listen, Handler: requireAuth(mux), ReadHeaderTimeout: 5 * time.Second}
	cert, key := os.Getenv("SDN_TLS_CERT"), os.Getenv("SDN_TLS_KEY")
	if cert != "" && key != "" {
		return srv.ListenAndServeTLS(cert, key)
	}
	return srv.ListenAndServe()
}

func runCmd(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func runShell(script string) (string, error) {
	cmd := exec.Command("bash", "-c", script)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

func jsonOut(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func httpPostJSON(url string, v any, timeout time.Duration) ([]byte, error) {
	b, _ := json.Marshal(v)
	c := &http.Client{Timeout: timeout}
	resp, err := c.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return out, fmt.Errorf("status %d: %s", resp.StatusCode, string(out))
	}
	return out, nil
}

func sanitize(id string) string {
	s := strings.ToLower(id)
	s = strings.NewReplacer(":", "-", "/", "-", "_", "-", ".", "-").Replace(s)
	return "sdn-" + s
}

// ---------------- agent ----------------

type Agent struct {
	mu         sync.Mutex
	node       string
	repo       string
	version    int64
	appliedAt  time.Time
	lastApply  time.Duration
	ruleLines  int
	endpoints  map[string]EndpointSpec // id -> spec
	netnsIface map[string]string
	peerSeq    int
	newVersion bool
	vipRoutes  map[string]bool
	ebp        *ebpfBackend
	bpfObj     string
	leaseUntil int64
}

func (a *Agent) ensureBridge(ns NodeState) {
	runCmd("ip", "link", "add", "br-sdn", "type", "bridge")
	runCmd("ip", "link", "set", "br-sdn", "up")
	runCmd("ip", "addr", "replace", ns.BridgeCIDR, "dev", "br-sdn")
	// iptables FORWARD accepts (k3s set policy DROP)
	for _, r := range [][]string{
		{"-I", "FORWARD", "1", "-i", "br-sdn", "-j", "ACCEPT"},
		{"-I", "FORWARD", "1", "-o", "br-sdn", "-j", "ACCEPT"},
		{"-I", "FORWARD", "1", "-i", "wg0", "-j", "ACCEPT"},
		{"-I", "FORWARD", "1", "-o", "wg0", "-j", "ACCEPT"},
	} {
		check := append([]string{"-C"}, r[2:]...)
		if _, err := runCmd("iptables", check...); err != nil {
			runCmd("iptables", r...)
		}
	}
	sysctlForward()
}

func sysctlForward() {
	os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0644)
}

func (a *Agent) ensureEgressd() error {
	cfg := `{
  "proxy_listen": "0.0.0.0:15000",
  "dns_listen": "0.0.0.0:5353",
  "api_listen": "127.0.0.1:8080",
  "dns_allowlist_only": false,
  "bind_ttl": 120,
  "zone": {
    "allowed.lab.test": {"ttl": 60, "a": ["198.51.100.10"]},
    "shared.lab.test":  {"ttl": 60, "a": ["198.51.100.20"]},
    "evil.lab.test":    {"ttl": 60, "a": ["198.51.100.11"]}
  },
  "policy": {"default": [], "sandboxes": {}}
}`
	os.MkdirAll("/etc/egressd", 0755)
	os.WriteFile("/etc/egressd/sdn.json", []byte(cfg), 0644)
	// restart if not ours
	if _, err := os.Stat("/proc/self/stat"); err == nil {
		runCmd("pkill", "-x", "egressd")
		time.Sleep(100 * time.Millisecond)
	}
	bin := filepath.Join(a.repo, "egressd")
	cmd := exec.Command(bin, "--config", "/etc/egressd/sdn.json")
	cmd.Dir = a.repo
	logf, _ := os.OpenFile("/var/log/sdn-egressd.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	cmd.Stdout = logf
	cmd.Stderr = logf
	cmd.SysProcAttr = &sysProcAttrDetach
	if err := cmd.Start(); err != nil {
		return err
	}
	for i := 0; i < 40; i++ {
		resp, err := http.Get("http://127.0.0.1:8080/status")
		if err == nil {
			resp.Body.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("egressd did not start")
}

func (a *Agent) createEndpoint(ep EndpointSpec, gw string) error {
	// clean stale
	runCmd("ip", "netns", "del", ep.Netns)
	runCmd("ip", "link", "del", ep.Veth)
	runCmd("ip", "netns", "add", ep.Netns)
	out, err := runCmd("ip", "link", "add", ep.Veth, "type", "veth", "peer", "name", ep.Peer)
	if err != nil {
		return fmt.Errorf("veth: %v %s", err, out)
	}
	runCmd("ip", "link", "set", ep.Peer, "netns", ep.Netns)
	runCmd("ip", "link", "set", ep.Veth, "master", "br-sdn", "up")
	runShell(fmt.Sprintf("ip netns exec %s ip link set lo up; ip netns exec %s ip link set %s up; ip netns exec %s ip addr replace %s/16 dev %s; ip netns exec %s ip route replace default via %s; mkdir -p /etc/netns/%s; echo nameserver %s > /etc/netns/%s/resolv.conf",
		ep.Netns, ep.Netns, ep.Peer, ep.Netns, ep.IP, ep.Peer, ep.Netns, gw, ep.Netns, gw, ep.Netns))
	return nil
}

func (a *Agent) deleteEndpoint(ep EndpointSpec) {
	runCmd("ip", "netns", "del", ep.Netns)
	runCmd("ip", "link", "del", ep.Veth)
}

func (a *Agent) buildNft(ns NodeState) string {
	var b strings.Builder
	b.WriteString("table ip sdn {\n")
	b.WriteString("  chain preroute {\n    type nat hook prerouting priority dstnat; policy accept;\n")
	for _, s := range ns.Services {
		b.WriteString(fmt.Sprintf("    iifname \"br-sdn\" ip daddr %s tcp dport %d dnat to %s:%d\n", s.VIP, s.Port, s.BackendIP, s.TargetPort))
	}
	// east-west traffic must not be swallowed by the egress SNI/DNS proxy: only
	// destinations outside the overlay CIDRs are redirected.
	intra := map[string]bool{}
	for _, sub := range ns.AllSubnets {
		parts := strings.Split(sub, ".")
		if len(parts) == 4 {
			intra[parts[0]+"."+parts[1]+".0.0/16"] = true
		}
	}
	notIntra := ""
	if len(intra) > 0 {
		var ls []string
		for c := range intra {
			ls = append(ls, c)
		}
		sort.Strings(ls)
		notIntra = fmt.Sprintf(" ip daddr != { %s }", strings.Join(ls, ", "))
	}
	for tenant, subnet := range ns.LocalSubnets {
		_ = tenant
		b.WriteString(fmt.Sprintf("    iifname \"br-sdn\" ip saddr %s meta l4proto udp udp dport 53 redirect to :5353\n", subnet))
		b.WriteString(fmt.Sprintf("    iifname \"br-sdn\" ip saddr %s meta l4proto tcp tcp dport 53 redirect to :5353\n", subnet))
		// every TCP flow outside the overlay goes to egressd: 80/443 are
		// inspected (Host / SNI + DNS binding), any other port is decided at L4
		// against the DNS binding and the allowlisted port, with a recorded
		// reason either way
		b.WriteString(fmt.Sprintf("    iifname \"br-sdn\" ip saddr %s%s meta l4proto tcp redirect to :15000\n", subnet, notIntra))
	}
	if ns.Backend != "ebpf" {
		b.WriteString("  }\n  chain fwdfilter {\n    type filter hook forward priority filter; policy accept;\n")
		b.WriteString("    ct state { established, related } counter accept\n")
		for _, line := range ns.AclAccept {
			b.WriteString("    " + line + "\n")
		}
		if len(ns.AllSubnets) > 0 {
			b.WriteString(fmt.Sprintf("    ip saddr { %s } counter drop\n", strings.Join(ns.AllSubnets, ", ")))
		}
	}
	b.WriteString("  }\n}\n")
	return b.String()
}

func (a *Agent) apply(ns NodeState) (NodeStatus, error) {
	start := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ensureBridge(ns)
	gw := strings.Split(ns.BridgeCIDR, "/")[0]
	// endpoints reconcile
	want := map[string]EndpointSpec{}
	for _, ep := range ns.Endpoints {
		want[ep.ID] = ep
	}
	for id, ep := range a.endpoints {
		if _, ok := want[id]; !ok {
			a.deleteEndpoint(ep)
			delete(a.endpoints, id)
		}
	}
	for id, ep := range want {
		if old, ok := a.endpoints[id]; ok && old.IP == ep.IP && old.Netns == ep.Netns {
			continue
		}
		if err := a.createEndpoint(ep, gw); err != nil {
			return NodeStatus{Node: a.node}, err
		}
		a.endpoints[id] = ep
	}
	// service VIPs live off-subnet from endpoints, so route them (and any tenant prefix)
	// straight at the node gateway where the preroute DNAT rule can see them.
	wantVIP := map[string]bool{}
	for _, svc := range ns.Services {
		wantVIP[svc.VIP] = true
	}
	if a.vipRoutes == nil {
		a.vipRoutes = map[string]bool{}
	}
	for id, ep := range a.endpoints {
		for vip := range wantVIP {
			key := id + "|" + vip
			if !a.vipRoutes[key] {
				runShell(fmt.Sprintf("ip netns exec %s ip route replace %s/32 via %s", ep.Netns, vip, gw))
				a.vipRoutes[key] = true
			}
		}
		for key := range a.vipRoutes {
			parts := strings.SplitN(key, "|", 2)
			if parts[0] == id && !wantVIP[parts[1]] {
				runShell(fmt.Sprintf("ip netns exec %s ip route del %s/32", ep.Netns, parts[1]))
				delete(a.vipRoutes, key)
			}
		}
	}
	if ns.Backend == "ebpf" && len(ns.EbpAllows) == 0 && ns.EbpBlob != "" {
		ns.EbpAllows = unpackAllows(ns.EbpBlob)
	}
	if ns.Backend == "ebpf" {
		if a.ebp == nil {
			b, err := newEbpfBackend(a.bpfObj)
			if err != nil {
				return NodeStatus{Node: a.node}, fmt.Errorf("ebpf load: %v", err)
			}
			a.ebp = b
		}
		if err := a.ebp.reconcile(ns); err != nil {
			return NodeStatus{Node: a.node}, fmt.Errorf("ebpf reconcile: %v", err)
		}
	} else if a.ebp != nil {
		a.ebp.close()
		a.ebp = nil
	}
	// nft
	nft := a.buildNft(ns)
	runCmd("nft", "delete", "table", "ip", "sdn")
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(nft)
	if out, err := cmd.CombinedOutput(); err != nil {
		return NodeStatus{Node: a.node}, fmt.Errorf("nft apply: %v: %s", err, string(out))
	}
	a.ruleLines = len(strings.Split(strings.TrimSpace(nft), "\n"))
	// egress policy -> local egressd
	policy := map[string]any{"default": []EgressRule{}, "sandboxes": map[string][]EgressRule{}}
	sb := policy["sandboxes"].(map[string][]EgressRule)
	for ip, tenant := range ns.EndpointIPs {
		rules := ns.Egress[tenant]
		if rules == nil {
			rules = []EgressRule{}
		}
		sb[ip] = rules
	}
	if _, err := httpPostJSON("http://127.0.0.1:8080/policy", policy, 3*time.Second); err != nil {
		log.Printf("egressd policy push failed: %v", err)
	}
	a.version = ns.Version
	a.leaseUntil = time.Now().Add(60 * time.Second).UnixMilli()
	a.appliedAt = time.Now()
	a.lastApply = time.Since(start)
	return a.statusLocked(), nil
}

func (a *Agent) statusLocked() NodeStatus {
	return NodeStatus{Node: a.node, Version: a.version, AppliedAtMS: a.appliedAt.UnixMilli(),
		Endpoints: len(a.endpoints), RuleLines: a.ruleLines, EgressdOK: true, LastApplyMS: a.lastApply.Milliseconds(),
		LeaseUntilMS: a.leaseUntil, ConfirmedMS: time.Now().UnixMilli()}
}

func runAgent(node, addr, listen, repo string) {
	a := &Agent{node: node, repo: repo, endpoints: map[string]EndpointSpec{}, bpfObj: filepath.Join(repo, "sdn", "sdn_tc.o"), leaseUntil: time.Now().Add(60 * time.Second).UnixMilli()}
	if err := a.ensureEgressd(); err != nil {
		log.Printf("egressd start: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/apply", func(w http.ResponseWriter, r *http.Request) {
		var ns NodeState
		if err := json.NewDecoder(r.Body).Decode(&ns); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		st, err := a.apply(ns)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		jsonOut(w, st)
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		jsonOut(w, a.statusLocked())
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	newPrivateMgr().register(mux)
	broker := newBroker()
	broker.register(mux)
	broker.registerCapabilities(mux)
	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		ebp := a.ebp
		a.mu.Unlock()
		if ebp == nil {
			jsonOut(w, map[string]any{"backend": "nftables", "counters": map[string]any{}})
			return
		}
		jsonOut(w, map[string]any{"backend": "ebpf", "counters": ebp.readStats(), "info": ebp.info()})
	})
	// test/workload hook: run a command inside one of this node's endpoint netns
	mux.HandleFunc("/nsrun", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Netns  string   `json:"netns"`
			Argv   []string `json:"argv"`
			Detach bool     `json:"detach"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		args := append([]string{"ip", "netns", "exec", req.Netns}, req.Argv...)
		cmd := exec.Command(args[0], args[1:]...)
		if req.Detach {
			if err := cmd.Start(); err != nil {
				jsonOut(w, map[string]any{"error": err.Error()})
				return
			}
			pid := cmd.Process.Pid
			go cmd.Wait()
			jsonOut(w, map[string]any{"pid": pid})
			return
		}
		out, err := cmd.CombinedOutput()
		jsonOut(w, map[string]any{"out": string(out), "err": fmt.Sprint(err)})
	})
	log.Printf("sdna node=%s addr=%s listen=%s", node, addr, listen)
	log.Fatal(serveHTTP(listen, mux))
}

// ---------------- controller ----------------

type Controller struct {
	mu            sync.Mutex
	state         *PersistState
	nodes         []NodeInfo
	statePath     string
	lastInstMS    int64
	lastCompileMS int64
	lastPayload   int64
	nodeStatus    map[string]NodeStatus
}

func (c *Controller) allocateIP(tenant, node string) string {
	seg := c.state.Intent.Segments[tenant]
	var ni NodeInfo
	for _, n := range c.nodes {
		if n.Name == node {
			ni = n
		}
	}
	// scan existing IPs to find next free
	used := map[string]bool{}
	for _, id := range c.state.Identities {
		used[id.IP] = true
	}
	prefix := fmt.Sprintf("%s.%d.", ni.Base, seg.Base)
	for h := 2; h < 250; h++ {
		ip := fmt.Sprintf("%s%d", prefix, h)
		if !used[ip] {
			return ip
		}
	}
	return ""
}

func (c *Controller) compile(node string) NodeState {
	ns := NodeState{Version: c.state.Version, Node: node, LocalSubnets: map[string]string{}, TenantSubnets: map[string][]string{}, Egress: c.state.Intent.Egress, EndpointIPs: map[string]string{}}
	var ni NodeInfo
	for _, n := range c.nodes {
		if n.Name == node {
			ni = n
		}
	}
	ns.BridgeCIDR = ni.Bridge
	ns.BridgeIP = strings.Split(ni.Bridge, "/")[0]
	// tenant subnets per node
	for _, t := range c.state.Intent.Tenants {
		seg, ok := c.state.Intent.Segments[t]
		if !ok || seg.Base < 1 || seg.Base > 254 {
			continue
		}
		for _, n := range c.nodes {
			sub := fmt.Sprintf("%s.%d.0/24", n.Base, seg.Base)
			ns.TenantSubnets[t] = append(ns.TenantSubnets[t], sub)
			ns.AllSubnets = append(ns.AllSubnets, sub)
			if n.Name == node {
				ns.LocalSubnets[t] = sub
			}
		}
	}
	// endpoints and identity IPs
	for _, id := range c.state.Identities {
		ns.EndpointIPs[id.IP] = id.Tenant
		if id.Node != node {
			continue
		}
		ns.Endpoints = append(ns.Endpoints, EndpointSpec{ID: id.ID, Tenant: id.Tenant, IP: id.IP, Netns: id.Netns, Veth: id.Veth, Peer: id.Peer})
	}
	sort.Slice(ns.Endpoints, func(i, j int) bool { return ns.Endpoints[i].ID < ns.Endpoints[j].ID })
	// ACLs: same-tenant accept, reachability rules, then default drop in agent
	for _, t := range c.state.Intent.Tenants {
		subs := ns.TenantSubnets[t]
		if len(subs) == 0 {
			continue
		}
		ns.AclAccept = append(ns.AclAccept, fmt.Sprintf("ip saddr { %s } ip daddr { %s } counter accept", strings.Join(subs, ", "), strings.Join(subs, ", ")))
	}
	for _, r := range c.state.Intent.Reachability {
		from := ns.TenantSubnets[r.From]
		to := ns.TenantSubnets[r.To]
		if len(from) == 0 || len(to) == 0 {
			continue
		}
		portStr := ""
		if len(r.Ports) > 0 {
			var ps []string
			for _, p := range r.Ports {
				if p < 1 || p > 65535 {
					continue
				}
				ps = append(ps, fmt.Sprintf("%d", p))
			}
			if len(ps) > 0 {
				portStr = " tcp dport { " + strings.Join(ps, ", ") + " }"
			}
		}
		ns.AclAccept = append(ns.AclAccept, fmt.Sprintf("ip saddr { %s } ip daddr { %s }%s counter accept", strings.Join(from, ", "), strings.Join(to, ", "), portStr))
	}
	// services: resolve first backend identity to its current location
	for _, svc := range c.state.Intent.Services {
		// VIP and ports are interpolated into an nft rule: only well-formed values pass
		if net.ParseIP(svc.VIP) == nil || svc.Port < 1 || svc.Port > 65535 {
			continue
		}
		be := ""
		for _, bid := range svc.Backends {
			if id, ok := c.state.Identities[bid]; ok && net.ParseIP(id.IP) != nil {
				be = id.IP
				break
			}
		}
		if be == "" {
			continue
		}
		tp := svc.TargetPort
		if tp == 0 {
			tp = svc.Port
		}
		if tp < 1 || tp > 65535 {
			continue
		}
		ns.Services = append(ns.Services, ServiceCompiled{Name: svc.Name, VIP: svc.VIP, Port: svc.Port, BackendIP: be, TargetPort: tp})
	}
	ns.Backend = c.state.Intent.Backend
	if ns.Backend == "" {
		ns.Backend = "nftables"
	}
	if ns.Backend == "ebpf" {
		ns.GwIP = strings.Split(ns.BridgeCIDR, "/")[0]
		ns.EbpEgress = map[uint32]uint32{}
		type allowKey struct {
			num  uint32
			ip   uint32
			port uint32
		}
		seen := map[allowKey]bool{}
		add := func(num uint32, ip string, port uint32) {
			w := ipWord(ip)
			if w == 0 {
				return
			}
			k := allowKey{num, w, port}
			if seen[k] {
				return
			}
			seen[k] = true
			ns.EbpAllows = append(ns.EbpAllows, EbpAllow{ID: num, Dst: w, Port: port})
		}
		// identity lists per tenant, built once instead of scanning the whole map per endpoint
		byTenant := map[string][]*Identity{}
		for _, id := range c.state.Identities {
			byTenant[id.Tenant] = append(byTenant[id.Tenant], id)
		}
		// attach a port's rules per (from,to) pair once
		type portPair struct {
			from, to string
			port     uint32
		}
		var fwd, rev []portPair
		for _, r := range c.state.Intent.Reachability {
			for _, p := range r.Ports {
				if p < 1 || p > 65535 {
					continue
				}
				fwd = append(fwd, portPair{r.From, r.To, uint32(p)})
				rev = append(rev, portPair{r.To, r.From, uint32(p) | 0x80000000})
			}
		}
		egMask := map[string]uint32{}
		for tenant, rules := range c.state.Intent.Egress {
			var mask uint32
			for _, rule := range rules {
				for _, p := range rule.Ports {
					switch p {
					case 80:
						mask |= 1
					case 443:
						mask |= 2
					}
				}
			}
			egMask[tenant] = mask
		}
		for i := range ns.Endpoints {
			ns.Endpoints[i].Num = uint32(i + 1)
		}
		for _, ep := range ns.Endpoints {
			for _, other := range byTenant[ep.Tenant] {
				add(ep.Num, other.IP, 0)
			}
			for _, pp := range fwd {
				if pp.from != ep.Tenant {
					continue
				}
				for _, other := range byTenant[pp.to] {
					add(ep.Num, other.IP, pp.port)
				}
			}
			add(ep.Num, ns.GwIP, 53)
			// replies: this endpoint answers on a port it is allowed to be reached on
			for _, pp := range rev {
				if pp.from != ep.Tenant {
					continue
				}
				for _, other := range byTenant[pp.to] {
					add(ep.Num, other.IP, pp.port)
				}
			}
			// service VIPs are reachable from any identity; a backend also answers
			// on its target port for identities outside its tenant
			for _, svc := range c.state.Intent.Services {
				add(ep.Num, svc.VIP, uint32(svc.Port))
				isBackend := false
				for _, b := range svc.Backends {
					if b == ep.ID {
						isBackend = true
					}
				}
				if !isBackend {
					continue
				}
				tp := svc.TargetPort
				if tp == 0 {
					tp = svc.Port
				}
				for _, other := range c.state.Identities {
					if other.Tenant == svc.Tenant {
						continue
					}
					add(ep.Num, other.IP, uint32(tp)|0x80000000)
				}
			}
			ns.EbpEgress[ep.Num] = egMask[ep.Tenant]
		}
		if len(ns.EbpAllows) > 0 {
			ns.EbpBlob = packAllows(ns.EbpAllows)
		}
	}
	return ns
}

func (c *Controller) pushAll() int64 {
	start := time.Now()
	var wg sync.WaitGroup
	var mu sync.Mutex
	var compileMS, payloadBytes int64
	statuses := map[string]NodeStatus{}
	for _, n := range c.nodes {
		wg.Add(1)
		go func(n NodeInfo) {
			defer wg.Done()
			tc := time.Now()
			ns := c.compile(n.Name)
			cm := time.Since(tc).Milliseconds()
			var st NodeStatus
			b, _ := json.Marshal(ns)
			mu.Lock()
			compileMS += cm
			payloadBytes += int64(len(b))
			mu.Unlock()
			url := fmt.Sprintf("%s://%s:8091/apply", nodeScheme(), n.Addr)
			req, _ := http.NewRequest("POST", url, bytes.NewReader(b))
			req.Header.Set("Content-Type", "application/json")
			if authToken != "" {
				req.Header.Set("Authorization", "Bearer "+authToken)
			}
			resp, err := nodeClient().Do(req)
			if err == nil {
				defer resp.Body.Close()
				json.NewDecoder(resp.Body).Decode(&st)
				if resp.StatusCode >= 300 {
					st.Version = -1
				}
			} else {
				st.Version = -1
			}
			mu.Lock()
			statuses[n.Name] = st
			mu.Unlock()
		}(n)
	}
	wg.Wait()
	ms := time.Since(start).Milliseconds()
	c.mu.Lock()
	c.lastInstMS = ms
	c.lastCompileMS = compileMS
	c.lastPayload = payloadBytes
	c.nodeStatus = statuses
	c.mu.Unlock()
	return ms
}

func (c *Controller) save() {
	b, err := json.MarshalIndent(c.state, "", " ")
	if err != nil {
		return
	}
	dir := filepath.Dir(c.statePath)
	os.MkdirAll(dir, 0755)
	// write-then-rename: a kill mid-write must leave the previous state readable
	tmp := c.statePath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return
	}
	f.Sync()
	f.Close()
	if err := os.Rename(tmp, c.statePath); err != nil {
		os.Remove(tmp)
	}
}

func (c *Controller) load() {
	if b, err := os.ReadFile(c.statePath); err == nil {
		var st PersistState
		if json.Unmarshal(b, &st) == nil && st.Identities != nil {
			c.state = &st
			if c.state.Intent.Segments == nil {
				c.state.Intent.Segments = map[string]Segment{}
			}
			if c.state.Intent.Egress == nil {
				c.state.Intent.Egress = map[string][]EgressRule{}
			}
			return
		}
	}
	c.state = &PersistState{
		Identities: map[string]*Identity{},
		Intent:     Intent{Segments: map[string]Segment{}, Egress: map[string][]EgressRule{}},
	}
}

func (c *Controller) nextPeerSeq() int {
	c.state.Alloc["peer_seq"]++
	return c.state.Alloc["peer_seq"]
}

func runController(listen, statePath, nodesFlag string) {
	c := &Controller{statePath: statePath, nodeStatus: map[string]NodeStatus{}}
	c.load()
	if c.state.Alloc == nil {
		c.state.Alloc = map[string]int{}
	}
	for _, n := range strings.Split(nodesFlag, ",") {
		parts := strings.Split(n, "=")
		if len(parts) != 3 {
			continue
		}
		c.nodes = append(c.nodes, NodeInfo{Name: parts[0], Addr: parts[1], Base: parts[2], Bridge: parts[2] + ".0.254/16"})
	}
	// reconcile on start (controller restart / stale state handling)
	c.reconcile()

	mux := http.NewServeMux()
	mux.HandleFunc("/intent", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			c.mu.Lock()
			it := c.state.Intent
			c.mu.Unlock()
			jsonOut(w, it)
			return
		}
		var it Intent
		if err := json.NewDecoder(r.Body).Decode(&it); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if it.Segments == nil {
			it.Segments = map[string]Segment{}
		}
		if it.Egress == nil {
			it.Egress = map[string][]EgressRule{}
		}
		c.mu.Lock()
		c.state.Intent = it
		c.state.Version++
		c.save()
		c.mu.Unlock()
		ms := c.pushAll()
		jsonOut(w, map[string]any{"version": c.state.Version, "install_ms": ms})
	})
	mux.HandleFunc("/identities", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			c.mu.Lock()
			defer c.mu.Unlock()
			jsonOut(w, c.state.Identities)
			return
		}
		var req struct {
			ID     string `json:"id"`
			Tenant string `json:"tenant"`
			Node   string `json:"node"`
			Defer  bool   `json:"defer"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		c.mu.Lock()
		if req.Node == "" {
			req.Node = c.nodes[0].Name
		}
		ip := c.allocateIP(req.Tenant, req.Node)
		if ip == "" {
			c.mu.Unlock()
			http.Error(w, "no ip", 500)
			return
		}
		seq := c.nextPeerSeq()
		id := &Identity{ID: req.ID, Tenant: req.Tenant, Node: req.Node, Segment: fmt.Sprintf("seg-%d", c.state.Intent.Segments[req.Tenant].Base),
			IP: ip, Netns: sanitize(req.ID), Veth: fmt.Sprintf("vs%03d", seq), Peer: fmt.Sprintf("vp%03d", seq)}
		c.state.Identities[req.ID] = id
		c.state.Version++
		ver := c.state.Version
		c.save()
		c.mu.Unlock()
		if req.Defer {
			jsonOut(w, map[string]any{"identity": id, "version": ver})
			return
		}
		ms := c.pushAll()
		jsonOut(w, map[string]any{"identity": id, "version": ver, "install_ms": ms})
	})
	mux.HandleFunc("/identity", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		c.mu.Lock()
		if r.Method == "DELETE" {
			if _, ok := c.state.Identities[id]; ok {
				delete(c.state.Identities, id)
				c.state.Version++
				ver := c.state.Version
				c.save()
				c.mu.Unlock()
				ms := c.pushAll()
				jsonOut(w, map[string]any{"deleted": id, "version": ver, "install_ms": ms})
				return
			}
			c.mu.Unlock()
			http.Error(w, "not found", 404)
			return
		}
		rec, ok := c.state.Identities[id]
		c.mu.Unlock()
		if !ok {
			http.Error(w, "not found", 404)
			return
		}
		jsonOut(w, rec)
	})
	mux.HandleFunc("/relocate", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     string `json:"id"`
			ToNode string `json:"to_node"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		c.mu.Lock()
		rec, ok := c.state.Identities[req.ID]
		if !ok {
			c.mu.Unlock()
			http.Error(w, "not found", 404)
			return
		}
		old := *rec
		newIP := c.allocateIP(rec.Tenant, req.ToNode)
		rec.Node = req.ToNode
		rec.IP = newIP
		c.state.Version++
		ver := c.state.Version
		newRec := *rec
		c.save()
		c.mu.Unlock()
		ms := c.pushAll()
		jsonOut(w, map[string]any{"old": old, "new": newRec, "version": ver, "install_ms": ms})
	})
	mux.HandleFunc("/reconcile", func(w http.ResponseWriter, r *http.Request) {
		ms := c.pushAll()
		jsonOut(w, map[string]any{"version": c.state.Version, "install_ms": ms})
	})
	mux.HandleFunc("/policy", func(w http.ResponseWriter, r *http.Request) {
		tenant := r.URL.Query().Get("tenant")
		c.mu.Lock()
		dev := c.virtaxDeviceLocked(tenant)
		c.mu.Unlock()
		jsonOut(w, map[string]any{"tenant": tenant, "device": dev})
	})
	mux.HandleFunc("/virtax/policy", func(w http.ResponseWriter, r *http.Request) {
		tenant := r.URL.Query().Get("tenant")
		c.mu.Lock()
		dev := c.virtaxDeviceLocked(tenant)
		c.mu.Unlock()
		eg, err := CompileVirtax(dev)
		out := map[string]any{"tenant": tenant, "policy": dev, "egress": eg}
		if err != nil {
			out["error"] = err.Error()
		}
		jsonOut(w, out)
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		jsonOut(w, map[string]any{"version": c.state.Version, "last_install_ms": c.lastInstMS,
			"identities": len(c.state.Identities), "nodes": c.nodeStatus,
			"last_compile_ms": c.lastCompileMS, "last_payload_bytes": c.lastPayload})
	})
	log.Printf("sdnc listen=%s nodes=%d", listen, len(c.nodes))
	log.Fatal(serveHTTP(listen, mux))
}

// virtaxDeviceLocked compiles one tenant's policy into the adapter's device shape.
// Same-tenant subnets and declared reachability become CIDR allows; an egress rule
// whose host is an IP literal becomes a CIDR allow too, a name stays domain policy
// (virtax rules match addresses only).
func (c *Controller) virtaxDeviceLocked(tenant string) PolicyDevice {
	dev := PolicyDevice{Device: "eth0"}
	subnet := func(t string) []string {
		seg, ok := c.state.Intent.Segments[t]
		if !ok {
			return nil
		}
		var out []string
		for _, n := range c.nodes {
			out = append(out, fmt.Sprintf("%s.%d.0/24", n.Base, seg.Base))
		}
		return out
	}
	for _, sub := range subnet(tenant) {
		dev.Allows = append(dev.Allows, PolicyAllow{CIDR: sub, Protocol: "any"})
	}
	for _, r := range c.state.Intent.Reachability {
		if r.From != tenant {
			continue
		}
		for _, sub := range subnet(r.To) {
			if len(r.Ports) == 0 {
				dev.Allows = append(dev.Allows, PolicyAllow{CIDR: sub, Protocol: "any"})
				continue
			}
			for _, p := range r.Ports {
				if p >= 1 && p <= 65535 {
					dev.Allows = append(dev.Allows, PolicyAllow{CIDR: sub, Protocol: "tcp", FromPort: p, ToPort: p})
				}
			}
		}
	}
	for _, e := range c.state.Intent.Egress[tenant] {
		if net.ParseIP(e.Host) == nil {
			dev.Domains = append(dev.Domains, DomainAllow{Host: e.Host, Ports: e.Ports})
			continue
		}
		if len(e.Ports) == 0 {
			dev.Allows = append(dev.Allows, PolicyAllow{CIDR: e.Host + "/32", Protocol: "any"})
			continue
		}
		for _, p := range e.Ports {
			if p >= 1 && p <= 65535 {
				dev.Allows = append(dev.Allows, PolicyAllow{CIDR: e.Host + "/32", Protocol: "tcp", FromPort: p, ToPort: p})
			}
		}
	}
	return dev
}

func (c *Controller) reconcile() {
	if len(c.nodes) > 0 {
		c.pushAll()
	}
}

func main() {
	mode := flag.String("mode", "controller", "controller|agent")
	listen := flag.String("listen", "", "listen address")
	node := flag.String("node", "", "node name (agent) or --nodes list (controller)")
	repo := flag.String("repo", "/home/boxd/egress/repo/heimdall", "egressd repo dir")
	statePath := flag.String("state", "/var/lib/sdn/state.json", "controller state file")
	flag.Parse()
	if *mode == "agent" {
		if *listen == "" {
			*listen = "0.0.0.0:8091"
		}
		runAgent(*node, "", *listen, *repo)
		return
	}
	if *mode == "sandboxd" {
		if *listen == "" {
			*listen = "0.0.0.0:8095"
		}
		runSandbox(*listen, getenv("SDN_CTRL", "http://127.0.0.1:8090"))
		return
	}
	if *listen == "" {
		*listen = "0.0.0.0:8090"
	}
	runController(*listen, *statePath, *node)
}

var _ = net.JoinHostPort
