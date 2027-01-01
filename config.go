package main

import (
	"crypto/tls"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"time"
)

type AllowRule struct {
	Host  string `json:"host"`
	Ports []int  `json:"ports"`
}

type ZoneEntry struct {
	TTL         int      `json:"ttl"`
	A           []string `json:"a"`
	RebindAfter int      `json:"rebind_after"`
	A2          []string `json:"a2"`
}

type PolicyCfg struct {
	Default   []AllowRule            `json:"default"`
	Sandboxes map[string][]AllowRule `json:"sandboxes"`
}

type Config struct {
	LabCIDR         string               `json:"lab_cidr"`
	ProxyListen     string               `json:"proxy_listen"`
	DNSListen       string               `json:"dns_listen"`
	APIListen       string               `json:"api_listen"`
	Upstream        string               `json:"upstream"`
	Zone            map[string]ZoneEntry `json:"zone"`
	ClusterZone     map[string]string    `json:"cluster_zone"`
	DNSAllowlist    bool                 `json:"dns_allowlist_only"`
	BindTTL         int                  `json:"bind_ttl"`
	Policy          PolicyCfg            `json:"policy"`
	UpstreamTimeout int                  `json:"upstream_timeout_ms"`
	SNIOnly         bool                 `json:"sni_only"`
	BlockInternal   bool                 `json:"block_internal"`
	L7Terminate     bool                 `json:"l7_terminate"`
	L7Cert          string               `json:"l7_cert"`
	L7Key           string               `json:"l7_key"`
	EnforceBindExpiry bool               `json:"enforce_binding_expiry"`
	RecheckPolicy   bool                 `json:"recheck_policy"`
}

type Binding struct {
	IP     string `json:"ip"`
	Expiry int64  `json:"expiry_ms"`
}

type Decision struct {
	TS      int64  `json:"ts_ms"`
	Sandbox string `json:"sandbox"`
	DstIP   string `json:"dst_ip"`
	DstPort int    `json:"dst_port"`
	SNI     string `json:"sni"`
	Proto   string `json:"proto"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
}

type DNSDecision struct {
	TS      int64    `json:"ts_ms"`
	Sandbox string   `json:"sandbox"`
	QName   string   `json:"qname"`
	QType   string   `json:"qtype"`
	Rcode   string   `json:"rcode"`
	Answers []string `json:"answers"`
	Verdict string   `json:"verdict"`
	Reason  string   `json:"reason"`
}

type State struct {
	cfgMu         sync.RWMutex
	cfg           *Config
	bindMu        sync.Mutex
	bindings      map[string]time.Time // key: client|host|ip
	rebindMu      sync.Mutex
	rebindFirst   map[string]time.Time // host -> first query
	dnsMu         sync.Mutex
	dnsDecisions  []DNSDecision
	decMu         sync.Mutex
	decisions     []Decision
	statsMu       sync.Mutex
	dnsCount      int64
	proxyCount    int64
	upstreamAddr  string
	startedAt     time.Time
	policyVersion int64
	l7CertMu      sync.RWMutex
	l7Cert        *tls.Certificate
}

func (s *State) reload(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return err
	}
	if c.ProxyListen == "" {
		c.ProxyListen = "0.0.0.0:15000"
	}
	if c.DNSListen == "" {
		c.DNSListen = "0.0.0.0:5353"
	}
	if c.APIListen == "" {
		c.APIListen = "127.0.0.1:8080"
	}
	if c.BindTTL <= 0 {
		c.BindTTL = 60
	}
	if c.UpstreamTimeout <= 0 {
		c.UpstreamTimeout = 4000
	}
	if c.Upstream == "" {
		c.Upstream = readResolvConf()
	}
	s.cfgMu.Lock()
	s.cfg = &c
	s.upstreamAddr = c.Upstream
	s.policyVersion++
	s.cfgMu.Unlock()
	if s.bindings == nil {
		s.bindings = map[string]time.Time{}
	}
	if s.rebindFirst == nil {
		s.rebindFirst = map[string]time.Time{}
	}
	if c.L7Terminate && c.L7Cert != "" && c.L7Key != "" {
		if cert, err := tls.LoadX509KeyPair(c.L7Cert, c.L7Key); err == nil {
			s.l7CertMu.Lock()
			s.l7Cert = &cert
			s.l7CertMu.Unlock()
		}
	}
	return nil
}

func (s *State) config() *Config {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.cfg
}

func (s *State) setPolicy(p PolicyCfg) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	s.cfg.Policy = p
	s.policyVersion++
}

func (s *State) rulesFor(client string) []AllowRule {
	c := s.config()
	if r, ok := c.Policy.Sandboxes[client]; ok {
		return append(append([]AllowRule{}, c.Policy.Default...), r...)
	}
	return c.Policy.Default
}

// ruleAllowsPort: an empty port list means every port; otherwise the port must
// be listed.
func ruleAllowsPort(r AllowRule, port int) bool {
	if len(r.Ports) == 0 {
		return true
	}
	for _, p := range r.Ports {
		if p == port {
			return true
		}
	}
	return false
}

// hostAllowedForAnyPort: the host is allowlisted AND at least one usable port is
// named (so DNS does not hand out a name no rule can ever use).
func (s *State) hostAllowedForAnyPort(client, host string) bool {
	for _, r := range s.rulesFor(client) {
		if !ruleMatchesHost(r.Host, host) {
			continue
		}
		if len(r.Ports) == 0 {
			return true
		}
		for _, p := range r.Ports {
			if p >= 1 && p <= 65535 {
				return true
			}
		}
	}
	return false
}

// hostsBoundTo returns the hostnames this client has resolved to dstIP and whose
// DNS binding is still live.
func (s *State) hostsBoundTo(client, ip string) []string {
	s.bindMu.Lock()
	defer s.bindMu.Unlock()
	now := time.Now()
	prefix := client + "|"
	var out []string
	for k, exp := range s.bindings {
		if !exp.After(now) || !strings.HasPrefix(k, prefix) {
			continue
		}
		parts := strings.Split(k, "|")
		if len(parts) == 3 && parts[2] == ip {
			out = append(out, parts[1])
		}
	}
	return out
}

// decideL4 is the decision for a flow to a port that carries no HTTP/TLS that
// could be inspected: it may only go to an address this client resolved from an
// allowlisted name, on a port that name is allowlisted for.
func (s *State) decideL4(client, dstIP string, dstPort int) (bool, string, string) {
	hosts := s.hostsBoundTo(client, dstIP)
	if len(hosts) == 0 {
		return false, "no_dns_binding", ""
	}
	for _, h := range hosts {
		if allowed, _ := s.checkPolicy(client, h, dstPort); allowed {
			return true, "dns+port_binding", h
		}
	}
	for _, h := range hosts {
		if s.hostAllowedForAnyPort(client, h) {
			return false, "port_not_allowlisted", h
		}
	}
	return false, "host_or_port_not_allowlisted", hosts[0]
}

func (s *State) checkPolicy(client, host string, port int) (bool, string) {
	if host == "" {
		return false, "no_host"
	}
	for _, r := range s.rulesFor(client) {
		if !ruleMatchesHost(r.Host, host) {
			continue
		}
		if ruleAllowsPort(r, port) {
			return true, "allowed"
		}
	}
	return false, "host_or_port_not_allowlisted"
}

func ruleMatchesHost(pattern, host string) bool {
	pattern = strings.ToLower(strings.TrimSuffix(pattern, "."))
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if pattern == "*" {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:]
		return strings.HasSuffix(host, suffix) && len(host) > len(suffix)
	}
	return pattern == host
}

func (s *State) addBinding(client, host, ip string, ttl int) {
	c := s.config()
	if ttl <= 0 {
		ttl = 1
	}
	if ttl > c.BindTTL {
		ttl = c.BindTTL
	}
	key := client + "|" + strings.ToLower(strings.TrimSuffix(host, ".")) + "|" + ip
	s.bindMu.Lock()
	s.bindings[key] = time.Now().Add(time.Duration(ttl) * time.Second)
	s.bindMu.Unlock()
}

func (s *State) bindingExpiry(client, host, ip string) (time.Time, bool) {
	key := client + "|" + strings.ToLower(strings.TrimSuffix(host, ".")) + "|" + ip
	s.bindMu.Lock()
	defer s.bindMu.Unlock()
	exp, ok := s.bindings[key]
	if !ok || !exp.After(time.Now()) {
		return time.Time{}, false
	}
	return exp, true
}

func (s *State) hasBinding(client, host, ip string) bool {
	key := client + "|" + strings.ToLower(strings.TrimSuffix(host, ".")) + "|" + ip
	s.bindMu.Lock()
	defer s.bindMu.Unlock()
	exp, ok := s.bindings[key]
	if !ok {
		return false
	}
	return exp.After(time.Now())
}

func (s *State) logDecision(d Decision) {
	s.decMu.Lock()
	s.decisions = append(s.decisions, d)
	if len(s.decisions) > 20000 {
		s.decisions = s.decisions[len(s.decisions)-10000:]
	}
	s.decMu.Unlock()
}

func (s *State) logDNSDecision(d DNSDecision) {
	s.dnsMu.Lock()
	s.dnsDecisions = append(s.dnsDecisions, d)
	if len(s.dnsDecisions) > 20000 {
		s.dnsDecisions = s.dnsDecisions[len(s.dnsDecisions)-10000:]
	}
	s.dnsMu.Unlock()
}

func readResolvConf() string {
	b, err := os.ReadFile("/etc/resolv.conf")
	if err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 && f[0] == "nameserver" {
				return f[1] + ":53"
			}
		}
	}
	return "10.46.0.1:53"
}
