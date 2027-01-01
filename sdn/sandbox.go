package main

// Sandbox control layer: one workspace-neutral API that starts a task sandbox,
// enforces the SDN-compiled egress policy on it, carries the prepare -> compute
// -> deliver boundary, and (where the substrate can snapshot) captures a point
// of a prepared sandbox so the next task is a fast clone.
//
//   GET  /substrates                                            adapters + capabilities
//   POST /sandboxes        {tenant, owner, task, substrate?, point?, input?}  -> session
//   GET  /sandboxes                                             list
//   GET  /sandboxes/<id>                                        status
//   GET  /sandboxes/<id>/observe                               substrate's live state
//   POST /sandboxes/<id>/point {name}                           -> point id (PointCapturer)
//   POST /sandboxes/<id>/deliver {path}                         -> sha256 + inbox path
//   POST /sandboxes/<id>/stop
//
// The control layer knows one policy shape (PolicyDevice) and one substrate
// contract (substrate.go). virtax and the local netns dataplane are adapters.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type Sandbox struct {
	ID         string            `json:"session"`
	Tenant     string            `json:"tenant"`
	Owner      string            `json:"owner"`
	Substrate  string            `json:"substrate"`
	Task       string            `json:"task"`
	Phase      string            `json:"phase"` // starting | running | delivered | stopped | error
	Machine    string            `json:"machine"` // the substrate's own placement ref
	Network    string            `json:"network,omitempty"`
	Placement  Placement         `json:"placement"`
	Point      string            `json:"point,omitempty"`
	Rules      []string          `json:"rules"`
	Applied    AppliedPolicy     `json:"-"`
	Domains    []DomainAllow     `json:"domains,omitempty"`
	PolicyNote string            `json:"policy_note,omitempty"`
	RulesNative any              `json:"-"`
	CreatedMS  int64             `json:"created_ms"`
	StartedMS  int64             `json:"started_ms"`
	StartMS    int64             `json:"start_ms"`
	Delivered  string            `json:"delivered_sha256,omitempty"`
	DeliverTo  string            `json:"delivered_to,omitempty"`
	Error      string            `json:"error,omitempty"`
	InputSize  int64             `json:"input_bytes,omitempty"`
	RuleCount  int               `json:"rule_count"`
	FromPoint  bool              `json:"from_point"`
	CaptureMS  int64             `json:"point_capture_ms,omitempty"`
}

type SandboxService struct {
	mu         sync.Mutex
	boxes      map[string]*Sandbox
	seq        int
	ctrlURL    string
	stateDir   string
	substrates *substrateRegistry
}

// tenantPolicy asks the SDN controller for the neutral device policy of a tenant.
func (s *SandboxService) tenantPolicy(tenant string) (PolicyDevice, error) {
	resp, err := http.Get(fmt.Sprintf("%s/policy?tenant=%s", s.ctrlURL, tenant))
	if err != nil {
		return PolicyDevice{}, fmt.Errorf("controller: %v", err)
	}
	defer resp.Body.Close()
	var out struct {
		Device PolicyDevice `json:"device"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return PolicyDevice{}, err
	}
	return out.Device, nil
}

func (s *SandboxService) start(tenant, owner, task, point, inputPath, substrateName string) (*Sandbox, error) {
	s.mu.Lock()
	s.seq++
	id := fmt.Sprintf("sbx-%d", s.seq)
	sb := &Sandbox{ID: id, Tenant: tenant, Owner: owner, Task: task, Substrate: substrateName,
		Phase: "starting", CreatedMS: time.Now().UnixMilli(), FromPoint: point != "", Point: point}
	s.boxes[id] = sb
	s.mu.Unlock()

	fail := func(err error) (*Sandbox, error) {
		s.mu.Lock()
		sb.Phase, sb.Error = "error", err.Error()
		s.mu.Unlock()
		return sb, err
	}
	sub, err := s.substrates.get(substrateName)
	if err != nil {
		return fail(err)
	}
	policy, err := s.tenantPolicy(tenant)
	if err != nil {
		return fail(err)
	}
	sb.Domains = policy.Domains

	pol, err := sub.Apply(policy)
	if err != nil {
		return fail(err)
	}
	sb.Applied, sb.Rules, sb.RuleCount = pol, pol.Rules, len(pol.Rules)
	if len(policy.Domains) > 0 {
		if de, ok := sub.(interface{ EnforcesDomains() bool }); ok && de.EnforcesDomains() {
			sb.PolicyNote = "domain/SNI allows are enforced by this substrate: a per-sandbox egressd answers DNS and decides Host/SNI + DNS binding, and the L4 port rule"
		} else {
			sb.PolicyNote = "domain/SNI allows are carried but NOT enforced by this substrate's rule engine (L3/L4 only); enforce them at the egress hop"
		}
	}

	spec := SandboxSpec{Session: id, Tenant: tenant, Owner: owner, Task: task, Point: point, InputPath: inputPath, Policy: policy}
	t0 := time.Now()
	pl, err := sub.Start(spec, pol)
	if err != nil {
		return fail(err)
	}
	sb.StartMS = time.Since(t0).Milliseconds()
	s.mu.Lock()
	sb.Placement, sb.Machine, sb.Network = pl, pl.Ref, pl.Extra["network"]
	if inputPath != "" {
		if fi, err := os.Stat(inputPath); err == nil {
			sb.InputSize = fi.Size()
		}
	}
	sb.StartedMS = time.Now().UnixMilli()
	sb.Phase = "running"
	s.mu.Unlock()
	return sb, nil
}

func (s *SandboxService) deliver(id, path string) (map[string]any, error) {
	s.mu.Lock()
	sb, ok := s.boxes[id]
	s.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("unknown session %s", id)
	}
	sub, err := s.substrates.get(sb.Substrate)
	if err != nil {
		return nil, err
	}
	out, err := sub.Deliver(sb.Placement, path)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(out)
	hexsum := hex.EncodeToString(sum[:])
	inbox := filepath.Join(s.stateDir, "inbox", sanitize(sb.Owner))
	if err := os.MkdirAll(inbox, 0o750); err != nil {
		return nil, err
	}
	dst := filepath.Join(inbox, id+"-"+sanitize(filepath.Base(path)))
	_ = os.Remove(dst)
	if err := os.WriteFile(dst, out, 0o444); err != nil {
		return nil, err
	}
	s.mu.Lock()
	sb.Delivered, sb.DeliverTo, sb.Phase = hexsum, sb.Owner, "delivered"
	s.mu.Unlock()
	return map[string]any{"session": id, "owner": sb.Owner, "substrate": sb.Substrate, "bytes": len(out),
		"sha256": hexsum, "path": dst}, nil
}

func (s *SandboxService) observe(id string) (map[string]any, error) {
	s.mu.Lock()
	sb, ok := s.boxes[id]
	s.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("unknown session %s", id)
	}
	sub, err := s.substrates.get(sb.Substrate)
	if err != nil {
		return nil, err
	}
	return sub.Observe(sb.Placement)
}

func (s *SandboxService) stop(id string) error {
	s.mu.Lock()
	sb, ok := s.boxes[id]
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("unknown session %s", id)
	}
	if sub, err := s.substrates.get(sb.Substrate); err == nil {
		_ = sub.Stop(sb.Placement)
	}
	s.mu.Lock()
	sb.Phase = "stopped"
	s.mu.Unlock()
	return nil
}

func (s *SandboxService) capture(id string) (map[string]any, error) {
	s.mu.Lock()
	sb, ok := s.boxes[id]
	s.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("unknown session %s", id)
	}
	sub, err := s.substrates.get(sb.Substrate)
	if err != nil {
		return nil, err
	}
	pc, ok := sub.(PointCapturer)
	if !ok {
		return nil, fmt.Errorf("substrate %s cannot capture points (capability not implemented)", sb.Substrate)
	}
	t0 := time.Now()
	point, err := pc.Capture(sb.Placement, id+"-point")
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	sb.Point = point
	sb.CaptureMS = time.Since(t0).Milliseconds()
	s.mu.Unlock()
	return map[string]any{"session": id, "point": point, "capture_ms": sb.CaptureMS}, nil
}

func (s *SandboxService) register(mux *http.ServeMux) {
	mux.HandleFunc("/substrates", func(w http.ResponseWriter, r *http.Request) {
		jsonOut(w, s.substrates.describe())
	})
	mux.HandleFunc("/sandboxes", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			s.mu.Lock()
			defer s.mu.Unlock()
			jsonOut(w, s.boxes)
			return
		}
		var req struct {
			Tenant    string `json:"tenant"`
			Owner     string `json:"owner"`
			Task      string `json:"task"`
			Substrate string `json:"substrate"`
			Point     string `json:"point"`
			Input     string `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if req.Tenant == "" || req.Owner == "" || (req.Task == "" && req.Point == "") {
			http.Error(w, "tenant, owner and task (or a point) are required", 400)
			return
		}
		if req.Substrate == "" {
			req.Substrate = getenv("SDN_SUBSTRATE", "virtax")
		}
		if req.Point != "" && req.Substrate != "virtax" {
			jsonOut(w, map[string]any{"error": fmt.Sprintf("substrate %s cannot clone from a point", req.Substrate)})
			return
		}
		sb, err := s.start(req.Tenant, req.Owner, req.Task, req.Point, req.Input, req.Substrate)
		if err != nil {
			jsonOut(w, map[string]any{"session": sb.ID, "substrate": sb.Substrate, "error": err.Error()})
			return
		}
		jsonOut(w, sb)
	})
	mux.HandleFunc("/sandboxes/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/sandboxes/")
		parts := strings.SplitN(rest, "/", 2)
		id := parts[0]
		if len(parts) == 1 {
			s.mu.Lock()
			sb, ok := s.boxes[id]
			s.mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			jsonOut(w, sb)
			return
		}
		var req struct {
			Path string `json:"path"`
			Name string `json:"name"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch parts[1] {
		case "deliver":
			out, err := s.deliver(id, req.Path)
			if err != nil {
				jsonOut(w, map[string]any{"error": err.Error()})
				return
			}
			jsonOut(w, out)
		case "observe":
			out, err := s.observe(id)
			if err != nil {
				jsonOut(w, map[string]any{"error": err.Error()})
				return
			}
			jsonOut(w, out)
		case "point":
			out, err := s.capture(id)
			if err != nil {
				jsonOut(w, map[string]any{"error": err.Error()})
				return
			}
			jsonOut(w, out)
		case "stop":
			if err := s.stop(id); err != nil {
				jsonOut(w, map[string]any{"error": err.Error()})
				return
			}
			jsonOut(w, map[string]any{"stopped": id})
		default:
			http.NotFound(w, r)
		}
	})
}

func runSandbox(listen, ctrlURL string) {
	if authToken == "" && os.Getenv("SDN_SBX_OPEN") != "1" {
		log.Fatal("sandboxd: SDN_AUTH_TOKEN is required (bearer token for every /sandboxes call); set SDN_SBX_OPEN=1 to run unauthenticated on loopback")
	}
	stateDir := getenv("SDN_SBX_STATE", filepath.Join(homeDir(), ".sdn-sandbox"))
	reg := newSubstrateRegistry()
	reg.add(&virtaxSubstrate{vmSSH: getenv("SDN_VM_SSH", "boxd@127.0.0.1"), vmPort: getenv("SDN_VM_PORT", "2222"),
		bootDisk: getenv("SDN_VX_BOOT_DISK", "dsk_ec9283fc33833fcd11a2")})
	reg.add(&netnsSubstrate{stateDir: stateDir})
	s := &SandboxService{boxes: map[string]*Sandbox{}, ctrlURL: ctrlURL, stateDir: stateDir, substrates: reg}
	mux := http.NewServeMux()
	s.register(mux)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	log.Printf("sbxd listen=%s controller=%s substrates=%v", listen, ctrlURL, reg.order)
	log.Fatal(serveHTTP(listen, mux))
}

func homeDir() string {
	if h := os.Getenv("HOME"); h != "" {
		return h
	}
	return "/tmp"
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
