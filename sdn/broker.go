package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

// Trusted prepare + deliver components (docs/sdn-v3-plan.md §1, §3).
// The sandbox never fetches: prepare pulls a manifest item into the session's
// read-only input under an explicit grant. Deliver turns a session snapshot into
// an immutable artefact and hands it to a named recipient only, under a
// one-time grant, recording an audit line and counters for both.

const (
	sdnStateDir   = "/var/lib/sdn"
	prepareMaxDef = 32 << 20 // 32 MiB default max_bytes for a manifest item
)

type Grant struct {
	GrantID       string `json:"grant_id"`
	Tenant        string `json:"tenant"`
	Session       string `json:"session"`
	WorkloadGen   int    `json:"workload_generation"`
	Caller        string `json:"caller"`
	Phase         string `json:"phase"`     // prepare | deliver
	Operation     string `json:"operation"` // fetch_manifest_item | deliver_snapshot
	Resource      string `json:"resource"`
	Audience      string `json:"audience"`
	TTLSeconds    int    `json:"ttl_seconds"`
	MaxUses       int    `json:"max_uses"`
	MaxBytes      int64  `json:"max_bytes"`
	PolicyVersion int64  `json:"policy_version"`
	Used          int    `json:"used"`
	ExpiresAtMS   int64  `json:"expires_at_ms"`
	RevokedMS     int64  `json:"revoked_ms,omitempty"`
}

type AuditRecord struct {
	TS            int64  `json:"ts_ms"`
	Session       string `json:"session"`
	Kind          string `json:"kind"` // prepare | deliver | deny
	GrantID       string `json:"grant_id,omitempty"`
	Operation     string `json:"operation"`
	Resource      string `json:"resource,omitempty"`
	Recipient     string `json:"recipient,omitempty"`
	Bytes         int64  `json:"bytes"`
	Outcome       string `json:"outcome"` // ok | rejected
	Reason        string `json:"reason,omitempty"`
	Sha256        string `json:"sha256,omitempty"`
	PolicyVersion int64  `json:"policy_version"`
}

type Broker struct {
	mu       sync.Mutex
	grants   map[string]*Grant
	audit    []AuditRecord
	counters map[string]int64
	inflight map[string]context.CancelFunc
	manifest map[string]ManifestItem
	creds    map[string]int64 // short-lived credential id -> expiry (unix ms)
}

func newBroker() *Broker {
	return &Broker{grants: map[string]*Grant{}, counters: map[string]int64{}, inflight: map[string]context.CancelFunc{},
		manifest: map[string]ManifestItem{}, creds: map[string]int64{}}
}

func sha256hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// consume validates a grant and marks one use. Denials are counted and audited.
func (b *Broker) consume(grantID, session, phase, op, resource, audience string) (*Grant, error) {
	g, ok := b.grants[grantID]
	if !ok {
		return nil, fmt.Errorf("unknown grant")
	}
	now := time.Now().UnixMilli()
	switch {
	case g.RevokedMS != 0:
		return nil, fmt.Errorf("grant revoked")
	case g.ExpiresAtMS != 0 && now > g.ExpiresAtMS:
		return nil, fmt.Errorf("grant expired")
	case g.Phase != phase:
		return nil, fmt.Errorf("grant phase %s, not %s", g.Phase, phase)
	case g.Operation != op:
		return nil, fmt.Errorf("grant operation %s, not %s", g.Operation, op)
	case g.Session != "" && session != "" && g.Session != session:
		return nil, fmt.Errorf("grant is for another session")
	case g.Resource != "" && g.Resource != resource:
		return nil, fmt.Errorf("grant resource mismatch")
	case g.MaxUses > 0 && g.Used >= g.MaxUses:
		return nil, fmt.Errorf("grant already used")
	case g.Audience != "" && g.Audience != audience:
		return nil, fmt.Errorf("recipient not in grant audience")
	}
	g.Used++
	return g, nil
}

func (b *Broker) auditLocked(r AuditRecord) {
	if r.TS == 0 {
		r.TS = time.Now().UnixMilli()
	}
	b.audit = append(b.audit, r)
	if r.Outcome == "ok" {
		b.counters[r.Kind+"_ok"]++
	} else {
		b.counters[r.Kind+"_denied"]++
	}
}

// prepare fetches one manifest item into the session's read-only input dir.
func (b *Broker) prepare(session, grantID string, item struct {
	ID     string `json:"id"`
	URL    string `json:"url"`
	Sha256 string `json:"sha256"`
}) (map[string]any, error) {
	b.mu.Lock()
	g, err := b.consume(grantID, session, "prepare", "fetch_manifest_item", item.ID, "")
	if err != nil {
		b.auditLocked(AuditRecord{Session: session, Kind: "prepare", GrantID: grantID, Operation: "fetch_manifest_item",
			Resource: item.ID, Outcome: "rejected", Reason: err.Error()})
		b.mu.Unlock()
		return nil, err
	}
	limit := g.MaxBytes
	if limit <= 0 {
		limit = prepareMaxDef
	}
	ctx, cancel := context.WithCancel(context.Background())
	b.inflight[grantID] = cancel
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		delete(b.inflight, grantID)
		b.mu.Unlock()
		cancel()
	}()

	fail := func(reason string, bytes int64, sum string) (map[string]any, error) {
		b.mu.Lock()
		b.auditLocked(AuditRecord{Session: session, Kind: "prepare", GrantID: grantID, Operation: "fetch_manifest_item",
			Resource: item.ID, Bytes: bytes, Sha256: sum, Outcome: "rejected", Reason: reason})
		b.mu.Unlock()
		return nil, fmt.Errorf("%s", reason)
	}

	req, err := http.NewRequestWithContext(ctx, "GET", item.URL, nil)
	if err != nil {
		return fail("bad url: "+err.Error(), 0, "")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fail("fetch: "+err.Error(), 0, "")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fail(fmt.Sprintf("upstream status %d", resp.StatusCode), 0, "")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return fail("read: "+err.Error(), int64(len(data)), "")
	}
	if int64(len(data)) > limit {
		return fail("over max_bytes", int64(len(data)), "")
	}
	sum := sha256hex(data)
	if item.Sha256 != "" && item.Sha256 != sum {
		return fail("digest mismatch", int64(len(data)), sum)
	}
	dir := filepath.Join(sdnStateDir, "sessions", sanitize(session), "input")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	_ = os.Chmod(dir, 0o755)
	dst := filepath.Join(dir, item.ID)
	if err := os.WriteFile(dst, data, 0o444); err != nil {
		return nil, err
	}
	_ = os.Chmod(dst, 0o444)
	_ = os.Chmod(dir, 0o555) // input is read-only for the untrusted compute phase
	b.mu.Lock()
	b.auditLocked(AuditRecord{Session: session, Kind: "prepare", GrantID: grantID, Operation: "fetch_manifest_item",
		Resource: item.ID, Bytes: int64(len(data)), Sha256: sum, Outcome: "ok"})
	b.mu.Unlock()
	return map[string]any{"path": dst, "bytes": int64(len(data)), "sha256": sum}, nil
}

// deliver turns a session snapshot directory into a tar and hands it to the
// recipient named in the grant; the recipient must match the grant audience.
func (b *Broker) deliver(session, grantID, snapshotDir, recipient string) (map[string]any, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	g, err := b.consume(grantID, session, "deliver", "deliver_snapshot", session, recipient)
	if err != nil {
		b.auditLocked(AuditRecord{Session: session, Kind: "deliver", GrantID: grantID, Operation: "deliver_snapshot",
			Recipient: recipient, Outcome: "rejected", Reason: err.Error()})
		return nil, err
	}
	if recipient == "" || recipient != g.Audience {
		b.auditLocked(AuditRecord{Session: session, Kind: "deliver", GrantID: grantID, Operation: "deliver_snapshot",
			Recipient: recipient, Outcome: "rejected", Reason: "recipient not in grant audience"})
		return nil, fmt.Errorf("recipient %q is not the grant audience", recipient)
	}
	if _, err := os.Stat(snapshotDir); err != nil {
		b.auditLocked(AuditRecord{Session: session, Kind: "deliver", GrantID: grantID, Operation: "deliver_snapshot",
			Recipient: recipient, Outcome: "rejected", Reason: "snapshot missing"})
		return nil, fmt.Errorf("snapshot %s: %v", snapshotDir, err)
	}
	tmp := filepath.Join(sdnStateDir, "deliver", sanitize(session)+".tar")
	if err := os.MkdirAll(filepath.Dir(tmp), 0o755); err != nil {
		return nil, err
	}
	if out, err := exec.Command("tar", "-cf", tmp, "-C", filepath.Dir(snapshotDir), filepath.Base(snapshotDir)).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("tar: %v %s", err, string(out))
	}
	data, err := os.ReadFile(tmp)
	if err != nil {
		return nil, err
	}
	sum := sha256hex(data)
	inbox := filepath.Join(sdnStateDir, "inbox", sanitize(g.Audience))
	if err := os.MkdirAll(inbox, 0o750); err != nil {
		return nil, err
	}
	dst := filepath.Join(inbox, sanitize(session)+"-snapshot.tar")
	if err := os.WriteFile(dst, data, 0o444); err != nil {
		return nil, err
	}
	b.auditLocked(AuditRecord{Session: session, Kind: "deliver", GrantID: grantID, Operation: "deliver_snapshot",
		Resource: session, Recipient: recipient, Bytes: int64(len(data)), Sha256: sum, Outcome: "ok"})
	return map[string]any{"path": dst, "bytes": int64(len(data)), "sha256": sum, "recipient": recipient}, nil
}

func (b *Broker) register(mux *http.ServeMux) {
	mux.HandleFunc("/grants", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			b.mu.Lock()
			jsonOut(w, b.grants)
			b.mu.Unlock()
			return
		}
		var g Grant
		if err := json.NewDecoder(r.Body).Decode(&g); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if g.GrantID == "" {
			g.GrantID = fmt.Sprintf("gr-%d", time.Now().UnixNano())
		}
		if g.ExpiresAtMS == 0 && g.TTLSeconds > 0 {
			g.ExpiresAtMS = time.Now().Add(time.Duration(g.TTLSeconds) * time.Second).UnixMilli()
		}
		b.mu.Lock()
		if b.grants[g.GrantID] == nil {
			cp := g
			b.grants[g.GrantID] = &cp
		}
		jsonOut(w, g)
		b.mu.Unlock()
	})
	mux.HandleFunc("/grants/revoke", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			GrantID string `json:"grant_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		b.mu.Lock()
		if g, ok := b.grants[req.GrantID]; ok {
			g.RevokedMS = time.Now().UnixMilli()
			cancelled := false
			if cancel, ok := b.inflight[req.GrantID]; ok {
				cancel()
				cancelled = true
				b.counters["revoked_inflight_cancelled"]++
			}
			jsonOut(w, map[string]any{"revoked": req.GrantID, "at_ms": g.RevokedMS, "inflight_cancelled": cancelled})
		} else {
			jsonOut(w, map[string]any{"error": "unknown grant"})
		}
		b.mu.Unlock()
	})
	mux.HandleFunc("/prepare", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Session string `json:"session"`
			GrantID string `json:"grant_id"`
			Item    struct {
				ID     string `json:"id"`
				URL    string `json:"url"`
				Sha256 string `json:"sha256"`
			} `json:"item"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		out, err := b.prepare(req.Session, req.GrantID, req.Item)
		if err != nil {
			jsonOut(w, map[string]any{"error": err.Error()})
			return
		}
		jsonOut(w, out)
	})
	mux.HandleFunc("/deliver", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Session     string `json:"session"`
			GrantID     string `json:"grant_id"`
			SnapshotDir string `json:"snapshot_dir"`
			Recipient   string `json:"recipient"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		out, err := b.deliver(req.Session, req.GrantID, req.SnapshotDir, req.Recipient)
		if err != nil {
			jsonOut(w, map[string]any{"error": err.Error()})
			return
		}
		jsonOut(w, out)
	})
	mux.HandleFunc("/audit", func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		defer b.mu.Unlock()
		jsonOut(w, map[string]any{"counters": b.counters, "audit": b.audit})
	})
}
