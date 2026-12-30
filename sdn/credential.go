package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// Capability operations: the sandbox never holds a secret and never gets a general
// forwarder. The orchestrator asks the trusted broker for one named operation; the
// broker mints a short-lived single-resource credential, uses it outside the
// sandbox against the approved manifest item, and writes the result into the
// session's read-only input. The sandbox only ever holds a placeholder token.

type ManifestItem struct {
	ID       string `json:"id"`
	URL      string `json:"url"`
	Sha256   string `json:"sha256"`
	MaxBytes int64  `json:"max_bytes,omitempty"`
}

const credentialTTLSeconds = 5

func randToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (b *Broker) setManifest(items []ManifestItem) map[string]int {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.manifest = map[string]ManifestItem{}
	for _, it := range items {
		b.manifest[it.ID] = it
	}
	return map[string]int{"items": len(b.manifest)}
}

// fetchDependency is the only network-capable operation exposed to the
// orchestrator for the sandbox: it takes a manifest_item_id, never a URL.
func (b *Broker) fetchDependency(session, grantID, itemID, requestURL string) (map[string]any, error) {
	fail := func(reason string) (map[string]any, error) {
		b.mu.Lock()
		b.auditLocked(AuditRecord{Session: session, Kind: "capability", GrantID: grantID,
			Operation: "fetch_approved_dependency", Resource: itemID, Outcome: "rejected", Reason: reason})
		b.mu.Unlock()
		return nil, fmt.Errorf("%s", reason)
	}
	if requestURL != "" {
		return fail("general forwarder refused: only manifest_item_id is accepted")
	}
	b.mu.Lock()
	_, err := b.consume(grantID, session, "compute", "fetch_approved_dependency", itemID, "")
	if err != nil {
		b.auditLocked(AuditRecord{Session: session, Kind: "capability", GrantID: grantID,
			Operation: "fetch_approved_dependency", Resource: itemID, Outcome: "rejected", Reason: err.Error()})
		b.mu.Unlock()
		return nil, err
	}
	item, ok := b.manifest[itemID]
	if !ok {
		b.auditLocked(AuditRecord{Session: session, Kind: "capability", GrantID: grantID,
			Operation: "fetch_approved_dependency", Resource: itemID, Outcome: "rejected", Reason: "item not in approved manifest"})
		b.mu.Unlock()
		return nil, fmt.Errorf("item %q is not in the approved manifest", itemID)
	}
	cred := "sdncred-" + randToken(16)
	b.creds[cred] = time.Now().Add(credentialTTLSeconds * time.Second).UnixMilli()
	b.counters["credential_minted"]++
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	b.mu.Unlock()
	defer cancel()

	// the credential is injected here, on the broker side, and never handed back
	req, err := http.NewRequestWithContext(ctx, "GET", item.URL, nil)
	if err != nil {
		return fail("bad manifest url")
	}
	req.Header.Set("Authorization", "Bearer "+cred)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fail("fetch: " + err.Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fail(fmt.Sprintf("upstream status %d", resp.StatusCode))
	}
	limit := item.MaxBytes
	if limit <= 0 {
		limit = prepareMaxDef
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return fail("read: " + err.Error())
	}
	if int64(len(data)) > limit {
		return fail("over max_bytes")
	}
	sum := sha256hex(data)
	if item.Sha256 != "" && item.Sha256 != sum {
		return fail("digest mismatch")
	}
	dir := filepath.Join(sdnStateDir, "sessions", sanitize(session), "input")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	dst := filepath.Join(dir, itemID)
	if err := os.WriteFile(dst, data, 0o444); err != nil {
		return nil, err
	}
	_ = os.Chmod(dir, 0o555)
	placeholder := "SDN_PLACEHOLDER_" + itemID
	b.mu.Lock()
	b.auditLocked(AuditRecord{Session: session, Kind: "capability", GrantID: grantID,
		Operation: "fetch_approved_dependency", Resource: itemID, Bytes: int64(len(data)), Sha256: sum,
		Outcome: "ok", Reason: fmt.Sprintf("credential minted, ttl %ds, single use", credentialTTLSeconds)})
	b.mu.Unlock()
	return map[string]any{
		"path": dst, "bytes": int64(len(data)), "sha256": sum,
		"credential": map[string]any{"ttl_seconds": credentialTTLSeconds, "single_use": true,
			"injected_by": "broker", "never_returned_to_sandbox": true},
		"sandbox_placeholder": placeholder,
	}, nil
}

func (b *Broker) registerCapabilities(mux *http.ServeMux) {
	mux.HandleFunc("/manifest", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Items []ManifestItem `json:"items"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		jsonOut(w, b.setManifest(req.Items))
	})
	mux.HandleFunc("/capability/fetch_approved_dependency", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Session        string `json:"session"`
			GrantID        string `json:"grant_id"`
			ManifestItemID string `json:"manifest_item_id"`
			URL            string `json:"url"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		out, err := b.fetchDependency(req.Session, req.GrantID, req.ManifestItemID, req.URL)
		if err != nil {
			jsonOut(w, map[string]any{"error": err.Error()})
			return
		}
		jsonOut(w, out)
	})
	mux.HandleFunc("/capability", func(w http.ResponseWriter, r *http.Request) {
		jsonOut(w, map[string]any{
			"operations": []string{"fetch_approved_dependency"},
			"note":       "only manifest_item_id is accepted; no url, host or method parameter; never a general forwarder",
		})
	})
}
