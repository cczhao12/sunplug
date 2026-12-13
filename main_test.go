package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAddSampleIntegratesAndPrunes(t *testing.T) {
	dir := t.TempDir()
	st := newStore(filepath.Join(dir, "store.json"))
	base := time.Now().In(loc).Truncate(time.Hour).Add(-2 * time.Hour)

	st.addSample(base.Unix(), 100, 10)
	st.addSample(base.Unix()+10, 100, 10)
	if st.data.TotalWh <= 0 {
		t.Fatalf("total_wh not integrated: %v", st.data.TotalWh)
	}
	if len(st.data.Hours) != 1 {
		t.Fatalf("want 1 hour bucket, got %d", len(st.data.Hours))
	}

	oldKey := time.Now().In(loc).AddDate(0, 0, -91).Format("2006-01-02T15")
	st.mu.Lock()
	st.data.Hours[oldKey] = 5
	total := st.data.TotalWh
	st.pruneHoursLocked(time.Now())
	_, exists := st.data.Hours[oldKey]
	after := st.data.TotalWh
	st.mu.Unlock()

	if exists {
		t.Fatalf("old hour bucket %s was not pruned", oldKey)
	}
	if after != total {
		t.Fatalf("prune changed total_wh: %v -> %v", total, after)
	}
}

func TestNewStorePreservesCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	if err := os.WriteFile(path, []byte("{bad json"), 0600); err != nil {
		t.Fatal(err)
	}
	st := newStore(path)
	if st.data.TotalWh != 0 {
		t.Fatalf("corrupt store should reset total_wh, got %v", st.data.TotalWh)
	}
	if st.data.Secret == "" {
		t.Fatal("new store has no secret")
	}
	if _, err := os.Stat(path + ".bad"); err != nil {
		t.Fatalf("corrupt store was not preserved as .bad: %v", err)
	}
}

func TestMergeTokenPreservesRefreshToken(t *testing.T) {
	old := tokenData{AccessToken: "old-access", RefreshToken: "old-refresh", RefreshExpires: 123, RefreshTTL: 456}
	merged := mergeToken(old, tokenData{AccessToken: "new-access"})
	if merged.RefreshToken != old.RefreshToken {
		t.Fatalf("refresh_token lost: %q", merged.RefreshToken)
	}
	if merged.RefreshExpires != old.RefreshExpires || merged.RefreshTTL != old.RefreshTTL {
		t.Fatalf("refresh metadata lost: %+v", merged)
	}
	if merged.AccessToken != "new-access" {
		t.Fatalf("new access token not used: %q", merged.AccessToken)
	}
}

func TestMergeTokenKeepsNewRefreshToken(t *testing.T) {
	old := tokenData{RefreshToken: "old-refresh"}
	merged := mergeToken(old, tokenData{AccessToken: "new-access", RefreshToken: "new-refresh"})
	if merged.RefreshToken != "new-refresh" {
		t.Fatalf("new refresh_token not kept: %q", merged.RefreshToken)
	}
}

func TestTokenSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token.json")
	ts := newTokenStore(path)
	access := "a000000000000000000000000000000000000000000000000000000000"
	refresh := "r000000000000000000000000000000000000000000000000000000000"
	raw, _ := json.Marshal(tokenData{AccessToken: access, RefreshToken: refresh})
	if err := ts.setJSON(raw); err != nil {
		t.Fatal(err)
	}
	ts2 := newTokenStore(path)
	if ts2.data.AccessToken != access || ts2.data.RefreshToken != refresh {
		t.Fatalf("round trip mismatch: %+v", ts2.data)
	}
}
