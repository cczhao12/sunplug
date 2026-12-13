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

func TestCountdownRemainFollowsClockAndNeverGoesBack(t *testing.T) {
	p := &poller{}
	p.armCountdown(countdownData{Count: 60, Total: 60, Action: 1, HasRemain: true}, true)
	first := p.getCountdown()
	if first.Count > 60 || first.Count < 58 {
		t.Fatalf("first sample should stay near 60, got %d", first.Count)
	}
	time.Sleep(1100 * time.Millisecond)
	// 云端补来一个“回到满值”的旧样本：不能把剩余量顶回去
	p.setCountdown(countdownData{Count: 60, Total: 60, Action: 1, HasRemain: true})
	got := p.getCountdown()
	if got.Count > first.Count {
		t.Fatalf("countdown went backwards: %d -> %d", first.Count, got.Count)
	}
	if got.SampledAt == 0 {
		t.Fatal("sampled_at not refreshed")
	}
}

func TestCountdownWithoutRemainKeepsLocalEstimate(t *testing.T) {
	p := &poller{}
	p.armCountdown(countdownData{Count: 30, Total: 30, Action: 0, HasRemain: true}, true)
	time.Sleep(1100 * time.Millisecond)
	p.setCountdown(countdownData{Count: 0, Total: 30, Action: 0, HasRemain: false})
	got := p.getCountdown()
	if got.Count <= 0 || got.Count > 30 {
		t.Fatalf("missing remain should keep the local estimate, got %d", got.Count)
	}
}

func TestCountdownDeadlineFiresOnce(t *testing.T) {
	p := &poller{wakeCh: make(chan struct{}, 1)}
	p.armCountdown(countdownData{Count: 1, Total: 1, Action: 1, HasRemain: true}, true)
	if fired, _, _ := p.takeDueEvent(); fired {
		t.Fatal("fired before the deadline")
	}
	time.Sleep(1200 * time.Millisecond)
	fired, action, known := p.takeDueEvent()
	if !fired || !known || action != 1 {
		t.Fatalf("deadline not fired: fired=%v known=%v action=%d", fired, known, action)
	}
	if cd := p.getCountdown(); cd.Count != 0 {
		t.Fatalf("countdown not cleared: %d", cd.Count)
	}
	if fired, _, _ := p.takeDueEvent(); fired {
		t.Fatal("fired twice for one countdown")
	}
}

func TestSetTimersPicksNextOccurrence(t *testing.T) {
	now := time.Now().In(loc)
	p := &poller{}
	p.setTimers([]timerItem{
		{Time: now.Hour()*60 + now.Minute(), Enabled: 0}, // 停用的不参与
		{Time: (now.Hour() + 1) * 60 % 1440, Enabled: 1},
	})
	if len(p.timerAts) != 1 {
		t.Fatalf("want 1 armed timer, got %d", len(p.timerAts))
	}
	if !p.timerAts[0].After(now) {
		t.Fatalf("next occurrence not in the future: %v", p.timerAts[0])
	}
}

func TestCountdownRestartMovesDeadlineLater(t *testing.T) {
	p := &poller{}
	p.armCountdown(countdownData{Count: 10, Total: 10, Action: 1, HasRemain: true}, true)
	first := p.cdDeadline
	p.armCountdown(countdownData{Count: 600, Total: 600, Action: 1, HasRemain: true}, true)
	if !p.cdDeadline.After(first) {
		t.Fatalf("restart should move the deadline later: %v -> %v", first, p.cdDeadline)
	}
}

func TestTimerTimezoneConversion(t *testing.T) {
	// Sunday 20:08 local -> Sunday 12:08 UTC, same weekday bit.
	if tm, rp := localToCloud(20*60+8, 1); tm != 12*60+8 || rp != 1 {
		t.Fatalf("local->cloud Sunday 20:08 = %d/%d", tm, rp)
	}
	// Monday 04:08 local -> Sunday 20:08 UTC, Sunday bit.
	if tm, rp := localToCloud(4*60+8, 2); tm != 20*60+8 || rp != 1 {
		t.Fatalf("local->cloud Monday 04:08 = %d/%d", tm, rp)
	}
	// Cloud Sunday 20:08 UTC -> Monday 04:08 local, Monday bit.
	if tm, rp := cloudToLocal(20*60+8, 1); tm != 4*60+8 || rp != 2 {
		t.Fatalf("cloud->local Sunday 20:08 = %d/%d", tm, rp)
	}
	// Round-trip.
	if tm, rp := cloudToLocal(12*60+8, 1); tm != 20*60+8 || rp != 1 {
		t.Fatalf("cloud->local Sunday 12:08 = %d/%d", tm, rp)
	}
}
