package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed web
var webFS embed.FS

const (
	appName       = "sunplug"
	refreshURL    = "https://auth-v2.oray.com/authorize/refreshing"
	refreshClient = "kwqlei7e9o5SvHGLNoCW"
	plugURL       = "https://slapi.oray.net/plug"
	devicesURL    = "https://api-std.sunlogin.oray.com/wakeup/devices"
	userAgent     = "SLCC/15.3.4 (IOS,appname=sunloginControlClient)"
	appID         = "kNUC97u86Zr7mt9xeZVl"
	modelName     = "C2-BLE-V3"
	syncWindow    = 20 * time.Second
)

var (
	version = "dev"
	loc     = time.FixedZone("CST", 8*3600)
	httpCli = &http.Client{Timeout: 12 * time.Second}
)

type authError struct{ msg string }

func (e *authError) Error() string { return e.msg }

type cloudError struct{ msg string }

func (e *cloudError) Error() string { return e.msg }

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func num(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int:
		return float64(x)
	case json.Number:
		f, _ := x.Float64()
		return f
	case string:
		f, _ := strconv.ParseFloat(x, 64)
		return f
	}
	return 0
}

func md5sum(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

func maskSN(sn string) string {
	if len(sn) > 8 {
		return sn[:4] + "****" + sn[len(sn)-4:]
	}
	return sn
}

func jwtExp(at string) int64 {
	parts := strings.Split(at, ".")
	if len(parts) < 2 {
		return 0
	}
	p := parts[1]
	var b []byte
	var err error
	b, err = base64.RawURLEncoding.DecodeString(p)
	if err != nil {
		b, err = base64.URLEncoding.DecodeString(p)
		if err != nil {
			return 0
		}
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return 0
	}
	return int64(num(m["exp"]))
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := crand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func randomString(n int) string {
	const chars = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := randomBytes(n)
	for i := range b {
		b[i] = chars[int(b[i])%len(chars)]
	}
	return string(b)
}

func pbkdf2Key(password, salt []byte, iter, keyLen int) []byte {
	hLen := sha256.Size
	blocks := (keyLen + hLen - 1) / hLen
	out := make([]byte, 0, blocks*hLen)
	for i := 1; i <= blocks; i++ {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		var idx [4]byte
		binary.BigEndian.PutUint32(idx[:], uint32(i))
		mac.Write(idx[:])
		u := mac.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for j := 1; j < iter; j++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(nil)
			for k := range t {
				t[k] ^= u[k]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

// ---- token ----

type tokenData struct {
	AccessToken    string `json:"access_token"`
	RefreshToken   string `json:"refresh_token"`
	RefreshExpires int64  `json:"refresh_expires"`
	RefreshTTL     int64  `json:"refresh_ttl"`
}

func mergeToken(old, d tokenData) tokenData {
	if d.AccessToken == "" {
		d.AccessToken = old.AccessToken
	}
	if d.RefreshToken == "" {
		d.RefreshToken = old.RefreshToken
	}
	if d.RefreshExpires == 0 {
		d.RefreshExpires = old.RefreshExpires
	}
	if d.RefreshTTL == 0 {
		d.RefreshTTL = old.RefreshTTL
	}
	return d
}

type tokenStore struct {
	mu          sync.Mutex
	path        string
	data        tokenData
	lastAttempt time.Time
}

func newTokenStore(path string) *tokenStore {
	t := &tokenStore{path: path}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &t.data)
	}
	return t
}

func writeFileSync(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err = f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func (t *tokenStore) saveLocked() error {
	b, err := json.Marshal(t.data)
	if err != nil {
		return err
	}
	return writeFileSync(t.path, b, 0600)
}

func (t *tokenStore) access() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.data.AccessToken
}

func (t *tokenStore) exp() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return jwtExp(t.data.AccessToken)
}

func (t *tokenStore) ensure() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.data.AccessToken == "" {
		return &authError{"no access token"}
	}
	exp := jwtExp(t.data.AccessToken)
	if exp == 0 {
		return nil
	}
	if exp-time.Now().Unix() > 600 {
		return nil
	}
	if time.Since(t.lastAttempt) < time.Minute {
		return nil
	}
	t.lastAttempt = time.Now()
	return t.refreshLocked()
}

func (t *tokenStore) refreshLocked() error {
	body, _ := json.Marshal(map[string]string{
		"refresh_token": t.data.RefreshToken,
		"access_token":  t.data.AccessToken,
	})
	req, err := http.NewRequest("POST", refreshURL, bytes.NewReader(body))
	if err != nil {
		return &authError{err.Error()}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("X-ClientID", refreshClient)
	req.Header.Set("Origin", "https://login.oray.com")
	req.Header.Set("Referer", "https://login.oray.com/")
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := httpCli.Do(req)
	if err != nil {
		return &authError{"refresh failed: " + err.Error()}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return &authError{fmt.Sprintf("refresh HTTP %d: %s", resp.StatusCode, trunc(string(b), 160))}
	}
	var d tokenData
	if err := json.Unmarshal(b, &d); err != nil {
		return &authError{"refresh bad json"}
	}
	if len(d.AccessToken) < 50 {
		return &authError{"refresh returned no token"}
	}
	d = mergeToken(t.data, d)
	if d.RefreshToken == "" {
		return &authError{"refresh returned no refresh_token"}
	}
	old := t.data
	t.data = d
	if err := t.saveLocked(); err != nil {
		t.data = old
		return err
	}
	return nil
}

func (t *tokenStore) setJSON(b []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	var d tokenData
	if err := json.Unmarshal(b, &d); err != nil {
		return err
	}
	if len(d.AccessToken) < 50 {
		return errors.New("missing access_token")
	}
	if strings.TrimSpace(d.RefreshToken) == "" {
		return errors.New("missing refresh_token")
	}
	old := t.data
	t.data = d
	if err := t.saveLocked(); err != nil {
		t.data = old
		return err
	}
	return nil
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// ---- cloud ----

type electricData struct {
	PowerW      float64 `json:"power_w"`
	VoltageV    float64 `json:"voltage_v"`
	CurrentA    float64 `json:"current_a"`
	Temperature any     `json:"temperature"`
	Humidity    any     `json:"humidity"`
}

type timerItem struct {
	TimerID any `json:"timer_id"`
	Time    int `json:"time"`
	Repeat  int `json:"repeat"`
	Action  int `json:"action"`
	Enabled int `json:"enabled"`
}

type countdownData struct {
	Count     int            `json:"count"`
	Total     int            `json:"total"`
	Action    int            `json:"action"`
	SampledAt int64          `json:"sampled_at"`
	Raw       map[string]any `json:"raw"`
}

type cloudClient struct {
	tokens *tokenStore
	sn     string
}

func (c *cloudClient) call(api string, extra url.Values) (map[string]any, error) {
	if err := c.tokens.ensure(); err != nil {
		return nil, err
	}
	t := time.Now().In(loc)
	ts := fmt.Sprintf("%02d%02d%02d%02d", int(t.Month()), t.Day(), t.Hour(), t.Minute())
	key := md5sum(c.sn + "==smart-plug==" + ts)
	q := url.Values{"_api": {api}, "sn": {c.sn}, "time": {ts}, "key": {key}}
	for k, vs := range extra {
		for _, v := range vs {
			q.Add(k, v)
		}
	}
	req, err := http.NewRequest("GET", plugURL+"?"+q.Encode(), nil)
	if err != nil {
		return nil, &cloudError{err.Error()}
	}
	req.Host = "slapi.oray.net"
	req.Header.Set("Authorization", "Bearer "+c.tokens.access())
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "*/*")
	resp, err := httpCli.Do(req)
	if err != nil {
		return nil, &cloudError{err.Error()}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == 401 {
		return nil, &authError{"cloud 401"}
	}
	if resp.StatusCode != 200 {
		return nil, &cloudError{fmt.Sprintf("HTTP %d: %s", resp.StatusCode, trunc(string(body), 160))}
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, &cloudError{"bad json: " + trunc(string(body), 120)}
	}
	if rv, ok := m["result"]; ok {
		switch v := rv.(type) {
		case float64:
			if v != 0 {
				return nil, &cloudError{fmt.Sprintf("result=%v", v)}
			}
		case string:
			if v != "" && v != "0" {
				return nil, &cloudError{"result=" + v}
			}
		}
	}
	return m, nil
}

func (c *cloudClient) status() (bool, error) {
	m, err := c.call("get_plug_status", nil)
	if err != nil {
		return false, err
	}
	arr, _ := m["response"].([]any)
	if len(arr) == 0 {
		return false, &cloudError{"empty status response"}
	}
	first, _ := arr[0].(map[string]any)
	return int(num(first["status"])) == 1, nil
}

func (c *cloudClient) electric() (electricData, error) {
	m, err := c.call("get_plug_electric", nil)
	if err != nil {
		return electricData{}, err
	}
	return electricData{
		PowerW:      num(m["power"]) / 1000,
		VoltageV:    num(m["vol"]) / 1000,
		CurrentA:    num(m["curr"]) / 1000,
		Temperature: m["temperature"],
		Humidity:    m["humidity"],
	}, nil
}

func (c *cloudClient) commandStatus(on bool) error {
	st := "0"
	if on {
		st = "1"
	}
	_, err := c.call("set_plug_status", url.Values{"index": {"0"}, "status": {st}})
	return err
}

func (c *cloudClient) info() (map[string]any, error) {
	return c.call("get_plug_info", nil)
}

func (c *cloudClient) led() (bool, error) {
	m, err := c.info()
	if err != nil {
		return false, err
	}
	return int(num(m["led_ind"])) == 1, nil
}

func (c *cloudClient) setLED(on bool) error {
	v := "0"
	if on {
		v = "1"
	}
	_, err := c.call("set_plug_led", url.Values{"enabled": {v}})
	return err
}

func (c *cloudClient) timers() ([]timerItem, error) {
	m, err := c.call("plug_timer_get", url.Values{"index": {"0"}})
	if err != nil {
		return nil, err
	}
	arr, _ := m["timer"].([]any)
	out := make([]timerItem, 0, len(arr))
	for _, x := range arr {
		b, _ := json.Marshal(x)
		var t timerItem
		if json.Unmarshal(b, &t) == nil {
			out = append(out, t)
		}
	}
	return out, nil
}

func (c *cloudClient) addTimer(timeMin, repeat, action int, enabled bool) (any, error) {
	en := 0
	if enabled {
		en = 1
	}
	payload, _ := json.Marshal(map[string]int{
		"time": timeMin % 1440, "repeat": repeat & 127, "enable": en, "action": action,
	})
	m, err := c.call("plug_timer_add", url.Values{
		"index": {"0"},
		"timer": {string(payload)},
	})
	if err != nil {
		return nil, err
	}
	return m["timer_id"], nil
}

func (c *cloudClient) delTimer(id any) error {
	_, err := c.call("plug_timer_del", url.Values{
		"index": {"0"}, "timer_id": {fmt.Sprint(id)},
	})
	if err == nil {
		return nil
	}
	var ce *cloudError
	if errors.As(err, &ce) && strings.Contains(ce.msg, "result=9") {
		// Do NOT normalize with plug_timer_set: that resets time to 00:00 and
		// can leave a live midnight rule if the following delete fails.
		return &cloudError{"定时器处于停用状态；请先在官方 App 启用或删除，避免被重置为 00:00"}
	}
	return err
}

func (c *cloudClient) countdown() (countdownData, error) {
	m, err := c.call("plug_cntdown_get", url.Values{"index": {"0"}})
	if err != nil {
		return countdownData{}, err
	}
	total := int(num(m["count"]))
	remain := total
	if v, ok := m["remain"]; ok {
		remain = int(num(v))
	}
	return countdownData{
		Count: remain, Total: total, Action: int(num(m["action"])),
		SampledAt: time.Now().Unix(), Raw: m,
	}, nil
}

func (c *cloudClient) addCountdown(seconds, action int) error {
	_, err := c.call("plug_cntdown_add", url.Values{
		"index": {"0"}, "count": {strconv.Itoa(seconds)}, "action": {strconv.Itoa(action)},
	})
	return err
}

func (c *cloudClient) delCountdown() error {
	_, err := c.call("plug_cntdown_del", url.Values{"index": {"0"}})
	return err
}

func fetchDevices(access string) ([]map[string]any, error) {
	req, err := http.NewRequest("GET", devicesURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+access)
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("X-AppID", appID)
	req.Header.Set("Accept", "*/*")
	resp, err := httpCli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, trunc(string(body), 160))
	}
	var d struct {
		Devices []map[string]any `json:"devices"`
	}
	if err := json.Unmarshal(body, &d); err != nil {
		return nil, err
	}
	return d.Devices, nil
}

// ---- store ----

type sample struct {
	TS    int64   `json:"ts"`
	Power float64 `json:"power_w"`
}

type storeData struct {
	LastTS        int64              `json:"last_ts"`
	LastPower     float64            `json:"last_power"`
	LegacySamples []sample           `json:"samples,omitempty"` // read old 0.1.x stores, never written
	TotalWh       float64            `json:"total_wh"`
	Hours         map[string]float64 `json:"hours"`
	Name          string             `json:"name"`
	Baseline      float64            `json:"baseline_kwh"`
	PollInterval  int                `json:"poll_interval"`
	PasswordHash  string             `json:"password_hash"`
	Secret        string             `json:"secret"`
}

type store struct {
	mu       sync.Mutex
	path     string
	data     storeData
	lastSave time.Time
}

func newStore(path string) *store {
	s := &store{path: path}
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &s.data); err != nil {
			// Never silently overwrite a corrupt store with defaults. Keep the
			// original bytes as .bad so history can be recovered by hand.
			bad := path + ".bad"
			if _, statErr := os.Stat(bad); statErr == nil {
				bad = path + ".bad." + time.Now().Format("20060102-150405")
			}
			if renameErr := os.Rename(path, bad); renameErr != nil {
				log.Printf("store corrupt (%v), but rename to %s failed: %v", err, bad, renameErr)
			} else {
				log.Printf("store corrupt (%v), preserved at %s", err, bad)
			}
			s.data = storeData{}
		}
	} else if !os.IsNotExist(err) {
		log.Printf("store read: %v", err)
	}
	// 0.1.x stored the full 7-day sample array. Migrate the last point and drop
	// the array: rewriting a growing multi-MB JSON every 10s was pure write
	// amplification (tens of GB/day at steady state).
	if s.data.LastTS == 0 && len(s.data.LegacySamples) > 0 {
		last := s.data.LegacySamples[len(s.data.LegacySamples)-1]
		s.data.LastTS = last.TS
		s.data.LastPower = last.Power
		s.data.LegacySamples = nil
	}
	if s.data.Hours == nil {
		s.data.Hours = map[string]float64{}
	}
	if s.data.TotalWh == 0 && len(s.data.Hours) > 0 {
		var total float64
		for _, v := range s.data.Hours {
			total += v
		}
		s.data.TotalWh = total
	}
	if s.data.PollInterval < 5 || s.data.PollInterval > 120 {
		s.data.PollInterval = 10
	}
	if s.data.Name == "" {
		s.data.Name = "插座"
	}
	if s.data.Secret == "" {
		s.data.Secret = hex.EncodeToString(randomBytes(32))
		s.saveLocked()
	}
	return s
}

func (s *store) saveLocked() {
	b, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		log.Printf("store marshal: %v", err)
		return
	}
	if err := writeFileSync(s.path, b, 0600); err != nil {
		log.Printf("store save: %v", err)
	}
}

func (s *store) addSample(ts int64, power float64, interval int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	energyChanged := false
	if s.data.LastTS > 0 {
		dt := ts - s.data.LastTS
		maxDT := int64(interval * 3)
		if maxDT < 60 {
			maxDT = 60
		}
		if dt > 0 && dt <= maxDT {
			wh := (s.data.LastPower + power) / 2 * float64(dt) / 3600
			if wh > 0 {
				key := time.Unix(ts, 0).In(loc).Format("2006-01-02T15")
				s.data.Hours[key] += wh
				s.data.TotalWh += wh
				energyChanged = true
			}
		}
	}
	s.data.LastTS = ts
	s.data.LastPower = power

	// Write only when energy actually changed, at most every 30 minutes.
	// A plug that is off / drawing 0 W causes zero store writes. A hard crash
	// loses at most 30 minutes of energy; normal shutdown calls Save().
	if energyChanged && time.Since(s.lastSave) >= 30*time.Minute {
		s.pruneHoursLocked(time.Now())
		s.saveLocked()
		s.lastSave = time.Now()
	}
}

func (s *store) pruneHoursLocked(now time.Time) {
	cutoff := now.In(loc).AddDate(0, 0, -90)
	for key := range s.data.Hours {
		t, err := time.ParseInLocation("2006-01-02T15", key, loc)
		if err == nil && t.Before(cutoff) {
			delete(s.data.Hours, key)
		}
	}
}

// Save flushes in-memory state on shutdown.
func (s *store) Save() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneHoursLocked(time.Now())
	s.saveLocked()
	s.lastSave = time.Now()
}

func (s *store) sumSince(start time.Time) float64 {
	var sum float64
	for k, v := range s.data.Hours {
		t, err := time.ParseInLocation("2006-01-02T15", k, loc)
		if err == nil && !t.Before(start) {
			sum += v
		}
	}
	return sum
}

func (s *store) sumBetween(a, b time.Time) float64 {
	var sum float64
	for k, v := range s.data.Hours {
		t, err := time.ParseInLocation("2006-01-02T15", k, loc)
		if err == nil && !t.Before(a) && t.Before(b) {
			sum += v
		}
	}
	return sum
}

func round3(v float64) float64 {
	return math.Round(v*1000) / 1000
}

func (s *store) nameBaseline() (string, float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data.Name, s.data.Baseline
}

func (s *store) stats() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().In(loc)
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)
	offset := (int(today.Weekday()) + 6) % 7
	week := today.AddDate(0, 0, -offset)
	month := time.Date(today.Year(), today.Month(), 1, 0, 0, 0, 0, loc)
	lastMonth := month.AddDate(0, -1, 0)
	baseline := s.data.Baseline
	total := baseline + s.data.TotalWh/1000
	return map[string]any{
		"today_kwh":     round3(s.sumSince(today) / 1000),
		"week_kwh":      round3(s.sumSince(week) / 1000),
		"month_kwh":     round3(s.sumSince(month) / 1000),
		"lastmonth_kwh": round3(s.sumBetween(lastMonth, month) / 1000),
		"total_kwh":     round3(total),
		"baseline_kwh":  round3(baseline),
		"updated":       time.Now().Unix(),
	}
}

func (s *store) history(days int) []map[string]any {
	if days < 1 {
		days = 1
	}
	if days > 365 {
		days = 365
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().In(loc)
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)
	byDay := map[string]float64{}
	for k, v := range s.data.Hours {
		t, err := time.ParseInLocation("2006-01-02T15", k, loc)
		if err == nil {
			byDay[t.Format("2006-01-02")] += v
		}
	}
	out := make([]map[string]any, 0, days)
	start := today.AddDate(0, 0, -(days - 1))
	for i := 0; i < days; i++ {
		d := start.AddDate(0, 0, i)
		key := d.Format("2006-01-02")
		out = append(out, map[string]any{
			"date":  key,
			"label": d.Format("01-02"),
			"kwh":   round3(byDay[key] / 1000),
		})
	}
	return out
}

func (s *store) historyHours(hours int) []map[string]any {
	if hours < 1 {
		hours = 1
	}
	if hours > 168 {
		hours = 168
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().In(loc)
	end := time.Date(now.Year(), now.Month(), now.Day(), now.Hour(), 0, 0, 0, loc)
	out := make([]map[string]any, 0, hours)
	for i := hours - 1; i >= 0; i-- {
		t := end.Add(-time.Duration(i) * time.Hour)
		key := t.Format("2006-01-02T15")
		out = append(out, map[string]any{
			"date":  t.Format("2006-01-02T15:00"),
			"label": t.Format("15:00"),
			"kwh":   round3(s.data.Hours[key] / 1000),
		})
	}
	return out
}

// ---- auth ----

type authData struct {
	st      *store
	initial string
}

func newAuth(st *store, dataDir string, noAuth bool) *authData {
	a := &authData{st: st}
	if noAuth {
		return a
	}
	if st.data.PasswordHash == "" {
		pw := os.Getenv("SUNPLUG_PASSWORD")
		if pw == "" {
			pw = randomString(14)
		}
		a.setPassword(pw)
		a.initial = pw
		_ = os.WriteFile(filepath.Join(dataDir, "initial_password.txt"), []byte(pw+"\n"), 0600)
	}
	return a
}

func (a *authData) setPassword(pw string) {
	salt := randomBytes(16)
	hash := pbkdf2Key([]byte(pw), salt, 200000, 32)
	a.st.mu.Lock()
	a.st.data.PasswordHash = hex.EncodeToString(salt) + "$" + hex.EncodeToString(hash)
	a.st.saveLocked()
	a.st.mu.Unlock()
}

func (a *authData) check(pw string) bool {
	a.st.mu.Lock()
	raw := a.st.data.PasswordHash
	a.st.mu.Unlock()
	parts := strings.SplitN(raw, "$", 2)
	if len(parts) != 2 {
		return false
	}
	salt, err := hex.DecodeString(parts[0])
	if err != nil {
		return false
	}
	want, err := hex.DecodeString(parts[1])
	if err != nil {
		return false
	}
	got := pbkdf2Key([]byte(pw), salt, 200000, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

func (a *authData) cookie() string {
	a.st.mu.Lock()
	secret := a.st.data.Secret
	a.st.mu.Unlock()
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("sunplug"))
	return hex.EncodeToString(mac.Sum(nil))
}

func (a *authData) valid(v string) bool {
	return subtle.ConstantTimeCompare([]byte(v), []byte(a.cookie())) == 1
}

// ---- poller ----

type pollState struct {
	Online        bool    `json:"online"`
	On            *bool   `json:"on"`
	Syncing       bool    `json:"syncing"`
	LED           *bool   `json:"led"`
	PowerW        float64 `json:"power_w"`
	VoltageV      float64 `json:"voltage_v"`
	CurrentA      float64 `json:"current_a"`
	LastUpdate    int64   `json:"last_update"`
	Error         string  `json:"error,omitempty"`
	ElectricError string  `json:"electric_error,omitempty"`
	AuthError     bool    `json:"auth_error"`
}

type poller struct {
	mu         sync.Mutex
	c          *cloudClient
	st         *store
	interval   int
	state      pollState
	cd         countdownData
	cdTS       time.Time
	wakeCh     chan struct{}
	lastCmd    time.Time
	syncTarget *bool
	syncSince  time.Time
	ledTS      time.Time
}

func (p *poller) setInterval(v int) {
	if v < 5 {
		v = 5
	}
	if v > 120 {
		v = 120
	}
	p.mu.Lock()
	p.interval = v
	p.st.mu.Lock()
	p.st.data.PollInterval = v
	p.st.saveLocked()
	p.st.mu.Unlock()
	p.mu.Unlock()
}

func (p *poller) snapshot() pollState {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.state
}

func (p *poller) getInterval() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.interval
}

func (p *poller) countdownDue(d time.Duration) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return time.Since(p.cdTS) >= d
}

func (p *poller) getCountdown() countdownData {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cd
}

func (p *poller) setCountdown(cd countdownData) {
	p.mu.Lock()
	cd.SampledAt = time.Now().Unix()
	p.cd = cd
	p.cdTS = time.Now()
	p.mu.Unlock()
}

func (p *poller) clearAuth() {
	p.mu.Lock()
	p.state.AuthError = false
	p.state.Error = ""
	p.mu.Unlock()
}

func (p *poller) wake() {
	select {
	case p.wakeCh <- struct{}{}:
	default:
	}
}

func (p *poller) sleepOrWake(d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-p.wakeCh:
	}
}

func (p *poller) applyOn(on bool, syncing bool) {
	p.mu.Lock()
	p.state.On = &on
	p.state.Online = true
	p.state.Syncing = syncing
	p.state.LastUpdate = time.Now().Unix()
	p.lastCmd = time.Now()
	if syncing {
		v := on
		p.syncTarget = &v
		p.syncSince = time.Now()
		time.AfterFunc(syncWindow, func() { p.clearSyncing(on) })
	} else {
		p.syncTarget = nil
	}
	p.mu.Unlock()
}

func (p *poller) clearSyncing(on bool) {
	p.mu.Lock()
	if p.state.Syncing && p.syncTarget != nil && *p.syncTarget == on {
		p.state.Syncing = false
		p.syncTarget = nil
	}
	p.mu.Unlock()
}

func (p *poller) setCommandError(err error) {
	p.mu.Lock()
	p.state.Syncing = false
	p.state.Error = "指令失败: " + err.Error()
	p.syncTarget = nil
	p.mu.Unlock()
}

func (p *poller) setLED(on bool) {
	p.mu.Lock()
	v := on
	p.state.LED = &v
	p.mu.Unlock()
}

func isAuthErr(err error) bool {
	var ae *authError
	return errors.As(err, &ae)
}

func (p *poller) run() {
	for {
		started := time.Now()
		interval := p.getInterval()
		on, err := p.c.status()
		var el *electricData
		var eerr string
		if err == nil {
			e, err2 := p.c.electric()
			if err2 == nil {
				el = &e
			} else if isAuthErr(err2) {
				p.mu.Lock()
				p.state.AuthError = true
				p.state.Online = false
				p.state.Syncing = false
				p.state.Error = err2.Error()
				p.mu.Unlock()
				p.sleepOrWake(30 * time.Second)
				continue
			} else {
				eerr = err2.Error()
			}
		}
		p.mu.Lock()
		stale := started.Before(p.lastCmd)
		p.mu.Unlock()
		if stale {
			// A toggle command happened while this poll was in flight; its
			// result may still be the old cloud state. Discard it and poll again.
			select {
			case <-time.After(100 * time.Millisecond):
			case <-p.wakeCh:
			}
			continue
		}
		if err != nil {
			if isAuthErr(err) {
				p.mu.Lock()
				p.state.AuthError = true
				p.state.Online = false
				p.state.Syncing = false
				p.state.Error = err.Error()
				p.mu.Unlock()
				p.sleepOrWake(30 * time.Second)
				continue
			}
			p.mu.Lock()
			p.state.Online = false
			p.state.Syncing = false
			p.state.Error = err.Error()
			p.mu.Unlock()
		} else {
			p.mu.Lock()
			syncing := p.state.Syncing
			var target *bool
			if p.syncTarget != nil {
				v := *p.syncTarget
				target = &v
			}
			since := p.syncSince
			p.mu.Unlock()

			if syncing && target != nil && on != *target {
				ts := time.Now().Unix()
				waiting := time.Since(since) < syncWindow
				p.mu.Lock()
				p.state.Online = true
				p.state.AuthError = false
				p.state.Error = ""
				p.state.ElectricError = eerr
				p.state.LastUpdate = ts
				if el != nil {
					p.state.PowerW = el.PowerW
					p.state.VoltageV = el.VoltageV
					p.state.CurrentA = el.CurrentA
				}
				if !waiting {
					// The cloud status cache is still stale after the short sync
					// window. Keep the commanded state visible; the next normal
					// poll will correct it if the command actually failed.
					p.state.Syncing = false
					p.syncTarget = nil
				}
				p.mu.Unlock()
				if waiting {
					if time.Since(since) < 2500*time.Millisecond {
						select {
						case <-time.After(300 * time.Millisecond):
						case <-p.wakeCh:
						}
						continue
					}
					// Keep the optimistic state for the rest of syncWindow, but
					// use the normal poll interval instead of hammering the
					// cloud every 300ms.
				}
			} else {
				ts := time.Now().Unix()
				if el != nil {
					p.st.addSample(ts, el.PowerW, interval)
				}
				p.mu.Lock()
				p.state.Online = true
				p.state.AuthError = false
				p.state.Error = ""
				p.state.ElectricError = eerr
				p.state.LastUpdate = ts
				p.state.Syncing = false
				p.syncTarget = nil
				v := on
				p.state.On = &v
				if el != nil {
					p.state.PowerW = el.PowerW
					p.state.VoltageV = el.VoltageV
					p.state.CurrentA = el.CurrentA
				}
				p.mu.Unlock()
			}
		}
		if p.countdownDue(30 * time.Second) {
			if cd, err := p.c.countdown(); err == nil {
				p.setCountdown(cd)
			}
		}
		if time.Since(p.ledTS) >= 30*time.Second {
			if led, err := p.c.led(); err == nil {
				p.setLED(led)
			}
			p.ledTS = time.Now()
		}
		select {
		case <-time.After(time.Duration(interval) * time.Second):
		case <-p.wakeCh:
		}
	}
}

// ---- server ----

type appServer struct {
	st        *store
	tokens    *tokenStore
	cloud     *cloudClient
	poll      *poller
	auth      *authData
	noAuth    bool
	loginMu   sync.Mutex
	loginHits map[string][]time.Time
	toggleMu  sync.Mutex
}

func newAppServer(st *store, tokens *tokenStore, cloud *cloudClient, poll *poller, auth *authData, noAuth bool) *appServer {
	return &appServer{
		st: st, tokens: tokens, cloud: cloud, poll: poll, auth: auth, noAuth: noAuth,
		loginHits: map[string][]time.Time{},
	}
}

func withPrefix(next http.Handler, prefix string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == prefix {
			http.Redirect(w, r, prefix+"/", http.StatusTemporaryRedirect)
			return
		}
		if strings.HasPrefix(r.URL.Path, prefix+"/") {
			r.URL.Path = strings.TrimPrefix(r.URL.Path, prefix)
		}
		next.ServeHTTP(w, r)
	})
}

func (s *appServer) handler() http.Handler {
	sub, _ := fs.Sub(webFS, "web")
	fileServer := http.FileServer(http.FS(sub))
	mux := http.NewServeMux()
	mux.HandleFunc("/api/", s.api)
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".webmanifest") {
			w.Header().Set("Content-Type", "application/manifest+json")
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'")
		fileServer.ServeHTTP(w, r)
	}))
	return withPrefix(mux, "/app/"+appName)
}

func (s *appServer) writeJSON(w http.ResponseWriter, code int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

func (s *appServer) readJSON(r *http.Request) (map[string]any, error) {
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, errors.New("empty body")
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("body must be a JSON object")
	}
	return m, nil
}

func (s *appServer) badRequest(w http.ResponseWriter, msg string) {
	s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad_request", "message": msg})
}

func (s *appServer) jsonBody(w http.ResponseWriter, r *http.Request) (map[string]any, bool) {
	m, err := s.readJSON(r)
	if err != nil {
		s.badRequest(w, "请求体必须是 JSON 对象："+err.Error())
		return nil, false
	}
	return m, true
}

func (s *appServer) cookie(r *http.Request) string {
	c, err := r.Cookie("sunplug_session")
	if err != nil {
		return ""
	}
	return c.Value
}

func (s *appServer) require(w http.ResponseWriter, r *http.Request) bool {
	if s.noAuth {
		return true
	}
	if !s.auth.valid(s.cookie(r)) {
		s.writeJSON(w, 401, map[string]any{"error": "unauthorized"})
		return false
	}
	return true
}

func (s *appServer) clientIP(r *http.Request) string {
	if x := r.Header.Get("X-Forwarded-For"); x != "" {
		return strings.TrimSpace(strings.Split(x, ",")[0])
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return h
	}
	return r.RemoteAddr
}

func (s *appServer) setSession(w http.ResponseWriter, r *http.Request, clear bool) {
	secure := r.Header.Get("X-Forwarded-Proto") == "https"
	val := s.auth.cookie()
	if clear {
		val = ""
	}
	c := &http.Cookie{
		Name: "sunplug_session", Value: val, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: 2592000,
	}
	if clear {
		c.MaxAge = -1
	}
	if secure {
		c.Secure = true
	}
	http.SetCookie(w, c)
}

func (s *appServer) api(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if path == "/api/health" {
		st := s.poll.snapshot()
		s.writeJSON(w, 200, map[string]any{"ok": true, "online": st.Online, "auth_error": st.AuthError, "auth_required": !s.noAuth})
		return
	}
	if path == "/api/login" {
		if s.noAuth {
			s.writeJSON(w, 200, map[string]any{"ok": true})
			return
		}
		if r.Method != http.MethodPost {
			s.writeJSON(w, 405, map[string]any{"error": "method"})
			return
		}
		ip := s.clientIP(r)
		now := time.Now()
		s.loginMu.Lock()
		hits := s.loginHits[ip]
		keep := hits[:0]
		for _, t := range hits {
			if now.Sub(t) < time.Minute {
				keep = append(keep, t)
			}
		}
		hits = keep
		if len(hits) >= 8 {
			s.loginHits[ip] = hits
			s.loginMu.Unlock()
			s.writeJSON(w, 429, map[string]any{"error": "too_many", "message": "尝试过多，请稍后再试"})
			return
		}
		s.loginMu.Unlock()
		m, ok := s.jsonBody(w, r)
		if !ok {
			return
		}
		pw, ok := m["password"].(string)
		if !ok || pw == "" {
			s.badRequest(w, "password 必须是非空字符串")
			return
		}
		if s.auth.check(pw) {
			s.loginMu.Lock()
			s.loginHits[ip] = nil
			s.loginMu.Unlock()
			s.setSession(w, r, false)
			s.writeJSON(w, 200, map[string]any{"ok": true})
			return
		}
		s.loginMu.Lock()
		s.loginHits[ip] = append(hits, now)
		s.loginMu.Unlock()
		s.writeJSON(w, 401, map[string]any{"error": "bad_password"})
		return
	}
	if path == "/api/logout" {
		s.setSession(w, r, true)
		s.writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	if !s.require(w, r) {
		return
	}
	if r.Method == http.MethodPost {
		switch path {
		case "/api/toggle", "/api/timers", "/api/timers/delete",
			"/api/countdown", "/api/countdown/delete", "/api/config", "/api/led", "/api/token":
			s.apiPost(w, r, path)
			return
		}
	}
	switch path {
	case "/api/state":
		st := s.poll.snapshot()
		cd := s.poll.getCountdown()
		name, baseline := s.st.nameBaseline()
		interval := s.poll.getInterval()
		s.writeJSON(w, 200, map[string]any{
			"online": st.Online, "on": st.On, "syncing": st.Syncing,
			"led":       st.LED,
			"power_w":   round3(st.PowerW),
			"voltage_v": round3(st.VoltageV), "current_a": round3(st.CurrentA),
			"last_update": st.LastUpdate, "error": st.Error,
			"electric_error": st.ElectricError, "auth_error": st.AuthError,
			"name": name, "model": modelName, "sn": maskSN(sn()),
			"poll_interval": interval,
			"baseline_kwh":  round3(baseline),
			"countdown":     cd, "server_time": time.Now().Unix(),
			"auth_required": !s.noAuth,
		})
	case "/api/stats":
		s.writeJSON(w, 200, s.st.stats())
	case "/api/history":
		if hv := r.URL.Query().Get("hours"); hv != "" {
			hours, _ := strconv.Atoi(hv)
			if hours == 0 {
				hours = 24
			}
			s.writeJSON(w, 200, map[string]any{"hours": hours, "items": s.st.historyHours(hours)})
			return
		}
		days, _ := strconv.Atoi(r.URL.Query().Get("days"))
		if days == 0 {
			days = 7
		}
		s.writeJSON(w, 200, map[string]any{"days": days, "items": s.st.history(days)})
	case "/api/timers":
		items, err := s.cloud.timers()
		if err != nil {
			s.cloudErr(w, err)
			return
		}
		s.writeJSON(w, 200, map[string]any{"items": items})
	case "/api/countdown":
		cd, err := s.cloud.countdown()
		if err != nil {
			s.cloudErr(w, err)
			return
		}
		s.writeJSON(w, 200, cd)
	case "/api/config":
		name, baseline := s.st.nameBaseline()
		s.writeJSON(w, 200, map[string]any{
			"name": name, "model": modelName, "sn": maskSN(sn()),
			"poll_interval": s.poll.getInterval(), "baseline_kwh": round3(baseline),
			"led": s.poll.snapshot().LED,
		})
	default:
		s.writeJSON(w, 404, map[string]any{"error": "not found"})
	}
}

func (s *appServer) apiPost(w http.ResponseWriter, r *http.Request, path string) {
	switch path {
	case "/api/toggle":
		m, ok := s.jsonBody(w, r)
		if !ok {
			return
		}
		on, ok := m["on"].(bool)
		if !ok {
			s.badRequest(w, "on 必须是布尔值")
			return
		}
		if !s.toggleMu.TryLock() {
			s.writeJSON(w, 202, map[string]any{
				"ok": true, "busy": true, "on": on, "syncing": true,
			})
			return
		}
		// Do not block the HTTP response on the cloud command: the cloud can
		// take seconds to acknowledge, while the plug itself switches at once.
		// The UI moves optimistically; the poller confirms the real state.
		s.poll.applyOn(on, true)
		s.poll.wake()
		s.writeJSON(w, 200, map[string]any{
			"ok": true, "on": on, "syncing": true, "queued": true,
		})
		go func() {
			defer s.toggleMu.Unlock()
			if err := s.cloud.commandStatus(on); err != nil {
				s.poll.setCommandError(err)
				return
			}
			s.poll.wake()
		}()
	case "/api/timers":
		m, ok := s.jsonBody(w, r)
		if !ok {
			return
		}
		tv, ok := m["time"]
		if !ok {
			s.badRequest(w, "time 必须是 0–1439 的整数分钟")
			return
		}
		tf, ok := tv.(float64)
		if !ok || tf != math.Trunc(tf) || tf < 0 || tf > 1439 {
			s.badRequest(w, "time 必须是 0–1439 的整数分钟")
			return
		}
		rv, ok := m["repeat"]
		if !ok {
			s.badRequest(w, "repeat 必须是 0–127 的整数位掩码")
			return
		}
		rf, ok := rv.(float64)
		if !ok || rf != math.Trunc(rf) || rf < 0 || rf > 127 {
			s.badRequest(w, "repeat 必须是 0–127 的整数位掩码")
			return
		}
		av, ok := m["action"]
		if !ok {
			s.badRequest(w, "action 必须是 0/1 或布尔值")
			return
		}
		action := 0
		switch x := av.(type) {
		case bool:
			if x {
				action = 1
			}
		case float64:
			if x != 0 {
				action = 1
			}
		default:
			s.badRequest(w, "action 必须是 0/1 或布尔值")
			return
		}
		enabled := true
		if v, exists := m["enabled"]; exists {
			b, ok := v.(bool)
			if !ok {
				s.badRequest(w, "enabled 必须是布尔值")
				return
			}
			enabled = b
		}
		id, err := s.cloud.addTimer(int(tf), int(rf), action, enabled)
		if err != nil {
			s.cloudErr(w, err)
			return
		}
		items, _ := s.cloud.timers()
		s.writeJSON(w, 200, map[string]any{"ok": true, "timer_id": id, "items": items})
	case "/api/timers/delete":
		m, ok := s.jsonBody(w, r)
		if !ok {
			return
		}
		id, exists := m["timer_id"]
		if !exists || id == nil {
			s.badRequest(w, "timer_id 不能为空")
			return
		}
		switch id.(type) {
		case string, float64:
		default:
			s.badRequest(w, "timer_id 必须是字符串或数字")
			return
		}
		if fmt.Sprint(id) == "" {
			s.badRequest(w, "timer_id 不能为空")
			return
		}
		if err := s.cloud.delTimer(id); err != nil {
			s.cloudErr(w, err)
			return
		}
		items, _ := s.cloud.timers()
		s.writeJSON(w, 200, map[string]any{"ok": true, "items": items})
	case "/api/countdown":
		m, ok := s.jsonBody(w, r)
		if !ok {
			return
		}
		sv, ok := m["seconds"]
		if !ok {
			s.badRequest(w, "seconds 必须是 1–86400 的整数")
			return
		}
		sf, ok := sv.(float64)
		if !ok || sf < 1 || sf > 86400 || sf != math.Trunc(sf) {
			s.badRequest(w, "seconds 必须是 1–86400 的整数")
			return
		}
		av, ok := m["action"]
		if !ok {
			s.badRequest(w, "action 必须是 0/1 或布尔值")
			return
		}
		action := 0
		switch x := av.(type) {
		case bool:
			if x {
				action = 1
			}
		case float64:
			if x != 0 && x != 1 {
				s.badRequest(w, "action 必须是 0/1 或布尔值")
				return
			}
			action = int(x)
		default:
			s.badRequest(w, "action 必须是 0/1 或布尔值")
			return
		}
		if err := s.cloud.addCountdown(int(sf), action); err != nil {
			s.cloudErr(w, err)
			return
		}
		cd, err := s.cloud.countdown()
		if err != nil {
			s.cloudErr(w, err)
			return
		}
		s.poll.setCountdown(cd)
		s.writeJSON(w, 200, map[string]any{"ok": true, "count": cd.Count, "total": cd.Total, "action": cd.Action, "sampled_at": cd.SampledAt, "raw": cd.Raw})
	case "/api/countdown/delete":
		if err := s.cloud.delCountdown(); err != nil {
			s.cloudErr(w, err)
			return
		}
		cd, err := s.cloud.countdown()
		if err != nil {
			s.cloudErr(w, err)
			return
		}
		s.poll.setCountdown(cd)
		s.writeJSON(w, 200, map[string]any{"ok": true, "count": cd.Count, "total": cd.Total, "action": cd.Action, "sampled_at": cd.SampledAt, "raw": cd.Raw})
	case "/api/led":
		m, ok := s.jsonBody(w, r)
		if !ok {
			return
		}
		on, ok := m["on"].(bool)
		if !ok {
			s.badRequest(w, "on 必须是布尔值")
			return
		}
		if err := s.cloud.setLED(on); err != nil {
			s.cloudErr(w, err)
			return
		}
		s.poll.setLED(on)
		s.writeJSON(w, 200, map[string]any{"ok": true, "led": on})
	case "/api/config":
		m, ok := s.jsonBody(w, r)
		if !ok {
			return
		}
		s.st.mu.Lock()
		if v, exists := m["name"]; exists {
			name, ok := v.(string)
			if !ok {
				s.st.mu.Unlock()
				s.badRequest(w, "name 必须是字符串")
				return
			}
			if name != "" {
				s.st.data.Name = name
			}
		}
		if v, exists := m["baseline_kwh"]; exists {
			baseline, ok := v.(float64)
			if !ok || baseline < 0 {
				s.st.mu.Unlock()
				s.badRequest(w, "baseline_kwh 必须是非负数字")
				return
			}
			s.st.data.Baseline = baseline
		}
		s.st.saveLocked()
		name := s.st.data.Name
		baseline := s.st.data.Baseline
		s.st.mu.Unlock()
		if v, exists := m["poll_interval"]; exists {
			interval, ok := v.(float64)
			if !ok || interval != math.Trunc(interval) || interval < 5 || interval > 120 {
				s.badRequest(w, "poll_interval 必须是 5–120 的整数")
				return
			}
			s.poll.setInterval(int(interval))
		}
		s.writeJSON(w, 200, map[string]any{"ok": true, "name": name,
			"baseline_kwh": round3(baseline), "poll_interval": s.poll.getInterval()})
	case "/api/token":
		m, ok := s.jsonBody(w, r)
		if !ok {
			return
		}
		raw, ok := m["token"].(string)
		if !ok || strings.TrimSpace(raw) == "" {
			s.writeJSON(w, 400, map[string]any{"error": "bad_token", "message": "missing token"})
			return
		}
		var td tokenData
		if err := json.Unmarshal([]byte(raw), &td); err != nil {
			s.writeJSON(w, 400, map[string]any{"error": "bad_token", "message": err.Error()})
			return
		}
		if len(td.AccessToken) < 50 {
			s.writeJSON(w, 400, map[string]any{"error": "bad_token", "message": "missing access_token"})
			return
		}
		if strings.TrimSpace(td.RefreshToken) == "" {
			s.writeJSON(w, 400, map[string]any{"error": "bad_token", "message": "missing refresh_token"})
			return
		}
		// Validate against the cloud BEFORE touching token.json. A typo must
		// not overwrite a working token and force a full browser login.
		devs, err := fetchDevices(td.AccessToken)
		if err != nil {
			s.writeJSON(w, 400, map[string]any{"error": "bad_token", "message": err.Error()})
			return
		}
		if err := s.tokens.setJSON([]byte(raw)); err != nil {
			s.writeJSON(w, 500, map[string]any{"error": "save_token", "message": err.Error()})
			return
		}
		s.poll.clearAuth()
		s.poll.wake()
		var dev map[string]any
		for _, d := range devs {
			if d["device_type"] == "sl_smartplug" {
				dev = d
				break
			}
		}
		if dev == nil && len(devs) > 0 {
			dev = devs[0]
		}
		model, _ := dev["model"].(string)
		sn, _ := dev["sn"].(string)
		s.writeJSON(w, 200, map[string]any{"ok": true, "model": model, "sn": maskSN(sn)})
	default:
		s.writeJSON(w, 404, map[string]any{"error": "not found"})
	}
}

func (s *appServer) cloudErr(w http.ResponseWriter, err error) {
	if isAuthErr(err) {
		s.writeJSON(w, 401, map[string]any{"error": "cloud_auth", "message": err.Error()})
		return
	}
	s.writeJSON(w, 502, map[string]any{"error": "cloud", "message": err.Error()})
}

func sn() string {
	return env("SUNPLUG_SN", "001636417088")
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(version)
		return
	}
	dataDir := env("TRIM_PKGVAR", env("SUNPLUG_DATA", "./data"))
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		log.Fatal(err)
	}
	st := newStore(filepath.Join(dataDir, "store.json"))
	tokens := newTokenStore(filepath.Join(dataDir, "token.json"))
	cloud := &cloudClient{tokens: tokens, sn: sn()}
	poll := &poller{c: cloud, st: st, interval: st.data.PollInterval, wakeCh: make(chan struct{}, 1)}
	poll.state = pollState{Online: false}
	noAuth := env("SUNPLUG_NO_AUTH", "") == "1"
	auth := newAuth(st, dataDir, noAuth)
	srv := newAppServer(st, tokens, cloud, poll, auth, noAuth)
	go poll.run()

	var ln net.Listener
	var err error
	if dest := os.Getenv("TRIM_APPDEST"); dest != "" {
		sock := filepath.Join(dest, "app.sock")
		_ = os.Remove(sock)
		ln, err = net.Listen("unix", sock)
		if err == nil {
			_ = os.Chmod(sock, 0660)
		}
	} else {
		ln, err = net.Listen("tcp", env("SUNPLUG_LISTEN", ":8099"))
	}
	if err != nil {
		log.Fatal(err)
	}
	if auth.initial != "" {
		log.Printf("initial password: %s", auth.initial)
	}
	log.Printf("sunplug %s listening on %s", version, ln.Addr().String())
	server := &http.Server{
		Handler:           srv.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		if err := server.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("serve: %v", err)
		}
	}()
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
	<-ch
	st.Save()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = server.Shutdown(ctx)
}
