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
	// 部分固件只回 enable（这正是 add 时我们传的字段），只读 enabled 会把
	// 启用中的定时器全显示成“已停用”，看门狗也不会武装。读完归一到 Enabled。
	Enable *int `json:"enable,omitempty"`
}

// idStr 把云端返回的 timer_id 转成请求要的字符串。
// 不能用 fmt.Sprint：float64 会变成 1.234567e+06。
func idStr(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case float64:
		return strconv.FormatInt(int64(x), 10)
	case json.Number:
		return x.String()
	}
	return fmt.Sprint(v)
}

func localOffsetMin() int {
	_, sec := time.Now().In(loc).Zone()
	return sec / 60
}

func rotR1(mask int) int {
	return ((mask >> 1) | ((mask & 1) << 6)) & 127
}

func rotL1(mask int) int {
	return ((mask << 1) | ((mask >> 6) & 1)) & 127
}

// Oray 的 plug_timer_get/add 用 UTC 分钟和 UTC 星期位；官方 App 显示时
// 加设备时区偏移。这里在本地时间和云端 UTC 之间转换，跨天时同步旋转
// repeat 位。
func localToCloud(timeMin, repeat int) (int, int) {
	t := timeMin - localOffsetMin()
	if t < 0 {
		t += 1440
		repeat = rotR1(repeat)
	} else if t >= 1440 {
		t -= 1440
		repeat = rotL1(repeat)
	}
	return t, repeat & 127
}

func cloudToLocal(timeMin, repeat int) (int, int) {
	t := timeMin + localOffsetMin()
	if t >= 1440 {
		t -= 1440
		repeat = rotL1(repeat)
	} else if t < 0 {
		t += 1440
		repeat = rotR1(repeat)
	}
	return t, repeat & 127
}

type countdownData struct {
	Count     int            `json:"count"`
	Total     int            `json:"total"`
	Action    int            `json:"action"`
	SampledAt int64          `json:"sampled_at"`
	HasRemain bool           `json:"-"` // 云端这次是否真的给了 remain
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

func (c *cloudClient) ledAndPower() (bool, int, error) {
	m, err := c.info()
	if err != nil {
		return false, 0, err
	}
	return int(num(m["led_ind"])) == 1, int(num(m["def_stat"])), nil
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
			if t.Enable != nil {
				t.Enabled = *t.Enable
				t.Enable = nil
			}
			t.Time, t.Repeat = cloudToLocal(t.Time, t.Repeat)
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
	cloudTime, cloudRepeat := localToCloud(timeMin%1440, repeat&127)
	payload, _ := json.Marshal(map[string]int{
		"time": cloudTime, "repeat": cloudRepeat, "enabled": en, "action": action,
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

func (c *cloudClient) timerDel(id string) error {
	_, err := c.call("plug_timer_del", url.Values{"index": {"0"}, "timer_id": {id}})
	return err
}

func isResult9(err error) bool {
	var ce *cloudError
	return errors.As(err, &ce) && strings.Contains(ce.msg, "result=9")
}

func (c *cloudClient) findTimer(id string) (timerItem, int, bool, error) {
	items, err := c.timers()
	if err != nil {
		return timerItem{}, -1, false, err
	}
	for i, t := range items {
		if idStr(t.TimerID) == id {
			return t, i, true, nil
		}
	}
	return timerItem{}, -1, false, nil
}

// timerSetSubmit 只负责提交改写，不做回读。
// 实测只有 timerJSON 形态真正被固件接受（平铺形态会把 time 写成 00:00）。
func (c *cloudClient) timerSetSubmit(t timerItem, timeMin, repeat, action, en int) error {
	sid := idStr(t.TimerID)
	payload, _ := json.Marshal(map[string]any{
		"time": timeMin, "repeat": repeat, "enable": en, "action": action,
	})
	_, err := c.call("plug_timer_set", url.Values{
		"index": {"0"}, "timer_id": {sid}, "timer": {string(payload)},
	})
	return err
}

// clearTimer 把定时器时间清零：固件只允许删 time=0 的条目，
// 所以“删除”的正确顺序是先清零、再删除（这也解释了界面先跳 00:00）。
func (c *cloudClient) clearTimer(t timerItem) error {
	return c.timerSetSubmit(t, 0, 0, 0, 0)
}

// rewriteTimer 启用/停用。提交成功即返回，回读交给调用方短暂确认，
// 不再叠加多种写法（之前那样会把 time 写坏、也拖慢到好几秒）。
func (c *cloudClient) rewriteTimer(t timerItem, enabled bool) error {
	en := 0
	if enabled {
		en = 1
	}
	return c.timerSetSubmit(t, t.Time, t.Repeat, t.Action, en)
}

// verifyTimer 回读校验：优先按 id 找，找不到再按 时间+星期+启用 匹配
// （部分固件写操作会重建条目并换掉 timer_id）。
func (c *cloudClient) verifyTimer(sid string, timeMin, repeat, en int) error {
	items, err := c.timers()
	if err != nil {
		return err
	}
	for _, it := range items {
		if sid != "" && idStr(it.TimerID) != sid {
			continue
		}
		if it.Time == timeMin && it.Repeat == repeat && it.Enabled == en {
			return nil
		}
	}
	if sid != "" {
		for _, it := range items {
			if it.Time == timeMin && it.Repeat == repeat && it.Enabled == en {
				return nil
			}
		}
	}
	return fmt.Errorf("回读未生效")
}

func (c *cloudClient) timerPos(sid string) (int, bool) {
	items, err := c.timers()
	if err != nil {
		return 0, false
	}
	for i, it := range items {
		if idStr(it.TimerID) == sid {
			return i, true
		}
	}
	return 0, false
}

// verifyTimerWait 云端写后有同步延迟，带等待地回读，最多约 1.2 秒。
// 超过这个仍看不到变化说明是云端同步慢，调用方按“已提交”处理，不再重写。
func (c *cloudClient) verifyTimerWait(sid string, timeMin, repeat, en int) error {
	var last error
	for _, d := range []time.Duration{200 * time.Millisecond, 400 * time.Millisecond, 600 * time.Millisecond} {
		time.Sleep(d)
		if last = c.verifyTimer(sid, timeMin, repeat, en); last == nil {
			return nil
		}
	}
	return last
}

func (c *cloudClient) rawTimersBrief() string {
	items, err := c.timers()
	if err != nil {
		return "读取失败:" + err.Error()
	}
	b, _ := json.Marshal(items)
	out := string(b)
	if len(out) > 700 {
		out = out[:700] + "…"
	}
	return out
}

// retryTimerFix 在后台补做云端同步慢时没完成的写操作，最多重试 3 轮。
func (s *appServer) retryTimerFix(sid, kind string, enabled bool) {
	for _, d := range []time.Duration{4 * time.Second, 9 * time.Second, 18 * time.Second} {
		time.Sleep(d)
		var pending bool
		var err error
		switch kind {
		case "delete":
			pending, err = s.cloud.delTimer(sid)
		default:
			_, pending, err = s.cloud.setTimerEnabled(sid, enabled)
		}
		if err == nil && !pending {
			if items, e := s.cloud.timers(); e == nil {
				s.poll.setTimers(items)
			}
			return
		}
	}
}

// delTimer 直接删。旧固件对停用条目可能返回 result=9，才做一次受控的
// enable→delete；若仍失败则再停用，避免留下 00:00 生效规则。
func (c *cloudClient) delTimer(id any) (bool, error) {
	sid := idStr(id)
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		_, err := c.call("plug_timer_del", url.Values{"index": {"0"}, "timer_id": {sid}})
		if err == nil {
			return false, nil
		}
		last = err
		if !isResult9(err) {
			return false, err
		}
		time.Sleep(300 * time.Millisecond)
	}
	if isResult9(last) {
		// result=9 can also mean the id is already gone. Treat that as success.
		if items, e := c.timers(); e == nil {
			found := false
			for _, it := range items {
				if idStr(it.TimerID) == sid {
					found = true
					break
				}
			}
			if !found {
				return false, nil
			}
		}
		_, _ = c.call("plug_timer_set", url.Values{
			"index": {"0"}, "timer_id": {sid}, "enabled": {"1"},
		})
		if _, err := c.call("plug_timer_del", url.Values{
			"index": {"0"}, "timer_id": {sid},
		}); err == nil {
			return false, nil
		}
		_, _ = c.call("plug_timer_set", url.Values{
			"index": {"0"}, "timer_id": {sid}, "enabled": {"0"},
		})
		return false, &cloudError{"定时器停用且云端拒绝删除；已尝试停用，请在官方 App 删除"}
	}
	return false, last
}

func (c *cloudClient) setTimerEnabled(id any, enabled bool) (any, bool, error) {
	sid := idStr(id)
	items, err := c.timers()
	if err != nil {
		return nil, false, err
	}
	var found *timerItem
	for i := range items {
		if idStr(items[i].TimerID) == sid {
			found = &items[i]
			break
		}
	}
	if found == nil {
		return nil, false, &cloudError{"定时器已不存在，请刷新列表"}
	}
	current := found.Enabled == 1
	if current == enabled {
		return found.TimerID, false, nil
	}
	// plug_timer_set 会把 time 重置为 00:00；删除 + 按原参数重新添加才能
	// 保留时间。timer_id 会变，前端随后重新拉列表。
	if _, err := c.delTimer(found.TimerID); err != nil {
		return nil, false, err
	}
	newID, err := c.addTimer(found.Time, found.Repeat, found.Action, enabled)
	if err != nil {
		_, _ = c.addTimer(found.Time, found.Repeat, found.Action, current)
		return nil, false, err
	}
	return newID, false, nil
}

func (c *cloudClient) countdown() (countdownData, error) {
	m, err := c.call("plug_cntdown_get", url.Values{"index": {"0"}})
	if err != nil {
		return countdownData{}, err
	}
	total := int(num(m["count"]))
	cd := countdownData{Total: total, Action: int(num(m["action"])), Raw: m}
	if v, ok := m["remain"]; ok {
		cd.Count = int(num(v))
		cd.HasRemain = true
	}
	return cd, nil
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
	DefStat       *int    `json:"def_stat"`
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
	cdAction   int
	cdDeadline time.Time // 倒计时本地判定的到点时刻
	cdMute     time.Time // 到点后的一小段静默期，忽略云端还在报的旧剩余量
	wakeCh     chan struct{}
	lastCmd    time.Time
	syncTarget *bool
	syncSince  time.Time
	ledTS      time.Time
	ledHold    time.Time // 刚设置过 LED，这段时间内不接受与本地不一致的回读
	timerAts   []time.Time
	timerTS    time.Time
	fastUntil  time.Time // 计划事件到点后的快速回读窗口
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

// countdownLeftLocked 按本地时钟折算此刻的剩余秒数。
func (p *poller) countdownLeftLocked(now time.Time) int {
	if p.cd.Count <= 0 || p.cdTS.IsZero() {
		return 0
	}
	left := p.cd.Count - int(now.Sub(p.cdTS)/time.Second)
	if left < 0 {
		left = 0
	}
	return left
}

// getCountdown 返回“此刻”的倒计时。云端 remain 只在拉取那一刻有效，
// 直接把上次采样的值发给前端，UI 会按采样间隔一个台阶一个台阶地跳；
// 这里按 cdTS 现算，并把 sampled_at 一起更新，前端插值才是连续的。
func (p *poller) getCountdown() countdownData {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	cd := p.cd
	cd.Count = p.countdownLeftLocked(now)
	cd.SampledAt = now.Unix()
	return cd
}

func (p *poller) setCountdown(cd countdownData) { p.armCountdown(cd, false) }

// setCountdownExact 用于“刚由本端创建/取消”的倒计时：云端返回的就是权威值，
// 不做单调收敛，否则紧接着取消再新建会被上一段的剩余量压住。
func (p *poller) setCountdownExact(cd countdownData) { p.armCountdown(cd, true) }

// armCountdown 记录云端倒计时，并做两件事：
//  1. 同一段倒计时内剩余秒数只减不增——云端 remain 的粒度和时效都不稳定
//     （偶尔缺失、偶尔回到满值），直接照抄会让 UI 反复回跳；
//  2. 记下本地到点时刻，到点由 poller 主动回读开关状态。
func (p *poller) armCountdown(cd countdownData, exact bool) {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()

	if exact {
		p.cdMute = time.Time{}
	}
	// 刚在本地判过点：云端还在报旧值，别把它又当成一段新倒计时。
	if p.cdMute.After(now) && cd.Count > 0 {
		cd.Count, cd.Total = 0, 0
	}
	prevLeft := p.countdownLeftLocked(now)
	if !cd.HasRemain {
		// 云端这次没给 remain：还在跑就沿用本地估算，刚创建就按满值起步。
		// total=0 表示确实没有倒计时，不能拿旧估算把它“复活”。
		switch {
		case prevLeft > 0 && cd.Total > 0:
			cd.Count, cd.Total = prevLeft, p.cd.Total
			cd.Action = p.cd.Action
		case cd.Total > 0:
			cd.Count = cd.Total
		}
	}
	if cd.Count > 0 {
		restarted := exact || prevLeft <= 0 || math.Abs(float64(cd.Total-p.cd.Total)) > 2
		if !restarted && cd.Count > prevLeft+5 {
			// 同一段倒计时里剩余量倒退：沿用本地估算
			cd.Count = prevLeft
			cd.Total = p.cd.Total
			cd.Action = p.cd.Action
		}
		cd.SampledAt = now.Unix()
		p.cd, p.cdTS = cd, now
		p.cdAction = cd.Action
		// 新的一段倒计时（含“取消后再建一个更长的”）必须重置到点时间，
		// 否则会沿用上一段更早的 deadline 提前触发。
		dl := now.Add(time.Duration(cd.Count) * time.Second)
		if restarted || p.cdDeadline.IsZero() || dl.Before(p.cdDeadline) {
			p.cdDeadline = dl
		}
		return
	}
	cd.SampledAt = now.Unix()
	p.cd, p.cdTS = cd, now
	p.cdDeadline = time.Time{}
}

// setTimers 记下定时器下一次到点的时刻，用来在到点前后主动回读状态。
// 只按“每天的这个时间”算，不依赖 repeat 位序（位序还没和官方 App 对齐）：
// 多回读一次最多浪费一个请求，点错状态才是真问题。
func (p *poller) setTimers(items []timerItem) {
	now := time.Now().In(loc)
	ats := make([]time.Time, 0, len(items))
	for _, t := range items {
		if t.Enabled != 1 {
			continue
		}
		m := ((t.Time % 1440) + 1440) % 1440
		at := time.Date(now.Year(), now.Month(), now.Day(), m/60, m%60, 0, 0, loc)
		if !at.After(now.Add(2 * time.Second)) {
			at = at.Add(24 * time.Hour)
		}
		ats = append(ats, at)
	}
	p.mu.Lock()
	p.timerAts = ats
	p.timerTS = now
	p.mu.Unlock()
}

func (p *poller) timersDue(d time.Duration) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return time.Since(p.timerTS) >= d
}

func (p *poller) touchTimers() {
	p.mu.Lock()
	p.timerTS = time.Now()
	p.mu.Unlock()
}

// takeDueEvent 处理“插座自己动作”的计划事件（倒计时到点、定时器到点）。
// 返回 fired 时调用方要立刻重新回读状态，而不是等下一个轮询周期：
// 这类动作没有 HTTP 请求进来，不主动看就只能等 10 秒后的轮询。
func (p *poller) takeDueEvent() (fired bool, action int, known bool) {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.cdDeadline.IsZero() && !now.Before(p.cdDeadline) {
		action = p.cdAction
		p.cdDeadline = time.Time{}
		p.cdMute = now.Add(30 * time.Second)
		p.cd, p.cdTS = countdownData{}, now
		p.fastUntil = now.Add(15 * time.Second)
		return true, action, true
	}
	for i := range p.timerAts {
		if now.Before(p.timerAts[i]) {
			continue
		}
		for !p.timerAts[i].After(now) {
			p.timerAts[i] = p.timerAts[i].Add(24 * time.Hour)
		}
		p.fastUntil = now.Add(15 * time.Second)
		fired = true
	}
	return fired, 0, false
}

// nextWait 决定这一轮之后睡多久：事件到点前后用 1 秒间隔，其他时候按轮询间隔，
// 但如果下一个计划事件比轮询间隔更近，就提前醒一次。
func (p *poller) nextWait(interval int) time.Duration {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if now.Before(p.fastUntil) {
		return time.Second
	}
	wait := time.Duration(interval) * time.Second
	next := time.Time{}
	if !p.cdDeadline.IsZero() {
		next = p.cdDeadline
	}
	for _, at := range p.timerAts {
		if next.IsZero() || at.Before(next) {
			next = at
		}
	}
	if !next.IsZero() {
		if d := next.Sub(now); d > 0 && d < wait {
			if d < 500*time.Millisecond {
				d = 500 * time.Millisecond
			}
			wait = d
		}
	}
	return wait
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

// beginSync 进入“等云端追上目标”的状态：UI 立刻显示目标值，
// 在 syncWindow 内保留目标，直到回读一致或窗口到期。
func (p *poller) beginSync(on bool) {
	now := time.Now()
	p.mu.Lock()
	v := on
	p.state.On = &v
	p.state.Online = true
	p.state.Syncing = true
	p.state.LastUpdate = now.Unix()
	p.lastCmd = now // 作废在途的旧轮询结果
	p.syncTarget = &v
	p.syncSince = now
	p.mu.Unlock()
	// 兜底：poller 卡住时也要能退出同步态
	time.AfterFunc(syncWindow, func() { p.clearSyncing(on) })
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

// setLED 记录“本地刚设置成功”的 LED 状态，并把回读计时和保持窗口推后，
// 避免云端缓存还没更新时把用户刚拨的开关弹回去。
func (p *poller) setLED(on bool) {
	now := time.Now()
	p.mu.Lock()
	v := on
	p.state.LED = &v
	p.ledTS = now
	p.ledHold = now.Add(60 * time.Second)
	p.mu.Unlock()
}

func (p *poller) setPowerMemory(v int) {
	p.mu.Lock()
	x := v
	p.state.DefStat = &x
	p.mu.Unlock()
}

func (p *poller) ledDue(d time.Duration) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return time.Since(p.ledTS) >= d
}

func (p *poller) touchLED() {
	p.mu.Lock()
	p.ledTS = time.Now()
	p.mu.Unlock()
}

func (p *poller) acceptLED(on bool) {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if now.Before(p.ledHold) && p.state.LED != nil && *p.state.LED != on {
		p.ledTS = now // 刚设置过，这个值大概率是云端缓存
		return
	}
	v := on
	p.state.LED = &v
	p.ledTS = now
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

			ts := time.Now().Unix()
			// 云端还没追上目标，且仍在同步窗口内：保留目标状态继续等。
			if syncing && target != nil && on != *target && time.Since(since) < syncWindow {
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
				p.mu.Unlock()
				// 窗口前段密集重试，之后改用正常间隔，别把云端打爆。
				wait := time.Duration(interval) * time.Second
				if time.Since(since) < 3*time.Second {
					wait = 300 * time.Millisecond
				}
				p.sleepOrWake(wait)
				continue
			}

			// 已确认，或窗口到期：以云端回读为准（不再留着乐观值假装成功）。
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
		// 倒计时/定时器到点是插座自己动作，不会有任何请求进来；这里主动回读一次。
		if fired, action, known := p.takeDueEvent(); fired {
			if known {
				p.beginSync(action == 1)
			}
			continue
		}
		if p.countdownDue(30 * time.Second) {
			if cd, err := p.c.countdown(); err == nil {
				p.setCountdown(cd)
			}
		}
		if p.timersDue(5 * time.Minute) {
			if items, err := p.c.timers(); err == nil {
				p.setTimers(items)
			} else {
				p.touchTimers()
			}
		}
		if p.ledDue(30 * time.Second) {
			if led, def, err := p.c.ledAndPower(); err == nil {
				p.acceptLED(led)
				p.setPowerMemory(def)
			} else {
				p.touchLED()
			}
		}
		p.sleepOrWake(p.nextWait(interval))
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
		case "/api/toggle", "/api/timers", "/api/timers/delete", "/api/timers/state",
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
			"def_stat":  st.DefStat,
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
		s.poll.setTimers(items)
		s.writeJSON(w, 200, map[string]any{"items": items})
	case "/api/timers/raw":
		raw, err := s.cloud.call("plug_timer_get", url.Values{"index": {"0"}})
		if err != nil {
			s.cloudErr(w, err)
			return
		}
		s.writeJSON(w, 200, raw)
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
			"led": s.poll.snapshot().LED, "def_stat": s.poll.snapshot().DefStat,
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
		s.poll.beginSync(on)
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
			s.badRequest(w, "repeat 必须是 1–127 的整数位掩码（至少一天）")
			return
		}
		rf, ok := rv.(float64)
		if !ok || rf != math.Trunc(rf) || rf < 1 || rf > 127 {
			s.badRequest(w, "repeat 必须是 1–127 的整数位掩码（至少一天）")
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
		s.poll.setTimers(items)
		enInt := 0
		if enabled {
			enInt = 1
		}
		s.writeJSON(w, 200, map[string]any{"ok": true, "timer_id": id,
			"item": map[string]any{"timer_id": id, "time": int(tf), "repeat": int(rf),
				"action": action, "enabled": enInt}, "items": items})
	case "/api/timers/state":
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
		enabled, ok := m["enabled"].(bool)
		if !ok {
			s.badRequest(w, "enabled 必须是布尔值")
			return
		}
		newID, pending, err := s.cloud.setTimerEnabled(id, enabled)
		if err != nil {
			s.cloudErr(w, err)
			return
		}
		items, _ := s.cloud.timers()
		s.poll.setTimers(items)
		if pending {
			go s.retryTimerFix(idStr(id), "state", enabled)
			s.writeJSON(w, 202, map[string]any{"ok": true, "pending": true,
				"message": "已提交，云端同步中…", "timer_id": newID, "items": items})
			return
		}
		s.writeJSON(w, 200, map[string]any{"ok": true, "timer_id": newID, "items": items})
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
		pending, err := s.cloud.delTimer(id)
		if err != nil {
			s.cloudErr(w, err)
			return
		}
		items, _ := s.cloud.timers()
		s.poll.setTimers(items)
		if pending {
			go s.retryTimerFix(idStr(id), "delete", false)
			s.writeJSON(w, 202, map[string]any{"ok": true, "pending": true,
				"message": "已清零并提交删除，云端同步中…", "items": items})
			return
		}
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
		s.poll.setCountdownExact(cd)
		out := s.poll.getCountdown()
		s.writeJSON(w, 200, map[string]any{"ok": true, "count": out.Count, "total": out.Total, "action": out.Action, "sampled_at": out.SampledAt, "raw": out.Raw})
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
		s.poll.setCountdownExact(cd)
		out := s.poll.getCountdown()
		s.writeJSON(w, 200, map[string]any{"ok": true, "count": out.Count, "total": out.Total, "action": out.Action, "sampled_at": out.SampledAt, "raw": out.Raw})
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
