# SunPlug Lite

向日葵 **C2-BLE-V3** 插座的 fnOS 原生控制页：开关、实时功率/电压/电流、今日/本周/本月/上月/累计用电、按日/按小时曲线、定时器、倒计时、**LED 指示灯开关**。

**不需要 Docker**。Go 静态二进制 + fnOS FPK，从桌面 iframe 打开，进程只监听 `app.sock`，不占端口。

> C2-BLE-V3 没有本地 HTTP 接口，所有设备调用走向日葵云端 `slapi.oray.net/plug`。断外网时无法开关/看实时数据（官方 App 同样）；已写入插座的定时器仍会由插座本地执行。

## 安装

1. 从 GitHub Actions 的 `sunplug-fpk` artifact 下载 `sunplug_0.1.<run>_x86.fpk`。
2. fnOS 应用中心 → 手动安装 → 选择 FPK。
3. 从 fnOS 桌面打开「插座控制」。
   FPK 版**不设应用密码**（`cmd/main` 设置 `SUNPLUG_NO_AUTH=1`），谁能使用由 fnOS 的应用访问权限控制。
4. 设置页导入 Oray token（见下）。

## Oray token

本应用不在 FPK 里内置任何账号 token。首次使用或刷新失败后：

1. 浏览器登录 `https://login.oray.com`（密码 → 滑块 → 短信）；
2. 同一浏览器打开 `https://user-api-v2.oray.com/authorization/session-token`；
3. 复制整段 JSON，粘贴到应用「设置 → 导入 Token」。

程序会自动用 `refresh_token` 调
`POST https://auth-v2.oray.com/authorize/refreshing`（`X-ClientID: kwqlei7e9o5SvHGLNoCW`）续期，并轮换 token；正常情况下不需要再登录。

导入时会先用新 token 调 `fetchDevices` 校验，**通过后才写 `token.json`**；校验失败返回 400，不会覆盖正在使用的 token。刷新响应只覆盖非空字段，避免响应缺字段时丢掉 `refresh_token`；刷新尝试有 60 秒节流。

## LED 指示灯

设置页有「LED 指示灯」开关：

- 读取：`get_plug_info.led_ind`（1/0）；
- 设置：`set_plug_led&enabled=0/1`；
- UI 先乐观切换，poller 每 30 秒回读一次；失败会恢复原状态。

## 倒计时

后端 `/api/state` 里的 `countdown` 带 `sampled_at`（云端采样的 Unix 秒）。前端用它计算剩余时间，不会在每次刷新状态时把基准重置成最新 `server_time`：

- 开始/取消先乐观显示，云端确认后校准；
- 请求进行中忽略 5 秒轮询的旧倒计时，避免把新设置覆盖掉；
- 点“刷新”不会回到最初设定值；到 0 后显示“无进行中的倒计时”。

## 断电记忆

设置页和主卡片显示断电记忆状态（只读）：

- `get_plug_info.def_stat = 0` → 关闭
- `get_plug_info.def_stat = 2` → 开启

设置本身需要 Oray 开放平台 `app_key`/签名，当前应用没有该凭据，所以不提供控制开关。

## 本地构建

需要 Go 1.23+ 和 `fnpack`（脚本会自动下载到 `build/fnpack`）：

```sh
bash scripts/build.sh 0.1.21 amd64
```

产物：`build/sunplug_0.1.21_x86.fpk`。

## GitHub Actions

push 到 `main` 或手动触发 `build-fpk`，会：

- `gofmt` / `go vet`
- 编译 `linux/amd64` 静态二进制
- 用 `fnpack` 打包未签名 FPK（自用）
- 上传 `sunplug-fpk` artifact

## 数据与安全

- 数据目录：`${TRIM_PKGVAR}`（通常 `/vol1/@appdata/sunplug`）
  - `store.json`：配置、最近 90 天小时电量、`total_wh` 累计（600）
  - `token.json`：Oray token（600）
  - `store.json.bad`：若启动时发现 `store.json` 损坏，会把原文件改名保留在这里，不会静默覆盖
  - `initial_password.txt`：仅在未设置 `SUNPLUG_NO_AUTH=1` 直接运行二进制时生成
- 写入使用临时文件 + `fsync` + rename；异常断电不会留下半截 JSON。
- 落盘策略：**只在电量有变化时写**，最多每 **30 分钟**一次；插座关着/0 W 时 `store.json` 不写。正常退出会刷盘；硬崩溃最多丢 30 分钟电量。90 天前的小时桶会裁剪，`total_wh` 保留累计。
- 稳态写入：约 **3.2 MB/天**（90 天小时桶 ~65 KB × 48 次/天；token 另计 ~0.05–0.15 MB/天），远低于 8 MB/天。所有应用数据都在 `/vol1`，不写 fnOS 系统分区。
- FPK 版由 fnOS 应用访问权限控制，不设应用密码；Docker 版仍使用访问密码（PBKDF2-SHA256 + HttpOnly cookie）。
- SN 只显示前后 4 位；日志不打印 token/密码。
- FPK 以 `run-as=root` 启动 `cmd/main`，随即 `setpriv` 降权到应用用户；进程只写 `TRIM_PKGVAR`，只监听 `TRIM_APPDEST/app.sock`。

## 已知限制

- 云端控制；断网不可用（官方 App 同样）。
- 定时器 `repeat` 位序按 **bit0=周日 … bit6=周六** 推断；若实际动作星期不符，改 `web/app.js` 的位序。
- 新建 `timer` JSON 必须用 **`enabled`** 字段；云端会忽略 `enable`，静默创建 00:00 的停用定时器。
- 新建默认勾选全部星期，`repeat` 必须 1–127；`repeat=0` 会被拒绝。
- 云端定时器用 **UTC 分钟 + UTC 星期位**；前端/API 用本地时间。跨 08:00 边界时同时旋转 `repeat` 星期位（本地周一 04:08 → 云端周日 20:08）。
- 启用/停用不使用 `plug_timer_set`（它会把 time 重置为 00:00），而是删除后按原 time/repeat/action 重新添加；timer_id 会变。
- 删除先直接 `plug_timer_del`；仅 `result=9` 才做一次受控 enable→delete，失败会再停用，避免 00:00 规则生效。
- 前端增删/启停乐观更新；云端请求后台完成，再拉真实列表校准。
- 云端写接口回 nil 后 `plug_timer_get` 有同步延迟（数秒），因此写操作提交成功即返回 202 + `pending`，前端轮询刷新，不再阻塞等待。
- 设备 SN 默认 `001636417088`，可用 `SUNPLUG_SN` 覆盖；当前仍按单设备设计。
- 统计从部署开始，本地 10 秒采样积分；可在设置里填“累计基线 kWh”。
- 小时曲线保留最近 90 天；更早的只计入 `total_wh` 累计，不再逐日展示。
- 硬崩溃（断电/强杀）最多丢 30 分钟电量；正常停止/升级会 `Save()` 刷盘。
- LED 开关依赖设备固件支持 `set_plug_led`；若某型号不响应，界面会显示失败并恢复原状态。
