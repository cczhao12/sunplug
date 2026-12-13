# SunPlug Lite

向日葵 **C2-BLE-V3** 插座的 fnOS 原生控制页：开关、实时功率/电压/电流、今日/本周/本月/上月/累计用电、按日曲线、定时器、倒计时。

**不需要 Docker**。Go 静态二进制 + fnOS FPK，从桌面 iframe 打开，进程只监听 `app.sock`，不占端口。

> C2-BLE-V3 没有本地 HTTP 接口，所有设备调用走向日葵云端 `slapi.oray.net/plug`。断外网时无法开关/看实时数据（官方 App 同样）；已写入插座的定时器仍会由插座本地执行。

## 安装

1. 从 GitHub Actions 的 `sunplug-fpk` artifact 下载 `sunplug_0.1.<run>_x86.fpk`。
2. fnOS 应用中心 → 手动安装 → 选择 FPK。
3. 首次启动的访问密码写在：
   - `/vol1/@appdata/sunplug/initial_password.txt`，或
   - `${TRIM_PKGVAR}/sunplug.log` 里的 `initial password:`。
4. 从 fnOS 桌面打开「插座控制」，输入密码。
5. 设置页导入 Oray token（见下）。

## Oray token

本应用不在 FPK 里内置任何账号 token。首次使用或刷新失败后：

1. 浏览器登录 `https://login.oray.com`（密码 → 滑块 → 短信）；
2. 同一浏览器打开 `https://user-api-v2.oray.com/authorization/session-token`；
3. 复制整段 JSON，粘贴到应用「设置 → 导入 Token」。

程序会自动用 `refresh_token` 调
`POST https://auth-v2.oray.com/authorize/refreshing`（`X-ClientID: kwqlei7e9o5SvHGLNoCW`）续期，并轮换 token；正常情况下不需要再登录。

## 本地构建

需要 Go 1.23+ 和 `fnpack`（脚本会自动下载到 `build/fnpack`）：

```sh
bash scripts/build.sh 0.1.0 amd64
```

产物：`build/sunplug_0.1.0_x86.fpk`。

## GitHub Actions

push 到 `main` 或手动触发 `build-fpk`，会：

- `gofmt` / `go vet`
- 编译 `linux/amd64` 静态二进制
- 用 `fnpack` 打包未签名 FPK（自用）
- 上传 `sunplug-fpk` artifact

## 数据与安全

- 数据目录：`${TRIM_PKGVAR}`（通常 `/vol1/@appdata/sunplug`）
  - `store.json`：配置、7 天采样、小时电量（600）
  - `token.json`：Oray token（600）
  - `initial_password.txt`：首次密码（600）
- 访问密码 PBKDF2-SHA256 存 `store.json`；cookie `HttpOnly` + `SameSite=Lax`。
- SN 只显示前后 4 位；日志不打印 token/密码。
- FPK 以 `run-as=root` 启动 `cmd/main`，随即 `setpriv` 降权到应用用户；进程只写 `TRIM_PKGVAR`，只监听 `TRIM_APPDEST/app.sock`。

## 已知限制

- 云端控制；断网不可用（官方 App 同样）。
- 定时器 `repeat` 位序按 **bit0=周日 … bit6=周六** 推断；若实际动作星期不符，改 `web/app.js` 的位序。
- 统计从部署开始，本地 10 秒采样积分；可在设置里填“累计基线 kWh”。
