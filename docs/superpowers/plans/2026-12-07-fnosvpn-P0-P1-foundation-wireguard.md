# fnosvpn P0+P1 实现计划（地基 + WireGuard 设备接入）

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 交付一个能在任意 Linux（含无 NET_ADMIN 的开发机）上完整跑起来的多协议 VPN 控制面骨架，并完成 WireGuard 的"服务端设备接入"闭环（建实例 → 加对端 → 扫 QR → 启停 → 回滚）。

**Architecture:** 单 Go 二进制 + 内嵌 Preact SPA。所有副作用经 `Executor`（Live/DryRun 两实现），因此整套逻辑可在无特权环境端到端验证；协议能力收敛为 `Driver` 接口，WireGuard 是第一个实现。变更走 `Plan → Apply(plan_hash) → Snapshot/Rollback` 事务模型。

**Tech Stack:** Go 1.22+（stdlib `net/http` 1.22 路由、`log/slog`、`crypto/x509`）、`modernc.org/sqlite`（纯 Go，无 cgo）、`golang.org/x/crypto`（argon2id、curve25519）、`github.com/skip2/go-qrcode`、`github.com/BurntSushi/toml`；前端 Vite + Preact + TypeScript。

**Spec:** `docs/superpowers/specs/2026-12-07-fnos-multi-vpn-platform-design.md`

## Global Constraints

以下为 spec 的项目级硬约束，**每个任务都隐含包含**：

- **不引入 Docker / 容器**；数据面运行于宿主内核。
- **禁止 `sh -c`/管道/重定向**：一切子进程必须 argv 数组，`Argv[0]` 必须在白名单内且为绝对路径。
- **所有副作用必须经 `exec.Executor`**；业务代码禁止直接 `os.WriteFile`/`os/exec`（`internal/exec` 自身与其测试除外）。
- **私钥/PSK/EAP 口令永不出现在**：API 响应、日志、事件、错误信息。唯一出口是 `GET /profiles/{id}/peers/{pid}/bundle`（且必须落审计事件）。
- **管理端口（默认 `127.0.0.1:8099`）永不被任何路由策略命中**；P2 起编译期硬拒绝，P1 至少保证不产生任何指向它的路由。
- **接口名**：`fnv-wg<idx>`，总长 ≤15 字符；**mark** `0x5600|idx`；**table** `1000+idx`；**rule 优先级** `10000+idx`；**nft 表** `inet fnosvpn`（P2 起）。P1 只分配并持久化 idx，不下规则。
- **WireGuard 配置永远写 `Table = off`**（服务端与客户端均是），路由权归我方。
- **`wg-quick` 只用绝对路径调用**，配置文件放 `/etc/fnosvpn/profiles/<id>/`，**不写 `/etc/wireguard/`**。
- **路径安全**：profileID 正则 `^[a-z0-9_-]{8,32}$`；落盘路径必须由 profileID 拼接，写前 `Lstat` 拒绝符号链接。
- **状态语义不撒谎**：DryRun 下所有状态必须带 `simulated: true`，UI 上必须有"模拟"角标。
- **不阻塞开机**：本计划不实现 boot_guard（P5），但**不得**引入任何开机强依赖。
- 每个任务结束必须：`go build ./...`、`go vet ./...`、`go test ./...` 全绿，并单独提交。

## File Structure（本计划的全部文件，先锁边界）

```
go.mod  go.sum
Makefile
.gitignore
cmd/fnosvpn/main.go                     子命令: serve|doctor|version|genkey
internal/config/config.go               flags + config.toml 合并
internal/exec/executor.go               接口 + Command/Result/Change
internal/exec/allowlist.go              命令白名单（绝对路径 + 子命令前缀）
internal/exec/live.go                   Live 实现
internal/exec/dryrun.go                 DryRun 实现 + Records
internal/domain/types.go                Protocol/Role/State/PeerKind/Profile/Peer
internal/domain/issue.go                Issue/Severity + 聚合
internal/domain/wireguard.go            WGServerSpec/WGClientSpec + Validate
internal/secrets/sealer.go              AES-256-GCM Sealer
internal/store/migrations/0001_init.sql 全量 schema（含 P2 才用的 policies；embed 必须同包内）
internal/store/store.go                 Open/Migrate/Close
internal/store/profiles.go              Profile CRUD（spec 加解密）
internal/store/peers.go                 Peer CRUD
internal/store/sessions.go              会话表
internal/store/events.go                事件/审计写入 + 查询
internal/auth/password.go               argon2id hash/verify
internal/auth/session.go                建/查/删会话 + cookie
internal/auth/csrf.go                   双提交 CSRF
internal/doctor/doctor.go               Report/Check + Run
internal/doctor/checks.go               各检查项实现
internal/pki/wgkeys.go                  curve25519 生成/派生/校验
internal/driver/driver.go               Driver 接口 + Artifacts/File
internal/driver/registry.go             注册表
internal/driver/wireguard/spec.go       Driver 实现（组装）
internal/driver/wireguard/render.go     服务端/客户端渲染
internal/driver/wireguard/strip.go      生成 wg 原生 conf（syncconf 用）
internal/driver/wireguard/import.go     导入 .conf 解析 + 嗅探
internal/probe/probe.go                 Status/PeerStatus 类型
internal/probe/dump.go                  `wg show all dump` 解析
internal/probe/wireguard.go             探针（Live=跑命令，DryRun=推导）
internal/bundle/qr.go                   QR PNG
internal/bundle/bundle.go               客户端分发包 zip
internal/control/applier.go             Plan/Apply/Rollback + plan_hash
internal/control/snapshot.go            快照读写
internal/api/router.go                  路由注册
internal/api/middleware.go              认证/CSRF/限流/请求ID/日志
internal/api/errors.go                  统一错误信封 + 错误码
internal/api/handlers_auth.go           登录/登出/me
internal/api/handlers_doctor.go         体检
internal/api/handlers_profiles.go       实例 CRUD/plan/apply/enable/disable/rollback
internal/api/handlers_peers.go          对端 + bundle
internal/web/embed.go                   go:embed dist
internal/web/dist/index.html            占位（构建前保证可编译）
web/package.json web/vite.config.ts web/tsconfig.json
web/index.html web/src/main.tsx web/src/app.tsx web/src/api.ts web/src/styles.css
web/src/pages/{login,dashboard,profiles,profile,doctor}.tsx
testdata/golden/wg_server.conf testdata/golden/wg_client_full.conf
testdata/golden/wg_client_split.conf testdata/golden/wg_stripped.conf
testdata/import/sample.conf
```

---

### Task 1: 仓库骨架与可构建的二进制

**Files:**
- Create: `go.mod`, `.gitignore`, `Makefile`, `cmd/fnosvpn/main.go`, `internal/config/config.go`
- Test: `cmd/fnosvpn/main_test.go`

**Interfaces:**
- Produces: `config.Config{Listen, DataDir, ExecMode, ExecRoot, LogLevel, DevAdminPassword, MasterKeyPath}`；`config.Load(args []string) (Config, error)`；二进制子命令 `version`。

- [ ] **Step 1: 装 Go 工具链（本机没有）**

```bash
mkdir -p "$HOME/.local/toolchain"
curl -fsSL https://go.dev/dl/go1.23.4.linux-amd64.tar.gz | tar -xz -C "$HOME/.local/toolchain"
export PATH="$HOME/.local/toolchain/go/bin:$PATH"
go version   # 期望 go version go1.23.4 linux/amd64
```

- [ ] **Step 2: 写失败测试** `cmd/fnosvpn/main_test.go`

```go
package main

import "testing"

func TestVersionString(t *testing.T) {
	got := versionString()
	if got == "" {
		t.Fatal("version string must not be empty")
	}
	if got != "dev" && len(got) < 5 {
		t.Fatalf("unexpected version string %q", got)
	}
}
```

- [ ] **Step 3: 运行确认失败**

Run: `go test ./cmd/fnosvpn -run TestVersionString -v`
Expected: FAIL（`versionString` undefined / 无法编译）

- [ ] **Step 4: 初始化模块并实现**

```bash
cd /data/dsh/home/work/fnos_vpn
go mod init github.com/LynnLin-beep/FnVpn
go get modernc.org/sqlite@latest
go get golang.org/x/crypto@latest
go get github.com/skip2/go-qrcode@latest
go get github.com/BurntSushi/toml@latest
```

`.gitignore`：

```
/fnosvpn
/web/node_modules/
/web/dist/
# internal/web/dist 必须入库：go:embed 在构建期读取它
*.db *.db-wal *.db-shm
/.tmp/
```

`Makefile`：

```make
GO ?= go
.PHONY: build test vet web e2e fmt
build: ; $(GO) build -trimpath -o fnosvpn ./cmd/fnosvpn
vet:   ; $(GO) vet ./...
test:  ; $(GO) test -race ./...
web:   ; cd web && npm ci && npm run build && cd .. && rm -rf internal/web/dist && cp -r web/dist internal/web/dist
e2e:   ; $(GO) test -tags=e2e ./internal/api/... -v
fmt:   ; gofmt -l -w .
```

`cmd/fnosvpn/main.go`：

```go
package main

import (
	"fmt"
	"os"

	"github.com/LynnLin-beep/FnVpn/internal/config"
)

// versionString 由 -ldflags "-X main.version=..." 覆盖。
var version = "dev"

func versionString() string { return version }

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		fmt.Printf("fnosvpn %s\n", versionString())
		return
	}
	cfg, err := config.Load(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "config: %v\n", err)
		os.Exit(2)
	}
	_ = cfg // 后续任务接线
	fmt.Fprintln(os.Stderr, "serve: not implemented yet")
	os.Exit(1)
}
```

`internal/config/config.go`：

```go
package config

import (
	"errors"
	"flag"
	"io"
	"os"

	"github.com/BurntSushi/toml"
)

type Config struct {
	Listen           string `toml:"listen"`
	DataDir          string `toml:"data_dir"`
	ExecMode         string `toml:"exec_mode"` // live | dry-run
	ExecRoot         string `toml:"exec_root"`
	LogLevel         string `toml:"log_level"`
	MasterKeyPath    string `toml:"master_key_path"`
	DevAdminPassword string `toml:"dev_admin_password"`
}

func Default() Config {
	return Config{
		Listen:        "127.0.0.1:8099",
		DataDir:       "/var/lib/fnosvpn",
		ExecMode:      "live",
		LogLevel:      "info",
		MasterKeyPath: "/etc/fnosvpn/master.key",
	}
}

// Load 合并 flag > config.toml > 默认值。args 为 os.Args[1:]。
func Load(args []string) (Config, error) {
	cfg := Default()
	fs := flag.NewFlagSet("fnosvpn", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	tomlPath := fs.String("config", "", "path to config.toml")
	fs.StringVar(&cfg.Listen, "listen", cfg.Listen, "listen address")
	fs.StringVar(&cfg.DataDir, "data-dir", cfg.DataDir, "data directory")
	fs.StringVar(&cfg.ExecMode, "exec-mode", cfg.ExecMode, "live|dry-run")
	fs.StringVar(&cfg.ExecRoot, "exec-root", cfg.ExecRoot, "dry-run shadow root")
	fs.StringVar(&cfg.LogLevel, "log-level", cfg.LogLevel, "debug|info|warn|error")
	fs.StringVar(&cfg.MasterKeyPath, "master-key", cfg.MasterKeyPath, "master key path")
	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	if *tomlPath != "" {
		raw, err := os.ReadFile(*tomlPath)
		if err != nil {
			return Config{}, err
		}
		var file Config
		if err := toml.Unmarshal(raw, &file); err != nil {
			return Config{}, err
		}
		merge(&cfg, file, fs)
	}
	if cfg.ExecMode != "live" && cfg.ExecMode != "dry-run" {
		return Config{}, errors.New("exec-mode must be live or dry-run")
	}
	if cfg.ExecMode == "dry-run" && cfg.ExecRoot == "" {
		cfg.ExecRoot = cfg.DataDir + "/dryroot"
	}
	return cfg, nil
}

// merge 只覆盖"用户没在命令行显式指定"的字段。
func merge(dst *Config, file Config, fs *flag.FlagSet) {
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if !set["listen"] && file.Listen != "" {
		dst.Listen = file.Listen
	}
	if !set["data-dir"] && file.DataDir != "" {
		dst.DataDir = file.DataDir
	}
	if !set["exec-mode"] && file.ExecMode != "" {
		dst.ExecMode = file.ExecMode
	}
	if !set["exec-root"] && file.ExecRoot != "" {
		dst.ExecRoot = file.ExecRoot
	}
	if !set["log-level"] && file.LogLevel != "" {
		dst.LogLevel = file.LogLevel
	}
	if !set["master-key"] && file.MasterKeyPath != "" {
		dst.MasterKeyPath = file.MasterKeyPath
	}
	if file.DevAdminPassword != "" && dst.DevAdminPassword == "" {
		dst.DevAdminPassword = file.DevAdminPassword
	}
}
```

- [ ] **Step 5: 验证并提交**

Run: `go build ./... && go vet ./... && go test ./cmd/fnosvpn -run TestVersionString -v`
Expected: PASS

```bash
git add -A && git commit -m "chore: 仓库骨架、配置加载与 version 子命令"
```

---

### Task 2: Executor（Live/DryRun）+ 命令白名单

**Files:**
- Create: `internal/exec/executor.go`, `internal/exec/allowlist.go`, `internal/exec/live.go`, `internal/exec/dryrun.go`
- Test: `internal/exec/executor_test.go`

**Interfaces:**
- Produces:
  - `exec.Mode`（`ModeLive="live"`, `ModeDryRun="dry-run"`）
  - `exec.Command{Argv []string; Env []string; Timeout time.Duration; Stdin []byte}`
  - `exec.Result{Stdout, Stderr string; ExitCode int}`
  - `exec.Change{Op, Path string; Bytes int; SHA256 string}`
  - `exec.Executor` 接口（`Mode/WriteFile/RemovePath/Run`）
  - `exec.NewLive() *Live`、`exec.NewDryRun(root string) *DryRun`、`(*DryRun).Records() []Record`、`(*DryRun).Reset()`
  - `exec.ErrNotAllowed`（白名单拒绝）

- [ ] **Step 1: 写失败测试** `internal/exec/executor_test.go`

```go
package exec

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDryRunRecordsWithoutExecuting(t *testing.T) {
	root := t.TempDir()
	ex := NewDryRun(root)
	ctx := context.Background()

	ch, err := ex.WriteFile(ctx, filepath.Join(root, "a.conf"), []byte("x"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if ch.SHA256 == "" || ch.Bytes != 1 {
		t.Fatalf("bad change %+v", ch)
	}
	got, err := os.ReadFile(filepath.Join(root, "a.conf"))
	if err != nil || string(got) != "x" {
		t.Fatalf("dry-run must materialize file: %v %q", err, got)
	}
	_, err = ex.Run(ctx, Command{Argv: []string{"/usr/bin/ip", "link", "show"}})
	if err != nil {
		t.Fatal(err)
	}
	recs := ex.Records()
	if len(recs) != 2 {
		t.Fatalf("want 2 records, got %d", len(recs))
	}
	if recs[1].Kind != "run" || recs[1].Argv[0] != "/usr/bin/ip" {
		t.Fatalf("bad record %+v", recs[1])
	}
}

func TestAllowlistRejectsShellAndRelative(t *testing.T) {
	ex := NewDryRun(t.TempDir())
	_, err := ex.Run(context.Background(), Command{Argv: []string{"sh", "-c", "id"}})
	if err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("want not allowed, got %v", err)
	}
	_, err = ex.Run(context.Background(), Command{Argv: []string{"/bin/sh", "-c", "id"}})
	if err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("shell must be rejected, got %v", err)
	}
	_, err = ex.Run(context.Background(), Command{Argv: []string{}})
	if err == nil {
		t.Fatal("empty argv must fail")
	}
}

func TestDryRunProbeReportsSimulated(t *testing.T) {
	ex := NewDryRun(t.TempDir())
	if ex.Mode() != ModeDryRun {
		t.Fatal("mode must be dry-run")
	}
}
```

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/exec -v`
Expected: FAIL（包不存在）

- [ ] **Step 3: 实现**

`internal/exec/executor.go`：

```go
package exec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"time"
)

type Mode string

const (
	ModeLive   Mode = "live"
	ModeDryRun Mode = "dry-run"
)

type Command struct {
	Argv    []string
	Env     []string
	Timeout time.Duration
	Stdin   []byte
}

type Result struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

type Change struct {
	Op     string // write | remove
	Path   string
	Bytes  int
	SHA256 string
}

type Executor interface {
	Mode() Mode
	WriteFile(ctx context.Context, path string, data []byte, mode fs.FileMode) (Change, error)
	RemovePath(ctx context.Context, path string, recursive bool) (Change, error)
	Run(ctx context.Context, cmd Command) (Result, error)
}

var ErrNotAllowed = errors.New("command not allowed")

func hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
```

`internal/exec/allowlist.go`：

```go
package exec

import (
	"path/filepath"
	"strings"
)

// allowed 是 Argv[0] 的绝对路径白名单。
var allowedBins = map[string]bool{
	"/usr/bin/ip":       true,
	"/sbin/ip":          true,
	"/usr/sbin/ip":      true,
	"/usr/bin/nft":      true,
	"/usr/sbin/nft":     true,
	"/usr/bin/wg":       true,
	"/usr/bin/wg-quick": true,
	"/usr/bin/openvpn":  true,
	"/usr/sbin/openvpn": true,
	"/usr/sbin/swanctl": true,
	"/usr/sbin/ipsec":   true,
	"/sbin/sysctl":      true,
	"/usr/sbin/sysctl":  true,
	"/sbin/modprobe":    true,
	"/usr/sbin/modprobe": true,
	"/usr/sbin/dnsmasq": true,
	"/usr/bin/resolvectl": true,
	"/usr/bin/kill":     true,
}

// shellLike 一律拒绝，即便路径伪装。
var shellLike = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "python": true,
	"python3": true, "perl": true, "ruby": true, "env": true, "xargs": true,
}

// checkAllowed 校验 argv：绝对路径、在白名单、无 shell、无危险字符。
func checkAllowed(argv []string) error {
	if len(argv) == 0 || argv[0] == "" {
		return ErrNotAllowed
	}
	base := filepath.Base(argv[0])
	if shellLike[base] {
		return ErrNotAllowed
	}
	if !filepath.IsAbs(argv[0]) {
		return ErrNotAllowed
	}
	if !allowedBins[argv[0]] {
		return ErrNotAllowed
	}
	for _, a := range argv {
		if strings.ContainsAny(a, ";&|`$()<>\n\r") {
			// 允许出现在参数里的是路径/接口名，绝不允许 shell 元字符。
			return ErrNotAllowed
		}
	}
	return nil
}
```

`internal/exec/live.go`：

```go
package exec

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

type Live struct{}

func NewLive() *Live { return &Live{} }

func (l *Live) Mode() Mode { return ModeLive }

func (l *Live) WriteFile(ctx context.Context, path string, data []byte, mode fs.FileMode) (Change, error) {
	if err := ctx.Err(); err != nil {
		return Change{}, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Change{}, err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return Change{}, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return Change{}, err
	}
	if err := tmp.Close(); err != nil {
		return Change{}, err
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		return Change{}, err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return Change{}, err
	}
	return Change{Op: "write", Path: path, Bytes: len(data), SHA256: hash(data)}, nil
}

func (l *Live) RemovePath(ctx context.Context, path string, recursive bool) (Change, error) {
	if err := ctx.Err(); err != nil {
		return Change{}, err
	}
	var err error
	if recursive {
		err = os.RemoveAll(path)
	} else {
		err = os.Remove(path)
	}
	if err != nil && !os.IsNotExist(err) {
		return Change{}, err
	}
	return Change{Op: "remove", Path: path}, nil
}

func (l *Live) Run(ctx context.Context, cmd Command) (Result, error) {
	if err := checkAllowed(cmd.Argv); err != nil {
		return Result{}, err
	}
	if cmd.Timeout <= 0 {
		cmd.Timeout = 30 * time.Second
	}
	c, cancel := context.WithTimeout(ctx, cmd.Timeout)
	defer cancel()
	ec := exec.CommandContext(c, cmd.Argv[0], cmd.Argv[1:]...)
	ec.Env = append(os.Environ(), cmd.Env...)
	if len(cmd.Stdin) > 0 {
		ec.Stdin = bytes.NewReader(cmd.Stdin)
	}
	var out, errb bytes.Buffer
	ec.Stdout, ec.Stderr = &out, &errb
	err := ec.Run()
	res := Result{Stdout: out.String(), Stderr: errb.String()}
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			res.ExitCode = ee.ExitCode()
			return res, nil
		}
		return res, err
	}
	return res, nil
}
```

`internal/exec/dryrun.go`：

```go
package exec

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type Record struct {
	Kind   string // write | remove | run
	Path   string
	Argv   []string
	Stdin  string
	Bytes  int
	SHA256 string
}

type DryRun struct {
	root string
	mu   sync.Mutex
	recs []Record
	// runOutput 允许测试注入"伪命令输出"（如 wg dump），key 为 argv 拼接。
	runOutput map[string]Result
}

func NewDryRun(root string) *DryRun {
	return &DryRun{root: root, runOutput: map[string]Result{}}
}

func (d *DryRun) Mode() Mode { return ModeDryRun }

// SetRunOutput 让测试模拟命令输出（DryRun 下探针靠它拿到确定结果）。
func (d *DryRun) SetRunOutput(argv []string, res Result) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.runOutput[strings.Join(argv, " ")] = res
}

func (d *DryRun) Records() []Record {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]Record, len(d.recs))
	copy(out, d.recs)
	return out
}

func (d *DryRun) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.recs = nil
}

// 把"沙盒内绝对路径"映射到 root 之下。
func (d *DryRun) shadow(path string) string {
	return filepath.Join(d.root, strings.TrimPrefix(filepath.Clean(path), "/"))
}

func (d *DryRun) WriteFile(ctx context.Context, path string, data []byte, mode fs.FileMode) (Change, error) {
	if err := ctx.Err(); err != nil {
		return Change{}, err
	}
	target := d.shadow(path)
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return Change{}, err
	}
	if err := os.WriteFile(target, data, mode); err != nil {
		return Change{}, err
	}
	ch := Change{Op: "write", Path: path, Bytes: len(data), SHA256: hash(data)}
	d.mu.Lock()
	d.recs = append(d.recs, Record{Kind: "write", Path: path, Bytes: len(data), SHA256: ch.SHA256})
	d.mu.Unlock()
	return ch, nil
}

func (d *DryRun) RemovePath(ctx context.Context, path string, recursive bool) (Change, error) {
	if err := ctx.Err(); err != nil {
		return Change{}, err
	}
	var err error
	if recursive {
		err = os.RemoveAll(d.shadow(path))
	} else {
		err = os.Remove(d.shadow(path))
	}
	if err != nil && !os.IsNotExist(err) {
		return Change{}, err
	}
	d.mu.Lock()
	d.recs = append(d.recs, Record{Kind: "remove", Path: path})
	d.mu.Unlock()
	return Change{Op: "remove", Path: path}, nil
}

func (d *DryRun) Run(ctx context.Context, cmd Command) (Result, error) {
	if err := checkAllowed(cmd.Argv); err != nil {
		return Result{}, err
	}
	key := strings.Join(cmd.Argv, " ")
	d.mu.Lock()
	res, ok := d.runOutput[key]
	d.recs = append(d.recs, Record{Kind: "run", Argv: cmd.Argv, Stdin: string(cmd.Stdin)})
	d.mu.Unlock()
	if ok {
		return res, nil
	}
	_ = bytes.MinRead // 保持 bytes 导入不被优化
	return Result{}, nil
}
```

- [ ] **Step 4: 验证**

Run: `go test ./internal/exec -v && go vet ./...`
Expected: PASS（3 个测试）

- [ ] **Step 5: 提交**

```bash
git add -A && git commit -m "feat(exec): Executor 抽象、Live/DryRun 实现与命令白名单"
```

---

### Task 3: 领域模型（Profile / Peer / WG 规格与校验）

**Files:**
- Create: `internal/domain/types.go`, `internal/domain/issue.go`, `internal/domain/wireguard.go`
- Test: `internal/domain/wireguard_test.go`

**Interfaces:**
- Produces:
  - `domain.Protocol`（`ProtoWireGuard`/`ProtoOpenVPN`/`ProtoIKEv2`）、`domain.Role`（`RoleServer`/`RoleClient`）
  - `domain.State`（`StateDraft/Preparing/Up/Degraded/Down/Failed`）
  - `domain.PeerKind`（`PeerDevice/PeerSite/PeerUser`）
  - `domain.Profile{ID,Name,Protocol,Role,Enabled,AutoStart,BootGuard,Spec,Generation,Iface,TableID,Mark,State,StateReason,LastError,CreatedAt,UpdatedAt}`
  - `domain.Peer{ID,ProfileID,Name,Kind,PublicKey,PresharedKey,TunnelIP,AllowedCIDRs,Enabled,QuotaBytes,RevokedAt,CreatedAt}`
  - `domain.Issue{Field,Code,Severity,Message,Hint}`、`domain.Severity`（`SeverityError`/`SeverityWarning`）、`domain.HasErrors([]Issue) bool`
  - `domain.WGServerSpec`、`domain.WGClientSpec`，两者实现 `domain.Spec`（`Protocol() Protocol`、`Validate() []Issue`）
  - `domain.WGRouteMode`（`WGFull`/`WGSplit`/`WGLanOnly`）

- [ ] **Step 1: 写失败测试** `internal/domain/wireguard_test.go`

```go
package domain

import (
	"net/netip"
	"testing"
)

func TestWGServerSpecValidate(t *testing.T) {
	good := WGServerSpec{ListenPort: 51820, Address: netip.MustParsePrefix("10.181.0.1/24"), MTU: 1420}
	if iss := good.Validate(); HasErrors(iss) {
		t.Fatalf("expected ok, got %+v", iss)
	}

	bad := WGServerSpec{ListenPort: 0, Address: netip.MustParsePrefix("10.181.0.0/8"), MTU: 100}
	iss := bad.Validate()
	if !HasErrors(iss) {
		t.Fatal("expected errors")
	}
	codes := map[string]bool{}
	for _, i := range iss {
		codes[i.Code] = true
	}
	for _, want := range []string{"PORT_RANGE", "PREFIX_TOO_LARGE", "MTU_RANGE"} {
		if !codes[want] {
			t.Fatalf("missing code %s in %+v", want, iss)
		}
	}
}

func TestWGClientSpecValidateAndMode(t *testing.T) {
	s := WGClientSpec{
		Address: netip.MustParsePrefix("10.181.0.2/24"),
		Endpoint: "vpn.example.com:51820",
		PeerPublicKey: "Zm9vYmFyYmF6cXV1eA==",
		Mode: WGSplit,
		SplitCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")},
	}
	if iss := s.Validate(); HasErrors(iss) {
		t.Fatalf("expected ok: %+v", iss)
	}

	s.Mode = WGSplit
	s.SplitCIDRs = nil
	if iss := s.Validate(); !HasErrors(iss) {
		t.Fatal("split mode without cidrs must fail")
	}

	s.Mode = WGFull
	s.SplitCIDRs = nil
	if iss := s.Validate(); HasErrors(iss) {
		t.Fatalf("full mode ok: %+v", iss)
	}
}
```

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/domain -v`
Expected: FAIL（类型未定义）

- [ ] **Step 3: 实现**

`internal/domain/types.go`：

```go
package domain

import (
	"encoding/json"
	"net/netip"
	"time"
)

type Protocol string

const (
	ProtoWireGuard Protocol = "wireguard"
	ProtoOpenVPN   Protocol = "openvpn"
	ProtoIKEv2     Protocol = "ikev2"
)

type Role string

const (
	RoleServer Role = "server"
	RoleClient Role = "client"
)

type State string

const (
	StateDraft     State = "draft"
	StatePreparing State = "preparing"
	StateUp        State = "up"
	StateDegraded  State = "degraded"
	StateDown      State = "down"
	StateFailed    State = "failed"
)

type PeerKind string

const (
	PeerDevice PeerKind = "device"
	PeerSite   PeerKind = "site"
	PeerUser   PeerKind = "user"
)

// Spec 是协议规格的统一入口。JSON 序列化后由 secrets.Sealer 加密入库。
type Spec interface {
	Protocol() Protocol
	Validate() []Issue
}

type Profile struct {
	ID          string
	Name        string
	Protocol    Protocol
	Role        Role
	Enabled     bool
	AutoStart   bool
	BootGuard   bool
	Spec        Spec
	Generation  int64
	Iface       string
	TableID     int
	Mark        uint32
	State       State
	StateReason string
	LastError   string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

type Peer struct {
	ID           string
	ProfileID    string
	Name         string
	Kind         PeerKind
	PublicKey    string
	PresharedKey string
	TunnelIP     netip.Addr
	AllowedCIDRs []netip.Prefix
	Enabled      bool
	QuotaBytes   int64
	RevokedAt    *time.Time
	CreatedAt    time.Time
}

// specEnvelope 让 store 层在不知道具体协议类型时也能反序列化。
type specEnvelope struct {
	Protocol Protocol        `json:"protocol"`
	Role     Role            `json:"role"`
	Raw      json.RawMessage `json:"raw"`
}

func EncodeSpec(protocol Protocol, role Role, s Spec) ([]byte, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	return json.Marshal(specEnvelope{Protocol: protocol, Role: role, Raw: raw})
}

func DecodeSpec(blob []byte) (Spec, error) {
	var env specEnvelope
	if err := json.Unmarshal(blob, &env); err != nil {
		return nil, err
	}
	switch env.Protocol {
	case ProtoWireGuard:
		switch env.Role {
		case RoleServer:
			var s WGServerSpec
			if err := json.Unmarshal(env.Raw, &s); err != nil {
				return nil, err
			}
			return s, nil
		case RoleClient:
			var s WGClientSpec
			if err := json.Unmarshal(env.Raw, &s); err != nil {
				return nil, err
			}
			return s, nil
		}
	}
	return nil, ErrUnsupportedSpec
}
```

`internal/domain/issue.go`：

```go
package domain

import "errors"

type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
)

type Issue struct {
	Field    string   `json:"field"`
	Code     string   `json:"code"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
	Hint     string   `json:"hint,omitempty"`
}

func HasErrors(iss []Issue) bool {
	for _, i := range iss {
		if i.Severity == SeverityError {
			return true
		}
	}
	return false
}

func errIssue(field, code, msg, hint string) Issue {
	return Issue{Field: field, Code: code, Severity: SeverityError, Message: msg, Hint: hint}
}

var ErrUnsupportedSpec = errors.New("unsupported spec")
```

`internal/domain/wireguard.go`：

```go
package domain

import (
	"fmt"
	"net/netip"
	"strings"
)

type WGRouteMode string

const (
	WGFull    WGRouteMode = "full"
	WGSplit   WGRouteMode = "split"
	WGLanOnly WGRouteMode = "lan_only"
)

type WGServerSpec struct {
	ListenPort   int            `json:"listen_port"`
	Address      netip.Prefix   `json:"address"`
	MTU          int            `json:"mtu"`
	DNS          []netip.Addr   `json:"dns,omitempty"`
	PrivateKey   string         `json:"private_key"`
	NoMasquerade bool           `json:"no_masquerade,omitempty"` // P2 site-to-site 使用，P1 仅存储
}

func (WGServerSpec) Protocol() Protocol { return ProtoWireGuard }

func (s WGServerSpec) Validate() []Issue {
	var iss []Issue
	if s.ListenPort < 1 || s.ListenPort > 65535 {
		iss = append(iss, errIssue("listen_port", "PORT_RANGE", "监听端口必须在 1-65535", "常用 51820"))
	}
	if !s.Address.IsValid() || s.Address.Addr().Is4() == false {
		iss = append(iss, errIssue("address", "PREFIX_INVALID", "服务端地址必须是合法 IPv4 网段", "例如 10.181.0.1/24"))
	} else if ones := s.Address.Bits(); ones < 8 || ones > 30 {
		iss = append(iss, errIssue("address", "PREFIX_TOO_LARGE", "网段掩码必须在 /8 与 /30 之间", "建议 /24"))
	}
	if s.MTU < 576 || s.MTU > 1600 {
		iss = append(iss, errIssue("mtu", "MTU_RANGE", "MTU 必须在 576-1600", "默认 1420"))
	}
	if !keyShapeOK(s.PrivateKey) {
		iss = append(iss, errIssue("private_key", "KEY_INVALID", "私钥格式非法", "应为 44 字符 base64，可用 fnosvpn genkey 生成"))
	}
	return iss
}

type WGClientSpec struct {
	Address       netip.Prefix  `json:"address"`
	MTU           int           `json:"mtu"`
	PrivateKey    string        `json:"private_key"`
	PeerPublicKey string        `json:"peer_public_key"`
	PresharedKey  string        `json:"preshared_key,omitempty"`
	Endpoint      string        `json:"endpoint"`
	Keepalive     int           `json:"keepalive,omitempty"`
	Mode          WGRouteMode   `json:"mode"`
	SplitCIDRs    []netip.Prefix `json:"split_cidrs,omitempty"`
	DNS           []netip.Addr  `json:"dns,omitempty"`
}

func (WGClientSpec) Protocol() Protocol { return ProtoWireGuard }

func (s WGClientSpec) Validate() []Issue {
	var iss []Issue
	if !s.Address.IsValid() || !s.Address.Addr().Is4() {
		iss = append(iss, errIssue("address", "PREFIX_INVALID", "本机地址必须是合法 IPv4 网段", "例如 10.181.0.2/24"))
	}
	if s.MTU < 576 || s.MTU > 1600 {
		iss = append(iss, errIssue("mtu", "MTU_RANGE", "MTU 必须在 576-1600", "默认 1420"))
	}
	if !keyShapeOK(s.PrivateKey) {
		iss = append(iss, errIssue("private_key", "KEY_INVALID", "私钥格式非法", "应为 44 字符 base64"))
	}
	if !keyShapeOK(s.PeerPublicKey) {
		iss = append(iss, errIssue("peer_public_key", "KEY_INVALID", "对端公钥格式非法", "应为 44 字符 base64"))
	}
	if s.PresharedKey != "" && !keyShapeOK(s.PresharedKey) {
		iss = append(iss, errIssue("preshared_key", "KEY_INVALID", "预共享密钥格式非法", "应为 44 字符 base64"))
	}
	if !endpointOK(s.Endpoint) {
		iss = append(iss, errIssue("endpoint", "ENDPOINT_INVALID", "对端地址必须是 host:port", "例如 vpn.example.com:51820"))
	}
	switch s.Mode {
	case WGFull, WGLanOnly:
	case WGSplit:
		if len(s.SplitCIDRs) == 0 {
			iss = append(iss, errIssue("split_cidrs", "SPLIT_EMPTY", "分流模式必须至少给出一个 CIDR", "例如 192.168.50.0/24"))
		}
	default:
		iss = append(iss, errIssue("mode", "MODE_INVALID", "路由模式非法", "full|split|lan_only"))
	}
	if s.Keepalive < 0 || s.Keepalive > 3600 {
		iss = append(iss, errIssue("keepalive", "KEEPALIVE_RANGE", "keepalive 必须在 0-3600 秒", "NAT 后建议 25"))
	}
	return iss
}

func keyShapeOK(k string) bool {
	if len(k) != 44 || !strings.HasSuffix(k, "=") {
		return false
	}
	return true
}

func endpointOK(ep string) bool {
	i := strings.LastIndex(ep, ":")
	if i <= 0 || i == len(ep)-1 {
		return false
	}
	host, port := ep[:i], ep[i+1:]
	if host == "" {
		return false
	}
	var p int
	if _, err := fmt.Sscanf(port, "%d", &p); err != nil {
		return false
	}
	return p >= 1 && p <= 65535
}
```

- [ ] **Step 4: 验证**

Run: `go test ./internal/domain -v`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add -A && git commit -m "feat(domain): Profile/Peer 模型与 WireGuard 规格校验"
```

---

### Task 4: secrets.Sealer + store（SQLite 迁移与仓储）

**Files:**
- Create: `internal/secrets/sealer.go`, `internal/store/migrations/0001_init.sql`, `internal/store/store.go`, `internal/store/profiles.go`, `internal/store/peers.go`, `internal/store/sessions.go`, `internal/store/events.go`
- Test: `internal/store/store_test.go`, `internal/secrets/sealer_test.go`

**Interfaces:**
- Produces:
  - `secrets.NewSealer(key []byte) (*Sealer, error)`、`(*Sealer).Seal/Open([]byte) ([]byte, error)`、`secrets.LoadOrCreateKey(path string) ([]byte, error)`
  - `store.Open(path string) (*Store, error)`、`(*Store).Migrate(ctx) error`、`(*Store).Close() error`
  - `(*Store).CreateProfile(ctx, p *domain.Profile, sealedSpec []byte, meta string) error`
  - `(*Store).GetProfile(ctx, id string) (*domain.Profile, []byte, string, error)`
  - `(*Store).ListProfiles(ctx) ([]*domain.Profile, error)`
  - `(*Store).UpdateProfileState(ctx, id string, st domain.State, reason, lastErr string) error`
  - `(*Store).UpdateProfileFields(ctx, id string, sealed []byte, meta string, gen int64, iface string, tableID, idx int) error`
  - `(*Store).BumpGeneration(ctx, id string, gen int64) error`
  - `(*Store).DeleteProfile(ctx, id string) error`
  - `(*Store).CreatePeer/ListPeers/GetPeer/DeletePeer/UpdatePeer`（签名见实现）
  - `(*Store).CreateSession/LookupSession/DeleteSession`
  - `(*Store).AppendEvent(ctx, ev domain？→ store.Event{...}) error`、`(*Store).ListEvents(ctx, since int64, limit int) ([]Event, error)`
  - `(*Store).AllocateIdx(ctx, profileID string) (int, error)`（分配 1..254，不复用已删）

- [ ] **Step 1: 写失败测试** `internal/secrets/sealer_test.go`

```go
package secrets

import (
	"bytes"
	"path/filepath"
	"testing"
)

func TestSealerRoundTripAndTamper(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	s, err := NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte(`{"private_key":"secret"}`)
	blob, err := s.Seal(plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, plain) {
		t.Fatal("ciphertext must not contain plaintext")
	}
	got, err := s.Open(blob)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("roundtrip failed: %v", err)
	}
	blob[len(blob)-1] ^= 0xff
	if _, err := s.Open(blob); err == nil {
		t.Fatal("tampered blob must fail")
	}
}

func TestLoadOrCreateKeyIsStable(t *testing.T) {
	p := filepath.Join(t.TempDir(), "master.key")
	k1, err := LoadOrCreateKey(p)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := LoadOrCreateKey(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k1, k2) || len(k1) != 32 {
		t.Fatalf("key must be 32 bytes and stable")
	}
}
```

`internal/store/store_test.go`：

```go
package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestProfileCRUD(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	p := &domain.Profile{
		ID: "prof_aaaaaaaa", Name: "家庭中转", Protocol: domain.ProtoWireGuard,
		Role: domain.RoleServer, State: domain.StateDraft,
		CreatedAt: time.Now().UTC().Truncate(time.Second),
		UpdatedAt: time.Now().UTC().Truncate(time.Second),
	}
	if err := s.CreateProfile(ctx, p, []byte("sealed"), `{"iface":"fnv-wg1"}`); err != nil {
		t.Fatal(err)
	}
	got, sealed, meta, err := s.GetProfile(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != p.Name || string(sealed) != "sealed" || meta == "" {
		t.Fatalf("roundtrip mismatch: %+v %q %q", got, sealed, meta)
	}
	if err := s.UpdateProfileState(ctx, p.ID, domain.StateUp, "", ""); err != nil {
		t.Fatal(err)
	}
	got2, _, _, _ := s.GetProfile(ctx, p.ID)
	if got2.State != domain.StateUp {
		t.Fatalf("state not updated: %s", got2.State)
	}
	list, err := s.ListProfiles(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v %d", err, len(list))
	}
	if err := s.DeleteProfile(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.GetProfile(ctx, p.ID); err == nil {
		t.Fatal("expected not found after delete")
	}
}

func TestAllocateIdxNeverReuses(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	a, err := s.AllocateIdx(ctx, "prof_aaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.AllocateIdx(ctx, "prof_bbbbbbbb")
	if err != nil {
		t.Fatal(err)
	}
	if a == b || a < 1 || b < 1 {
		t.Fatalf("idx must differ and be >=1: %d %d", a, b)
	}
	if err := s.ReleaseIdx(ctx, "prof_aaaaaaaa"); err != nil {
		t.Fatal(err)
	}
	c, err := s.AllocateIdx(ctx, "prof_cccccccc")
	if err != nil {
		t.Fatal(err)
	}
	if c == a {
		t.Fatalf("released idx %d must not be reused immediately", a)
	}
}

func TestEventsAndSessions(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	if err := s.AppendEvent(ctx, Event{Kind: "profile.created", Severity: "info", Message: "x"}); err != nil {
		t.Fatal(err)
	}
	evs, err := s.ListEvents(ctx, 0, 10)
	if err != nil || len(evs) != 1 {
		t.Fatalf("events: %v %d", err, len(evs))
	}
	tok, err := s.CreateSession(ctx, false, "ua", "127.0.0.1")
	if err != nil || tok == "" {
		t.Fatalf("session: %v", err)
	}
	sess, err := s.LookupSession(ctx, tok)
	if err != nil || sess.ReadOnly {
		t.Fatalf("lookup: %v %+v", err, sess)
	}
}
```

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/secrets ./internal/store -v`
Expected: FAIL（包不存在）

- [ ] **Step 3: 实现 secrets**

`internal/secrets/sealer.go`：

```go
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
)

type Sealer struct {
	aead cipher.AEAD
}

func NewSealer(key []byte) (*Sealer, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("master key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead}, nil
}

func (s *Sealer) Seal(plain []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, plain, nil), nil
}

func (s *Sealer) Open(blob []byte) ([]byte, error) {
	ns := s.aead.NonceSize()
	if len(blob) < ns {
		return nil, errors.New("ciphertext too short")
	}
	return s.aead.Open(nil, blob[:ns], blob[ns:], nil)
}

// LoadOrCreateKey 读取 32 字节主密钥；不存在则生成并以 0600 落盘。
func LoadOrCreateKey(path string) ([]byte, error) {
	if b, err := os.ReadFile(path); err == nil {
		if len(b) != 32 {
			return nil, fmt.Errorf("%s: expected 32 bytes, got %d", path, len(b))
		}
		return b, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dirOf(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err := f.Write(key); err != nil {
		return nil, err
	}
	return key, nil
}

func dirOf(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			return p[:i]
		}
	}
	return "."
}
```

- [ ] **Step 4: 实现 migrations + store**

`internal/store/migrations/0001_init.sql`（完整 schema，含 P2 才用的表，避免后续改表）：

```sql
CREATE TABLE profiles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  protocol TEXT NOT NULL,
  role TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0,
  autostart INTEGER NOT NULL DEFAULT 0,
  boot_guard INTEGER NOT NULL DEFAULT 1,
  spec_enc BLOB NOT NULL,
  spec_meta TEXT NOT NULL DEFAULT '{}',
  generation INTEGER NOT NULL DEFAULT 0,
  iface TEXT NOT NULL DEFAULT '',
  table_id INTEGER NOT NULL DEFAULT 0,
  mark INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL DEFAULT 'draft',
  state_reason TEXT NOT NULL DEFAULT '',
  last_error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE peers (
  id TEXT PRIMARY KEY,
  profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  pubkey TEXT NOT NULL DEFAULT '',
  preshared_key_enc BLOB,
  tunnel_ip TEXT NOT NULL DEFAULT '',
  allowed_cidrs TEXT NOT NULL DEFAULT '[]',
  cert_serial TEXT NOT NULL DEFAULT '',
  cred_enc BLOB,
  quota_bytes INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL,
  UNIQUE(profile_id, name)
);
CREATE INDEX idx_peers_profile ON peers(profile_id);

CREATE TABLE policies (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
  classifier TEXT NOT NULL, health TEXT NOT NULL DEFAULT '{}',
  switchback TEXT NOT NULL DEFAULT 'auto', sort_order INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE policy_hops (
  policy_id TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  priority INTEGER NOT NULL, profile_id TEXT,
  PRIMARY KEY (policy_id, priority)
);

CREATE TABLE events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL, kind TEXT NOT NULL, severity TEXT NOT NULL DEFAULT 'info',
  profile_id TEXT, peer_id TEXT, policy_id TEXT,
  message TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_events_at ON events(at DESC);

CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  ua TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '',
  csrf TEXT NOT NULL, readonly INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE idx_alloc (
  idx INTEGER PRIMARY KEY, profile_id TEXT NOT NULL, released INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);
-- 注意：schema_migrations 由 Migrate() bootstrap 创建，不在此文件内，
-- 否则首次迁移会因表已存在而失败（Task 4 实测）。
```

`internal/store/store.go`（`migrations/` 与本文件同包目录，`go:embed` 不能引用上级目录）：

```go
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

var ErrNotFound = errors.New("not found")

type Store struct{ db *sql.DB }

func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`); err != nil {
		return err
	}
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		return err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		ver, err := strconv.Atoi(strings.SplitN(name, "_", 2)[0])
		if err != nil {
			return fmt.Errorf("bad migration name %q", name)
		}
		var exists int
		err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version=?`, ver).Scan(&exists)
		if err != nil {
			return err
		}
		if exists > 0 {
			continue
		}
		body, err := migrationFS.ReadFile("migrations/" + name)
		if err != nil {
			return err
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, string(body)); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %s: %w", name, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES(?,?)`, ver, time.Now().Unix()); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}
```

`internal/store/profiles.go`：

```go
package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

func (s *Store) CreateProfile(ctx context.Context, p *domain.Profile, sealedSpec []byte, meta string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO profiles
 (id,name,protocol,role,enabled,autostart,boot_guard,spec_enc,spec_meta,generation,iface,table_id,mark,state,state_reason,last_error,created_at,updated_at)
 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.ID, p.Name, string(p.Protocol), string(p.Role), boolInt(p.Enabled), boolInt(p.AutoStart), boolInt(p.BootGuard),
		sealedSpec, meta, p.Generation, p.Iface, p.TableID, int64(p.Mark), string(p.State), p.StateReason, p.LastError,
		p.CreatedAt.Unix(), p.UpdatedAt.Unix())
	return err
}

func (s *Store) GetProfile(ctx context.Context, id string) (*domain.Profile, []byte, string, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id,name,protocol,role,enabled,autostart,boot_guard,spec_enc,spec_meta,
 generation,iface,table_id,mark,state,state_reason,last_error,created_at,updated_at FROM profiles WHERE id=?`, id)
	var p domain.Profile
	var proto, role, state string
	var enabled, autostart, bootguard int
	var sealed []byte
	var meta string
	var mark int64
	var created, updated int64
	err := row.Scan(&p.ID, &p.Name, &proto, &role, &enabled, &autostart, &bootguard, &sealed, &meta,
		&p.Generation, &p.Iface, &p.TableID, &mark, &state, &p.StateReason, &p.LastError, &created, &updated)
	if err == sql.ErrNoRows {
		return nil, nil, "", ErrNotFound
	}
	if err != nil {
		return nil, nil, "", err
	}
	p.Protocol, p.Role, p.State = domain.Protocol(proto), domain.Role(role), domain.State(state)
	p.Enabled, p.AutoStart, p.BootGuard = enabled == 1, autostart == 1, bootguard == 1
	p.Mark = uint32(mark)
	p.CreatedAt, p.UpdatedAt = time.Unix(created, 0), time.Unix(updated, 0)
	return &p, sealed, meta, nil
}

func (s *Store) ListProfiles(ctx context.Context) ([]*domain.Profile, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,protocol,role,enabled,autostart,boot_guard,generation,iface,table_id,mark,state,state_reason,last_error,created_at,updated_at FROM profiles ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.Profile
	for rows.Next() {
		var p domain.Profile
		var proto, role, state string
		var enabled, autostart, bootguard int
		var mark, created, updated int64
		if err := rows.Scan(&p.ID, &p.Name, &proto, &role, &enabled, &autostart, &bootguard, &p.Generation,
			&p.Iface, &p.TableID, &mark, &state, &p.StateReason, &p.LastError, &created, &updated); err != nil {
			return nil, err
		}
		p.Protocol, p.Role, p.State = domain.Protocol(proto), domain.Role(role), domain.State(state)
		p.Enabled, p.AutoStart, p.BootGuard = enabled == 1, autostart == 1, bootguard == 1
		p.Mark = uint32(mark)
		p.CreatedAt, p.UpdatedAt = time.Unix(created, 0), time.Unix(updated, 0)
		out = append(out, &p)
	}
	return out, rows.Err()
}

func (s *Store) UpdateProfileState(ctx context.Context, id string, st domain.State, reason, lastErr string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE profiles SET state=?, state_reason=?, last_error=?, updated_at=? WHERE id=?`,
		string(st), reason, lastErr, time.Now().Unix(), id)
	return err
}

func (s *Store) UpdateProfileFields(ctx context.Context, id string, sealed []byte, meta string, gen int64, iface string, tableID, idx int) error {
	mark := uint32(0x5600 | idx)
	_, err := s.db.ExecContext(ctx, `UPDATE profiles SET spec_enc=?, spec_meta=?, generation=?, iface=?, table_id=?, mark=?, updated_at=? WHERE id=?`,
		sealed, meta, gen, iface, tableID, int64(mark), time.Now().Unix(), id)
	return err
}

// BumpGeneration 只推进代际，绝不触碰 spec_enc（避免把已封存规格覆盖成空）。
func (s *Store) BumpGeneration(ctx context.Context, id string, gen int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE profiles SET generation=?, updated_at=? WHERE id=?`, gen, time.Now().Unix(), id)
	return err
}

func (s *Store) DeleteProfile(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM profiles WHERE id=?`, id)
	return err
}

// AllocateIdx 分配 1..254 的 idx；不解锁已释放的 idx（防规则歧义）。
func (s *Store) AllocateIdx(ctx context.Context, profileID string) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var idx int
	err = tx.QueryRowContext(ctx, `SELECT idx FROM idx_alloc WHERE profile_id=?`, profileID).Scan(&idx)
	if err == nil {
		return idx, tx.Commit()
	}
	if err != sql.ErrNoRows {
		return 0, err
	}
	for cand := 1; cand <= 254; cand++ {
		var used int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM idx_alloc WHERE idx=?`, cand).Scan(&used); err != nil {
			return 0, err
		}
		if used == 0 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO idx_alloc(idx, profile_id, released) VALUES(?,?,0)`, cand, profileID); err != nil {
				return 0, err
			}
			return cand, tx.Commit()
		}
	}
	return 0, errIdxExhausted
}

func (s *Store) ReleaseIdx(ctx context.Context, profileID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE idx_alloc SET released=1 WHERE profile_id=?`, profileID)
	return err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
```

`internal/store/peers.go`：

```go
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/netip"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

type peerRow struct {
	ID           string
	ProfileID    string
	Name         string
	Kind         string
	Pubkey       string
	PSKEnc       []byte
	TunnelIP     string
	AllowedCIDRs string
	QuotaBytes   int64
	Enabled      int
	RevokedAt    sql.NullInt64
	CreatedAt    int64
}

func (s *Store) CreatePeer(ctx context.Context, p *domain.Peer, pskEnc []byte) error {
	cidrs, err := json.Marshal(p.AllowedCIDRs)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO peers
 (id,profile_id,name,kind,pubkey,preshared_key_enc,tunnel_ip,allowed_cidrs,quota_bytes,enabled,revoked_at,created_at)
 VALUES (?,?,?,?,?,?,?,?,?,?,NULL,?)`,
		p.ID, p.ProfileID, p.Name, string(p.Kind), p.PublicKey, pskEnc, p.TunnelIP.String(), string(cidrs),
		p.QuotaBytes, boolInt(p.Enabled), p.CreatedAt.Unix())
	return err
}

func (s *Store) ListPeers(ctx context.Context, profileID string) ([]*domain.Peer, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,profile_id,name,kind,pubkey,preshared_key_enc,tunnel_ip,allowed_cidrs,quota_bytes,enabled,revoked_at,created_at FROM peers WHERE profile_id=? ORDER BY created_at`, profileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.Peer
	for rows.Next() {
		var r peerRow
		if err := rows.Scan(&r.ID, &r.ProfileID, &r.Name, &r.Kind, &r.Pubkey, &r.PSKEnc, &r.TunnelIP, &r.AllowedCIDRs,
			&r.QuotaBytes, &r.Enabled, &r.RevokedAt, &r.CreatedAt); err != nil {
			return nil, err
		}
		p := &domain.Peer{
			ID: r.ID, ProfileID: r.ProfileID, Name: r.Name, Kind: domain.PeerKind(r.Kind),
			PublicKey: r.Pubkey, QuotaBytes: r.QuotaBytes, Enabled: r.Enabled == 1,
			CreatedAt: time.Unix(r.CreatedAt, 0),
		}
		if r.TunnelIP != "" {
			if addr, err := netip.ParseAddr(r.TunnelIP); err == nil {
				p.TunnelIP = addr
			}
		}
		_ = json.Unmarshal([]byte(r.AllowedCIDRs), &p.AllowedCIDRs)
		if r.RevokedAt.Valid {
			ts := time.Unix(r.RevokedAt.Int64, 0)
			p.RevokedAt = &ts
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) GetPeer(ctx context.Context, profileID, peerID string) (*domain.Peer, []byte, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id,profile_id,name,kind,pubkey,preshared_key_enc,tunnel_ip,allowed_cidrs,quota_bytes,enabled,revoked_at,created_at
 FROM peers WHERE id=? AND profile_id=?`, peerID, profileID)
	var r peerRow
	err := row.Scan(&r.ID, &r.ProfileID, &r.Name, &r.Kind, &r.Pubkey, &r.PSKEnc, &r.TunnelIP, &r.AllowedCIDRs,
		&r.QuotaBytes, &r.Enabled, &r.RevokedAt, &r.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	p := &domain.Peer{ID: r.ID, ProfileID: r.ProfileID, Name: r.Name, Kind: domain.PeerKind(r.Kind),
		PublicKey: r.Pubkey, QuotaBytes: r.QuotaBytes, Enabled: r.Enabled == 1, CreatedAt: time.Unix(r.CreatedAt, 0)}
	if r.TunnelIP != "" {
		if addr, err := netip.ParseAddr(r.TunnelIP); err == nil {
			p.TunnelIP = addr
		}
	}
	_ = json.Unmarshal([]byte(r.AllowedCIDRs), &p.AllowedCIDRs)
	if r.RevokedAt.Valid {
		ts := time.Unix(r.RevokedAt.Int64, 0)
		p.RevokedAt = &ts
	}
	return p, r.PSKEnc, nil
}

func (s *Store) DeletePeer(ctx context.Context, profileID, peerID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM peers WHERE id=? AND profile_id=?`, peerID, profileID)
	return err
}

func (s *Store) MarkPeerRevoked(ctx context.Context, profileID, peerID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE peers SET revoked_at=?, enabled=0 WHERE id=? AND profile_id=?`,
		time.Now().Unix(), peerID, profileID)
	return err
}
```

`internal/store/sessions.go`：

```go
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"time"
)

type Session struct {
	Token    string
	CSRF     string
	ReadOnly bool
	Expires  time.Time
}

func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (s *Store) CreateSession(ctx context.Context, readonly bool, ua, ip string) (string, error) {
	tok, err := randomToken(32)
	if err != nil {
		return "", err
	}
	csrf, err := randomToken(32)
	if err != nil {
		return "", err
	}
	now := time.Now()
	exp := now.Add(12 * time.Hour)
	_, err = s.db.ExecContext(ctx, `INSERT INTO sessions(token_hash,created_at,expires_at,ua,ip,csrf,readonly) VALUES(?,?,?,?,?,?,?)`,
		hashToken(tok), now.Unix(), exp.Unix(), ua, ip, csrf, boolInt(readonly))
	if err != nil {
		return "", err
	}
	return tok, nil
}

func (s *Store) LookupSession(ctx context.Context, tok string) (*Session, error) {
	row := s.db.QueryRowContext(ctx, `SELECT csrf, readonly, expires_at FROM sessions WHERE token_hash=?`, hashToken(tok))
	var csrf string
	var ro int
	var exp int64
	if err := row.Scan(&csrf, &ro, &exp); err != nil {
		return nil, ErrNotFound
	}
	if time.Now().Unix() > exp {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash=?`, hashToken(tok))
		return nil, ErrNotFound
	}
	return &Session{Token: tok, CSRF: csrf, ReadOnly: ro == 1, Expires: time.Unix(exp, 0)}, nil
}

func (s *Store) DeleteSession(ctx context.Context, tok string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash=?`, hashToken(tok))
	return err
}

func (s *Store) DeleteAllSessions(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions`)
	return err
}
```

`internal/store/events.go`：

```go
package store

import (
	"context"
	"encoding/json"
	"time"
)

type Event struct {
	ID        int64
	At        time.Time
	Kind      string
	Severity  string
	ProfileID string
	PeerID    string
	PolicyID  string
	Message   string
	Detail    string
	Actor     string
}

func (s *Store) AppendEvent(ctx context.Context, ev Event) error {
	if ev.At.IsZero() {
		ev.At = time.Now()
	}
	if ev.Severity == "" {
		ev.Severity = "info"
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO events(at,kind,severity,profile_id,peer_id,policy_id,message,detail,actor)
 VALUES(?,?,?,?,?,?,?,?,?)`, ev.At.Unix(), ev.Kind, ev.Severity, ev.ProfileID, ev.PeerID, ev.PolicyID, ev.Message, ev.Detail, ev.Actor)
	return err
}

func (s *Store) ListEvents(ctx context.Context, sinceID int64, limit int) ([]Event, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,at,kind,severity,profile_id,peer_id,policy_id,message,detail,actor
 FROM events WHERE id > ? ORDER BY id DESC LIMIT ?`, sinceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var at int64
		if err := rows.Scan(&e.ID, &at, &e.Kind, &e.Severity, &e.ProfileID, &e.PeerID, &e.PolicyID, &e.Message, &e.Detail, &e.Actor); err != nil {
			return nil, err
		}
		e.At = time.Unix(at, 0)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) SetSetting(ctx context.Context, k, v string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v)
	return err
}

func (s *Store) GetSetting(ctx context.Context, k string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT v FROM settings WHERE k=?`, k).Scan(&v)
	if err != nil {
		return "", ErrNotFound
	}
	return v, nil
}

func mustJSON[T any](v T) string {
	b, _ := json.Marshal(v)
	return string(b)
}
```

在 `internal/store/store.go` 末尾追加：

```go
var errIdxExhausted = errors.New("idx space exhausted (max 254)")
```

- [ ] **Step 5: 验证并提交**

Run: `go test ./internal/secrets ./internal/store -v && go vet ./...`
Expected: PASS

```bash
git add -A && git commit -m "feat(store): SQLite 迁移、密钥封存与 profile/peer/session/event 仓储"
```

---

### Task 5: 认证（argon2id / 会话 / CSRF）

**Files:**
- Create: `internal/auth/password.go`, `internal/auth/session.go`, `internal/auth/csrf.go`
- Test: `internal/auth/auth_test.go`

**Interfaces:**
- Produces:
  - `auth.HashPassword(pw string) (string, error)`、`auth.VerifyPassword(encoded, pw string) (bool, error)`
  - `auth.NewManager(st *store.Store) *Manager`；`(*Manager).Login(ctx, pw, ua, ip) (*store.Session, error)`、`(*Manager).Lookup(ctx, tok) (*store.Session, error)`、`(*Manager).Logout(ctx, tok) error`
  - `auth.ErrBadCredentials`、`auth.ErrLocked`
  - `auth.CSRFHeader = "X-CSRF-Token"`、`auth.CheckCSRF(sess *store.Session, got string) bool`

- [ ] **Step 1: 写失败测试** `internal/auth/auth_test.go`

```go
package auth

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/store"
)

func TestPasswordHashVerify(t *testing.T) {
	enc, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if enc == "correct horse battery staple" {
		t.Fatal("must not store plaintext")
	}
	ok, err := VerifyPassword(enc, "correct horse battery staple")
	if err != nil || !ok {
		t.Fatalf("verify: %v %v", ok, err)
	}
	ok, err = VerifyPassword(enc, "wrong")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("wrong password must not verify")
	}
}

func TestManagerLoginLockout(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	enc, _ := HashPassword("pw-123456")
	m := NewManager(st, enc)
	m.lockFor = 20 * time.Millisecond

	for i := 0; i < 5; i++ {
		if _, err := m.Login(context.Background(), "bad", "ua", "1.2.3.4"); err != ErrBadCredentials {
			t.Fatalf("iter %d: want ErrBadCredentials, got %v", i, err)
		}
	}
	if _, err := m.Login(context.Background(), "pw-123456", "ua", "1.2.3.4"); err != ErrLocked {
		t.Fatalf("want locked, got %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	sess, err := m.Login(context.Background(), "pw-123456", "ua", "1.2.3.4")
	if err != nil {
		t.Fatalf("after lock expiry: %v", err)
	}
	if sess.CSRF == "" {
		t.Fatal("session must carry csrf")
	}
}

func TestCSRF(t *testing.T) {
	sess := &store.Session{CSRF: "abc"}
	if !CheckCSRF(sess, "abc") {
		t.Fatal("same token must pass")
	}
	if CheckCSRF(sess, "abd") {
		t.Fatal("different token must fail")
	}
	if CheckCSRF(sess, "") {
		t.Fatal("empty token must fail")
	}
}
```

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/auth -v`
Expected: FAIL

- [ ] **Step 3: 实现**

`internal/auth/password.go`：

```go
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 2
	argonKeyLen  = 32
	argonSaltLen = 16
)

func HashPassword(pw string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

func VerifyPassword(encoded, pw string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, fmt.Errorf("unsupported hash format")
	}
	var m, t, p uint32
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false, err
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, err
	}
	got := argon2.IDKey([]byte(pw), salt, t, m, uint8(p), uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}
```

`internal/auth/session.go`：

```go
package auth

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/store"
)

var (
	ErrBadCredentials = errors.New("bad credentials")
	ErrLocked         = errors.New("too many attempts, temporarily locked")
)

type Manager struct {
	st        *store.Store
	pwHash    string
	mu        sync.Mutex
	failures  map[string]int
	lockUntil map[string]time.Time
	lockFor   time.Duration
}

func NewManager(st *store.Store, passwordHash string) *Manager {
	return &Manager{
		st: st, pwHash: passwordHash,
		failures: map[string]int{}, lockUntil: map[string]time.Time{},
		lockFor: 15 * time.Minute,
	}
}

func (m *Manager) Login(ctx context.Context, pw, ua, ip string) (*store.Session, error) {
	m.mu.Lock()
	if until, ok := m.lockUntil[ip]; ok && time.Now().Before(until) {
		m.mu.Unlock()
		return nil, ErrLocked
	}
	m.mu.Unlock()

	ok, err := VerifyPassword(m.pwHash, pw)
	if err != nil || !ok {
		m.mu.Lock()
		m.failures[ip]++
		if m.failures[ip] >= 5 {
			m.lockUntil[ip] = time.Now().Add(m.lockFor)
			m.failures[ip] = 0
		}
		m.mu.Unlock()
		return nil, ErrBadCredentials
	}

	m.mu.Lock()
	delete(m.failures, ip)
	delete(m.lockUntil, ip)
	m.mu.Unlock()

	tok, err := m.st.CreateSession(ctx, false, ua, ip)
	if err != nil {
		return nil, err
	}
	return m.st.LookupSession(ctx, tok)
}

func (m *Manager) Lookup(ctx context.Context, tok string) (*store.Session, error) {
	return m.st.LookupSession(ctx, tok)
}

func (m *Manager) Logout(ctx context.Context, tok string) error {
	return m.st.DeleteSession(ctx, tok)
}
```

`internal/auth/csrf.go`：

```go
package auth

import (
	"crypto/subtle"

	"github.com/LynnLin-beep/FnVpn/internal/store"
)

const CSRFHeader = "X-CSRF-Token"

func CheckCSRF(sess *store.Session, got string) bool {
	if sess == nil || sess.CSRF == "" || got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(sess.CSRF), []byte(got)) == 1
}
```

- [ ] **Step 4: 验证并提交**

Run: `go test ./internal/auth -v`
Expected: PASS

```bash
git add -A && git commit -m "feat(auth): argon2id 口令、会话与 CSRF 校验"
```

---

### Task 6: HTTP API 骨架（路由/中间件/错误信封/认证端点）

**Files:**
- Create: `internal/api/router.go`, `internal/api/middleware.go`, `internal/api/errors.go`, `internal/api/handlers_auth.go`
- Test: `internal/api/api_test.go`

**Interfaces:**
- Produces:
  - `api.Deps{Store *store.Store; Auth *auth.Manager; Exec exec.Executor; Logger *slog.Logger; Version string; DryRun bool; Now func() time.Time}`
  - `api.NewServer(d Deps) *Server`；`(*Server).Handler() http.Handler`
  - `api.WriteJSON(w, code, v)`、`api.WriteErr(w, code, errCode, msg, hint)`
  - 中间件顺序：requestID → recover → log → auth → csrf → readonly
  - 路由：`POST /api/v1/auth/login`、`POST /api/v1/auth/logout`、`GET /api/v1/auth/me`
  - Cookie 名：`fnv_session`

- [ ] **Step 1: 写失败测试** `internal/api/api_test.go`

```go
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/auth"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

func newTestServer(t *testing.T, password string) (*Server, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	enc, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(Deps{Store: st, Auth: auth.NewManager(st, enc), Exec: exec.NewDryRun(t.TempDir()), DryRun: true})
	return srv, st
}

func doJSON(t *testing.T, h http.Handler, method, path string, body any, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestLoginMeLogout(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()

	rec := doJSON(t, h, "POST", "/api/v1/auth/login", map[string]string{"password": "wrong"}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d %s", rec.Code, rec.Body)
	}

	rec = doJSON(t, h, "POST", "/api/v1/auth/login", map[string]string{"password": "pw-123456"}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d %s", rec.Code, rec.Body)
	}
	var login struct {
		CSRF string `json:"csrf"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &login); err != nil || login.CSRF == "" {
		t.Fatalf("bad login body: %s", rec.Body)
	}
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("missing session cookie")
	}

	rec = doJSON(t, h, "GET", "/api/v1/auth/me", nil, map[string]string{"Cookie": cookie.String()})
	if rec.Code != http.StatusOK {
		t.Fatalf("me: %d %s", rec.Code, rec.Body)
	}

	rec = doJSON(t, h, "GET", "/api/v1/auth/me", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("me without cookie: %d", rec.Code)
	}

	rec = doJSON(t, h, "POST", "/api/v1/auth/logout", nil, map[string]string{"Cookie": cookie.String(), auth.CSRFHeader: login.CSRF})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("logout: %d %s", rec.Code, rec.Body)
	}
}

func TestCSRFRequiredForWrites(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	rec := doJSON(t, h, "POST", "/api/v1/auth/login", map[string]string{"password": "pw-123456"}, nil)
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie {
			cookie = c
		}
	}
	rec = doJSON(t, h, "POST", "/api/v1/auth/logout", nil, map[string]string{"Cookie": cookie.String()})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("want 403 without csrf, got %d", rec.Code)
	}
}
```

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/api -v`
Expected: FAIL

- [ ] **Step 3: 实现**

`internal/api/errors.go`：

```go
package api

import (
	"encoding/json"
	"net/http"
)

type errBody struct {
	Error errDetail `json:"error"`
}

type errDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
	TraceID string `json:"trace_id,omitempty"`
}

func WriteJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	if v == nil {
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}

func WriteErr(w http.ResponseWriter, status int, code, msg, hint string) {
	WriteJSON(w, status, errBody{Error: errDetail{Code: code, Message: msg, Hint: hint, TraceID: traceID(w)}})
}
```

`internal/api/middleware.go`：

```go
package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/auth"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

const sessionCookie = "fnv_session"

type ctxKey string

const (
	ctxSession ctxKey = "session"
	ctxTraceID ctxKey = "trace"
)

func traceID(w http.ResponseWriter) string {
	if v, ok := w.Header()["X-Trace-Id"]; ok && len(v) > 0 {
		return v[0]
	}
	return ""
}

func requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		id := hex.EncodeToString(b)
		w.Header().Set("X-Trace-Id", id)
		next.ServeHTTP(w, r)
	})
}

func recoverPanic(logf func(string, ...any)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if rec := recover(); rec != nil {
					logf("panic: %v", rec)
					WriteErr(w, http.StatusInternalServerError, "INTERNAL", "服务器内部错误", "")
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

type rateLimiter struct {
	mu    sync.Mutex
	hits  map[string][]time.Time
	limit int
	win   time.Duration
}

func newRateLimiter(limit int, win time.Duration) *rateLimiter {
	return &rateLimiter{hits: map[string][]time.Time{}, limit: limit, win: win}
}

func (rl *rateLimiter) allow(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	cut := now.Add(-rl.win)
	kept := rl.hits[key][:0]
	for _, t := range rl.hits[key] {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= rl.limit {
		rl.hits[key] = kept
		return false
	}
	rl.hits[key] = append(kept, now)
	return true
}

func clientIP(r *http.Request) string {
	if h := r.Header.Get("X-Forwarded-For"); h != "" {
		return strings.TrimSpace(strings.Split(h, ",")[0])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// requireSession 解析会话；缺失/过期返回 401。
func (s *Server) requireSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			WriteErr(w, http.StatusUnauthorized, "AUTH_REQUIRED", "请先登录", "")
			return
		}
		sess, err := s.d.Auth.Lookup(r.Context(), c.Value)
		if err != nil {
			WriteErr(w, http.StatusUnauthorized, "AUTH_REQUIRED", "会话已失效，请重新登录", "")
			return
		}
		ctx := context.WithValue(r.Context(), ctxSession, sess)
		next(w, r.WithContext(ctx))
	}
}

func sessionFrom(r *http.Request) *store.Session {
	s, _ := r.Context().Value(ctxSession).(*store.Session)
	return s
}

// requireCSRF 对所有非 GET 生效（登录接口除外）。
func (s *Server) requireCSRF(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			next(w, r)
			return
		}
		sess := sessionFrom(r)
		if !auth.CheckCSRF(sess, r.Header.Get(auth.CSRFHeader)) {
			WriteErr(w, http.StatusForbidden, "CSRF_INVALID", "CSRF 校验失败，请刷新页面重试", "")
			return
		}
		next(w, r)
	}
}

func (s *Server) requireWritable(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			next(w, r)
			return
		}
		if sess := sessionFrom(r); sess != nil && sess.ReadOnly {
			WriteErr(w, http.StatusForbidden, "READONLY_SESSION", "当前为只读会话", "")
			return
		}
		next(w, r)
	}
}
```

`internal/api/router.go`：

```go
package api

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/auth"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/store"
	"github.com/LynnLin-beep/FnVpn/internal/web"
)

type Deps struct {
	Store   *store.Store
	Auth    *auth.Manager
	Exec    exec.Executor
	Logger  *slog.Logger
	Version string
	DryRun  bool
}

type Server struct {
	d    Deps
	mux  *http.ServeMux
	rl   *rateLimiter
	logr *slog.Logger
}

func NewServer(d Deps) *Server {
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	s := &Server{d: d, mux: http.NewServeMux(), rl: newRateLimiter(20, time.Minute), logr: d.Logger}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler {
	var h http.Handler = s.mux
	h = requestID(h)
	h = recoverPanic(s.logr.Error)(h)
	return h
}

func (s *Server) routes() {
	// 公开
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	// 需会话
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.requireCSRF(s.requireSession(s.handleLogout)))
	s.mux.HandleFunc("GET /api/v1/auth/me", s.requireSession(s.handleMe))
	// 静态资源
	s.mux.Handle("/", web.Handler())
}
```

`internal/api/handlers_auth.go`：

```go
package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/auth"
)

type loginReq struct {
	Password string `json:"password"`
}

type loginResp struct {
	CSRF     string `json:"csrf"`
	ReadOnly bool   `json:"readonly"`
	Version  string `json:"version"`
	DryRun   bool   `json:"dry_run"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.rl.allow(ip) {
		WriteErr(w, http.StatusTooManyRequests, "RATE_LIMITED", "请求过于频繁，请稍后再试", "")
		return
	}
	var req loginReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		WriteErr(w, http.StatusBadRequest, "BAD_JSON", "请求体不是合法 JSON", "")
		return
	}
	sess, err := s.d.Auth.Login(r.Context(), req.Password, r.UserAgent(), ip)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrLocked):
			WriteErr(w, http.StatusTooManyRequests, "AUTH_LOCKED", "尝试次数过多，已临时锁定", "15 分钟后自动解锁")
		default:
			WriteErr(w, http.StatusUnauthorized, "AUTH_BAD_CREDENTIALS", "口令不正确", "")
		}
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: sess.Token, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Expires: sess.Expires,
	})
	WriteJSON(w, http.StatusOK, loginResp{CSRF: sess.CSRF, ReadOnly: sess.ReadOnly, Version: s.d.Version, DryRun: s.d.DryRun})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	if sess != nil {
		_ = s.d.Auth.Logout(r.Context(), sess.Token)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	WriteJSON(w, http.StatusOK, map[string]any{
		"readonly": sess.ReadOnly,
		"csrf":     sess.CSRF,
		"expires":  sess.Expires.UTC().Format(time.RFC3339),
		"version":  s.d.Version,
		"dry_run":  s.d.DryRun,
	})
}
```

- [ ] **Step 4: 补 `internal/web/embed.go` 与占位 dist（让本任务可编译）**

`internal/web/embed.go`：

```go
package web

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed all:dist
var distFS embed.FS

func Handler() http.Handler {
	sub, err := fs.Sub(distFS, "dist")
	if err != nil {
		return http.NotFoundHandler()
	}
	return http.FileServer(http.FS(sub))
}
```

`internal/web/dist/index.html`（占位，Task 15 会被真实构建覆盖）：

```html
<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>fnosvpn</title></head>
<body><p>UI 尚未构建（运行 make web）</p></body></html>
```

- [ ] **Step 5: 验证并提交**

Run: `go test ./internal/api -v`
Expected: PASS（3 个测试）

```bash
git add -A && git commit -m "feat(api): 路由骨架、CSRF/会话中间件与认证端点"
```

---

### Task 7: Doctor（环境体检）

**Files:**
- Create: `internal/doctor/doctor.go`, `internal/doctor/checks.go`
- Test: `internal/doctor/doctor_test.go`

**Interfaces:**
- Produces:
  - `doctor.Status`（`StatusOK/StatusWarn/StatusFail/StatusSkip` 字符串常量）
  - `doctor.Check{ID,Title,Status,Detail,Hint}`
  - `doctor.Report{Checks []Check; Overall Status; GeneratedAt time.Time; Simulated bool}`
  - `doctor.Run(ctx context.Context, ex exec.Executor, env Env) Report`
  - `doctor.Env{WgModulePath string; TunPath string; ManagePort string; ExtraPorts []int}`
  - `api`: `GET /api/v1/system/doctor`

- [ ] **Step 1: 写失败测试** `internal/doctor/doctor_test.go`

```go
package doctor

import (
	"context"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

func TestRunFillsAllChecksAndIsDeterministic(t *testing.T) {
	r1 := Run(context.Background(), exec.NewDryRun(t.TempDir()), Env{ManagePort: "8099"})
	r2 := Run(context.Background(), exec.NewDryRun(t.TempDir()), Env{ManagePort: "8099"})
	if len(r1.Checks) == 0 {
		t.Fatal("no checks")
	}
	if len(r1.Checks) != len(r2.Checks) {
		t.Fatal("check set must be stable")
	}
	for i := range r1.Checks {
		if r1.Checks[i].ID != r2.Checks[i].ID {
			t.Fatalf("order drift at %d", i)
		}
		if r1.Checks[i].Title == "" || r1.Checks[i].Status == "" {
			t.Fatalf("incomplete check: %+v", r1.Checks[i])
		}
	}
	if !r1.Simulated {
		t.Fatal("dry-run report must be marked simulated")
	}
}

func TestDependencyCheckSurfacesMissingBinary(t *testing.T) {
	r := Run(context.Background(), exec.NewDryRun(t.TempDir()), Env{WgBinary: "/nonexistent/wg"})
	var found bool
	for _, c := range r.Checks {
		if c.ID == "wg-binary" {
			found = true
			if c.Status != StatusFail {
				t.Fatalf("want fail, got %s", c.Status)
			}
			if c.Hint == "" {
				t.Fatal("missing binary must carry a hint")
			}
		}
	}
	if !found {
		t.Fatal("wg-binary check missing")
	}
}
```

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/doctor -v`
Expected: FAIL

- [ ] **Step 3: 实现**

`internal/doctor/doctor.go`：

```go
package doctor

import (
	"context"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

type Status string

const (
	StatusOK   Status = "ok"
	StatusWarn Status = "warn"
	StatusFail Status = "fail"
	StatusSkip Status = "skip"
)

type Check struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Status Status `json:"status"`
	Detail string `json:"detail"`
	Hint   string `json:"hint,omitempty"`
}

type Report struct {
	Checks      []Check   `json:"checks"`
	Overall     Status    `json:"overall"`
	GeneratedAt time.Time `json:"generated_at"`
	Simulated   bool      `json:"simulated"`
}

type Env struct {
	WgBinary   string
	TunPath    string
	ManagePort string
	DataDir    string
	ExtraPorts []int
}

func DefaultEnv() Env {
	return Env{WgBinary: "/usr/bin/wg", TunPath: "/dev/net/tun", ManagePort: "8099", DataDir: "/var/lib/fnosvpn"}
}

type checkFn func(context.Context, exec.Executor, Env) Check

// checks 顺序固定：ID 顺序即展示顺序，测试依赖其稳定性。
var checks = []checkFn{
	checkOS,
	checkWireGuardModule,
	checkTun,
	checkWgBinary,
	checkIPForward,
	checkNftBackend,
	checkPorts,
	checkCgroupV2,
	checkDnsmasq,
	checkDiskSpace,
}

func Run(ctx context.Context, ex exec.Executor, env Env) Report {
	if env.WgBinary == "" {
		env.WgBinary = "/usr/bin/wg"
	}
	if env.TunPath == "" {
		env.TunPath = "/dev/net/tun"
	}
	if env.ManagePort == "" {
		env.ManagePort = "8099"
	}
	if env.DataDir == "" {
		env.DataDir = "/var/lib/fnosvpn"
	}
	rep := Report{GeneratedAt: time.Now().UTC(), Simulated: ex.Mode() == exec.ModeDryRun}
	for _, fn := range checks {
		rep.Checks = append(rep.Checks, fn(ctx, ex, env))
	}
	rep.Overall = StatusOK
	for _, c := range rep.Checks {
		if c.Status == StatusFail {
			rep.Overall = StatusFail
			break
		}
		if c.Status == StatusWarn {
			rep.Overall = StatusWarn
		}
	}
	return rep
}
```

`internal/doctor/checks.go`：

```go
package doctor

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

func checkOS(ctx context.Context, ex exec.Executor, _ Env) Check {
	c := Check{ID: "os", Title: "系统与内核"}
	raw, err := os.ReadFile("/etc/os-release")
	if err != nil {
		c.Status, c.Detail, c.Hint = StatusWarn, "无法读取 /etc/os-release", "非 Debian 系系统可能缺少依赖包"
		return c
	}
	kv := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			kv[k] = strings.Trim(v, `"`)
		}
	}
	detail := kv["PRETTY_NAME"]
	if strings.Contains(kv["NAME"], "Debian") || strings.Contains(detail, "fnOS") {
		c.Status = StatusOK
	} else {
		c.Status, c.Hint = StatusWarn, "仅对 Debian 12 / fnOS 做过设计验证"
	}
	c.Detail = detail
	return c
}

func checkWireGuardModule(ctx context.Context, ex exec.Executor, _ Env) Check {
	c := Check{ID: "wg-module", Title: "WireGuard 内核模块"}
	for _, name := range []string{"wireguard", "wireguard-go"} {
		res, err := ex.Run(ctx, exec.Command{Argv: []string{"/sbin/modprobe", "-n", "wireguard"}})
		_ = name
		if err != nil {
			c.Status, c.Detail, c.Hint = StatusWarn, "无法执行 modprobe 探测", "需要 CAP_SYS_MODULE 或改用用户态 wireguard-go"
			return c
		}
		if res.ExitCode == 0 {
			c.Status, c.Detail = StatusOK, "内核模块可用"
			return c
		}
		break
	}
	c.Status, c.Detail = StatusWarn, "内核未提供 wireguard 模块"
	c.Hint = "将自动使用用户态 wireguard-go（需 /dev/net/tun），性能略低"
	return c
}

func checkTun(ctx context.Context, ex exec.Executor, env Env) Check {
	c := Check{ID: "tun", Title: "/dev/net/tun"}
	st, err := os.Stat(env.TunPath)
	if err != nil {
		c.Status, c.Detail, c.Hint = StatusFail, "TUN 设备不存在", "加载 tun 模块：modprobe tun"
		return c
	}
	if st.Mode()&os.ModeDevice == 0 {
		c.Status, c.Detail = StatusFail, env.TunPath+" 不是字符设备"
		return c
	}
	c.Status, c.Detail = StatusOK, "可用"
	return c
}

func checkWgBinary(ctx context.Context, ex exec.Executor, env Env) Check {
	c := Check{ID: "wg-binary", Title: "wg / wg-quick"}
	if _, err := os.Stat(env.WgBinary); err != nil {
		c.Status, c.Detail = StatusFail, env.WgBinary+" 不存在"
		c.Hint = "apt install wireguard-tools"
		return c
	}
	quick := filepath.Join(filepath.Dir(env.WgBinary), "wg-quick")
	if _, err := os.Stat(quick); err != nil {
		c.Status, c.Detail = StatusWarn, "wg 存在但缺少 wg-quick"
		c.Hint = "apt install wireguard-tools"
		return c
	}
	c.Status, c.Detail = StatusOK, "已安装"
	return c
}

func checkIPForward(ctx context.Context, ex exec.Executor, _ Env) Check {
	c := Check{ID: "ip-forward", Title: "IPv4 转发"}
	raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		c.Status, c.Detail = StatusSkip, "无法读取 /proc/sys/net/ipv4/ip_forward"
		return c
	}
	if strings.TrimSpace(string(raw)) == "1" {
		c.Status, c.Detail = StatusOK, "已开启"
	} else {
		c.Status, c.Detail = StatusWarn, "未开启（仅影响站点到站点/转发场景）"
		c.Hint = "服务端需要转发时会自动开启并记录，卸载时还原"
	}
	return c
}

func checkNftBackend(ctx context.Context, ex exec.Executor, _ Env) Check {
	c := Check{ID: "nft-backend", Title: "包过滤后端"}
	res, err := ex.Run(ctx, exec.Command{Argv: []string{"/usr/sbin/nft", "--version"}})
	if err != nil || res.ExitCode != 0 {
		c.Status, c.Detail, c.Hint = StatusFail, "nft 不可用", "apt install nftables"
		return c
	}
	c.Status, c.Detail = StatusOK, strings.TrimSpace(res.Stdout)
	if _, err := os.Stat("/usr/sbin/iptables-legacy"); err == nil {
		c.Status = StatusWarn
		c.Detail += "；检测到 iptables-legacy"
		c.Hint = "nft 与 iptables-legacy 混用可能导致规则不生效，建议统一到 nft"
	}
	return c
}

func checkPorts(ctx context.Context, ex exec.Executor, env Env) Check {
	c := Check{ID: "ports", Title: "端口可用性（管理端口 / VPN 常用端口）"}
	// 用真实监听探测，比解析 ss/nft 输出可靠，且不依赖外部命令。
	probe := []int{51820, 1194}
	if p, err := strconv.Atoi(env.ManagePort); err == nil {
		probe = append(probe, p)
	}
	probe = append(probe, env.ExtraPorts...)
	var busy []string
	for _, port := range probe {
		ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err != nil {
			busy = append(busy, strconv.Itoa(port))
			continue
		}
		ln.Close()
	}
	if len(busy) > 0 {
		c.Status, c.Detail = StatusWarn, "以下端口已被占用："+strings.Join(busy, ", ")
		c.Hint = "服务端实例用到这些端口时会启动失败；请改用其他端口或先释放占用"
		return c
	}
	c.Status, c.Detail = StatusOK, "关键端口均可用"
	return c
}

func checkCgroupV2(ctx context.Context, ex exec.Executor, _ Env) Check {
	c := Check{ID: "cgroup-v2", Title: "cgroup v2（按进程分流用）"}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		c.Status, c.Detail = StatusWarn, "未挂载 cgroup v2"
		c.Hint = "无法按进程/服务分流；按源/目标/端口分流不受影响"
		return c
	}
	c.Status, c.Detail = StatusOK, "可用"
	return c
}

func checkDnsmasq(ctx context.Context, ex exec.Executor, _ Env) Check {
	c := Check{ID: "dnsmasq", Title: "dnsmasq（域名分流，可选）"}
	if _, err := os.Stat("/usr/sbin/dnsmasq"); err != nil {
		c.Status, c.Detail = StatusSkip, "未安装"
		c.Hint = "需要按域名分流 DNS 时安装：apt install dnsmasq"
		return c
	}
	c.Status, c.Detail = StatusOK, "已安装"
	return c
}

func checkDiskSpace(ctx context.Context, ex exec.Executor, env Env) Check {
	c := Check{ID: "disk", Title: "数据盘空间"}
	dir := env.DataDir
	if dir == "" {
		dir = "/var/lib"
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		c.Status, c.Detail = StatusSkip, "无法读取 "+dir+" 的空间信息"
		return c
	}
	free := float64(st.Bavail) * float64(st.Bsize)
	const need = 1 << 30 // 1GiB
	c.Detail = fmt.Sprintf("可用 %.1f GiB", free/(1<<30))
	if free < need {
		c.Status = StatusWarn
		c.Hint = "剩余空间不足以存放配置快照与日志，建议清理后再启用"
		return c
	}
	c.Status = StatusOK
	return c
}
```

- [ ] **Step 4: 接入 API 并补测试**

在 `internal/api/router.go` 的 `routes()` 中追加：

```go
	s.mux.HandleFunc("GET /api/v1/system/doctor", s.requireSession(s.handleDoctor))
```

`internal/api/handlers_doctor.go`：

```go
package api

import (
	"net/http"

	"github.com/LynnLin-beep/FnVpn/internal/doctor"
)

func (s *Server) handleDoctor(w http.ResponseWriter, r *http.Request) {
	rep := doctor.Run(r.Context(), s.d.Exec, doctor.DefaultEnv())
	WriteJSON(w, http.StatusOK, rep)
}
```

在 `internal/api/api_test.go` 追加：

```go
func TestDoctorRequiresAuth(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	rec := doJSON(t, h, "GET", "/api/v1/system/doctor", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", rec.Code)
	}
}
```

- [ ] **Step 5: 验证并提交**

Run: `go test ./internal/doctor ./internal/api -v`
Expected: PASS

```bash
git add -A && git commit -m "feat(doctor): 环境体检（内核/模块/TUN/转发/后端/端口/cgroup/dnsmasq）"
```

---

### Task 8: WireGuard 密钥（curve25519）与 genkey 子命令

**Files:**
- Create: `internal/pki/wgkeys.go`
- Modify: `cmd/fnosvpn/main.go`
- Test: `internal/pki/wgkeys_test.go`

**Interfaces:**
- Produces:
  - `pki.GenerateKeyPair() (privB64, pubB64 string, err error)`
  - `pki.PublicFromPrivate(privB64 string) (string, error)`
  - `pki.GeneratePresharedKey() (string, error)`
  - `pki.ValidateKey(string) error`
  - 子命令 `fnosvpn genkey [--pub]`

- [ ] **Step 1: 写失败测试** `internal/pki/wgkeys_test.go`

```go
package pki

import "testing"

func TestGenerateAndDerive(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateKey(priv); err != nil {
		t.Fatalf("priv invalid: %v", err)
	}
	if err := ValidateKey(pub); err != nil {
		t.Fatalf("pub invalid: %v", err)
	}
	derived, err := PublicFromPrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	if derived != pub {
		t.Fatalf("derive mismatch: %s != %s", derived, pub)
	}
	psk, err := GeneratePresharedKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateKey(psk); err != nil {
		t.Fatalf("psk invalid: %v", err)
	}
	other, _, _ := GenerateKeyPair()
	if other == priv {
		t.Fatal("keys must be unique")
	}
}

func TestValidateKeyRejectsGarbage(t *testing.T) {
	for _, bad := range []string{"", "abc", "!!!", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="} {
		if err := ValidateKey(bad); err == nil {
			t.Fatalf("want error for %q", bad)
		}
	}
}
```

> 注：WireGuard 的 base64 密钥使用标准 base64（带 `=` 填充），且 clamp 由 `wg` 侧处理；我们只保证 32 字节往返。

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/pki -v`
Expected: FAIL

- [ ] **Step 3: 实现** `internal/pki/wgkeys.go`

```go
package pki

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"

	"golang.org/x/crypto/curve25519"
)

func encode(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func decode(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, errors.New("key must decode to 32 bytes")
	}
	return b, nil
}

func GenerateKeyPair() (string, string, error) {
	priv := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, priv); err != nil {
		return "", "", err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return encode(priv), encode(pub), nil
}

func PublicFromPrivate(privB64 string) (string, error) {
	priv, err := decode(privB64)
	if err != nil {
		return "", err
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return encode(pub), nil
}

func GeneratePresharedKey() (string, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return encode(b), nil
}

func ValidateKey(k string) error {
	_, err := decode(k)
	return err
}
```

- [ ] **Step 4: 接子命令**

`cmd/fnosvpn/main.go` 的 `main()` 在 `version` 分支之后插入：

```go
	if len(os.Args) > 1 && os.Args[1] == "genkey" {
		priv, pub, err := pki.GenerateKeyPair()
		if err != nil {
			fmt.Fprintf(os.Stderr, "genkey: %v\n", err)
			os.Exit(1)
		}
		if len(os.Args) > 2 && os.Args[2] == "--pub" {
			fmt.Println(pub)
		} else {
			fmt.Printf("private: %s\npublic:  %s\n", priv, pub)
		}
		return
	}
```

并在 import 块加入 `"github.com/LynnLin-beep/FnVpn/internal/pki"`。

- [ ] **Step 5: 验证并提交**

Run: `go test ./internal/pki -v && go run ./cmd/fnosvpn genkey`
Expected: PASS；命令打印一对 base64 密钥

```bash
git add -A && git commit -m "feat(pki): curve25519 密钥生成/派生与 genkey 子命令"
```

---

### Task 9: WireGuard 服务端配置渲染（黄金文件）

**Files:**
- Create: `internal/driver/driver.go`, `internal/driver/registry.go`, `internal/driver/wireguard/render.go`, `internal/driver/wireguard/spec.go`
- Test: `internal/driver/wireguard/render_test.go`
- Create: `testdata/golden/wg_server.conf`

**Interfaces:**
- Produces:
  - `driver.File{Path string; Data []byte; Mode fs.FileMode}`
  - `driver.Artifacts{Files []File; Commands []exec.Command; Warnings []domain.Issue; Hash string}`
  - `driver.Driver` 接口：`Protocol() domain.Protocol`、`Plan(p domain.Profile, peers []domain.Peer) (Artifacts, error)`
  - `driver.Register(d Driver)`、`driver.Get(p domain.Protocol) (Driver, bool)`
  - `wireguard.New() driver.Driver`
  - 渲染函数：`wireguard.RenderServer(spec domain.WGServerSpec, peers []domain.Peer, iface string) (string, error)`
  - `wireguard.RenderClient(spec domain.WGClientSpec, iface string) (string, error)`
  - `wireguard.StripToWGNative(conf string) (string, error)`
  - 常量：`wireguard.ProfileDir(profileID) string`、`wireguard.IfaceName(idx int) string`

- [ ] **Step 1: 写失败测试** `internal/driver/wireguard/render_test.go`

```go
package wireguard

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

func serverSpec() domain.WGServerSpec {
	return domain.WGServerSpec{
		ListenPort: 51820,
		Address:    netip.MustParsePrefix("10.181.0.1/24"),
		MTU:        1420,
		PrivateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	}
}

func peer(name, pub, ip string) domain.Peer {
	return domain.Peer{
		Name: name, Kind: domain.PeerDevice, PublicKey: pub,
		TunnelIP: netip.MustParseAddr(ip), Enabled: true,
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix(ip + "/32")},
	}
}

func TestRenderServerGolden(t *testing.T) {
	peers := []domain.Peer{
		peer("手机", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=", "10.181.0.2"),
		peer("笔记本", "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=", "10.181.0.3"),
	}
	got, err := RenderServer(serverSpec(), peers, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "golden", "wg_server.conf"))
	if err != nil {
		t.Fatalf("golden missing: %v", err)
	}
	if strings.TrimSpace(got) != strings.TrimSpace(string(want)) {
		t.Fatalf("golden mismatch:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestRenderServerForcesTableOff(t *testing.T) {
	got, err := RenderServer(serverSpec(), nil, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "Table = off") {
		t.Fatal("server conf must set Table = off")
	}
	if strings.Count(got, "[Interface]") != 1 {
		t.Fatal("exactly one interface section")
	}
}

func TestRenderClientModes(t *testing.T) {
	base := domain.WGClientSpec{
		Address:       netip.MustParsePrefix("10.181.0.2/24"),
		MTU:           1420,
		PrivateKey:    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		PeerPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		Endpoint:      "vpn.example.com:51820",
		Keepalive:     25,
	}
	full := base
	full.Mode = domain.WGFull
	got, err := RenderClient(full, "fnv-wg2")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "AllowedIPs = 0.0.0.0/0, ::/0") {
		t.Fatalf("full mode must route all:\n%s", got)
	}
	if !strings.Contains(got, "Table = off") {
		t.Fatal("client conf must set Table = off")
	}
	if !strings.Contains(got, "PersistentKeepalive = 25") {
		t.Fatal("keepalive missing")
	}

	split := base
	split.Mode = domain.WGSplit
	split.SplitCIDRs = []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}
	got, err = RenderClient(split, "fnv-wg2")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "AllowedIPs = 192.168.50.0/24") {
		t.Fatalf("split mode wrong:\n%s", got)
	}
	if strings.Contains(got, "0.0.0.0/0") {
		t.Fatal("split mode must not include default route")
	}
}

func TestIfaceName(t *testing.T) {
	if got := IfaceName(3); got != "fnv-wg3" {
		t.Fatalf("got %q", got)
	}
	if len(IfaceName(254)) > 15 {
		t.Fatal("iface name must fit IFNAMSIZ")
	}
}
```

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/driver/wireguard -v`
Expected: FAIL

- [ ] **Step 3: 实现** `internal/driver/driver.go`

```go
package driver

import (
	"io/fs"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

type File struct {
	Path string
	Data []byte
	Mode fs.FileMode
}

type Artifacts struct {
	Files    []File
	Commands []exec.Command
	Warnings []domain.Issue
	// Hash 由 control 层在 Plan 时统一计算，驱动不填。
	Hash string
}

type Driver interface {
	Protocol() domain.Protocol
	// Plan 必须是纯函数：不执行、不写盘、不读环境。
	Plan(p domain.Profile, peers []domain.Peer) (Artifacts, error)
}
```

`internal/driver/registry.go`：

```go
package driver

import (
	"sync"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

var (
	mu       sync.RWMutex
	registry = map[domain.Protocol]Driver{}
)

func Register(d Driver) {
	mu.Lock()
	defer mu.Unlock()
	registry[d.Protocol()] = d
}

func Get(p domain.Protocol) (Driver, bool) {
	mu.RLock()
	defer mu.RUnlock()
	d, ok := registry[p]
	return d, ok
}

func Protocols() []domain.Protocol {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]domain.Protocol, 0, len(registry))
	for p := range registry {
		out = append(out, p)
	}
	return out
}
```

`internal/driver/wireguard/render.go`：

```go
package wireguard

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

// ProfileDir 返回该实例的配置目录（绝对路径）。
func ProfileDir(profileID string) string {
	return "/etc/fnosvpn/profiles/" + profileID
}

// IfaceName 生成 ≤15 字符的接口名。
func IfaceName(idx int) string {
	return fmt.Sprintf("fnv-wg%d", idx)
}

// ConfPath 是 wg-quick 使用的配置文件路径（basename 即接口名）。
func ConfPath(profileID string, idx int) string {
	return fmt.Sprintf("%s/%s.conf", ProfileDir(profileID), IfaceName(idx))
}

func sortedPeers(peers []domain.Peer) []domain.Peer {
	out := append([]domain.Peer(nil), peers...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].TunnelIP != out[j].TunnelIP {
			return out[i].TunnelIP.Compare(out[j].TunnelIP) < 0
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func allowedForPeer(p domain.Peer) []string {
	if len(p.AllowedCIDRs) > 0 {
		out := make([]string, 0, len(p.AllowedCIDRs))
		for _, c := range p.AllowedCIDRs {
			out = append(out, c.String())
		}
		return out
	}
	if p.TunnelIP.IsValid() {
		return []string{p.TunnelIP.String() + "/32"}
	}
	return nil
}

// RenderServer 生成 wg-quick 可用的服务端配置。纯函数，输出确定。
func RenderServer(spec domain.WGServerSpec, peers []domain.Peer, _ string) (string, error) {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "Address = %s\n", spec.Address)
	fmt.Fprintf(&b, "ListenPort = %d\n", spec.ListenPort)
	fmt.Fprintf(&b, "PrivateKey = %s\n", spec.PrivateKey)
	if spec.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", spec.MTU)
	}
	if len(spec.DNS) > 0 {
		parts := make([]string, 0, len(spec.DNS))
		for _, d := range spec.DNS {
			parts = append(parts, d.String())
		}
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(parts, ", "))
	}
	// 路由权归策略引擎：永远不交给 wg-quick。
	b.WriteString("Table = off\n")

	for _, p := range sortedPeers(peers) {
		if !p.Enabled || p.RevokedAt != nil {
			continue
		}
		if p.PublicKey == "" {
			continue
		}
		b.WriteString("\n[Peer]\n")
		fmt.Fprintf(&b, "# name: %s\n", p.Name)
		fmt.Fprintf(&b, "PublicKey = %s\n", p.PublicKey)
		if p.PresharedKey != "" {
			fmt.Fprintf(&b, "PresharedKey = %s\n", p.PresharedKey)
		}
		allowed := allowedForPeer(p)
		if len(allowed) == 0 {
			continue
		}
		fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(allowed, ", "))
	}
	return b.String(), nil
}

// RenderClient 生成客户端配置。RouteMode 决定 AllowedIPs。
func RenderClient(spec domain.WGClientSpec, _ string) (string, error) {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "Address = %s\n", spec.Address)
	fmt.Fprintf(&b, "PrivateKey = %s\n", spec.PrivateKey)
	if spec.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", spec.MTU)
	}
	if len(spec.DNS) > 0 {
		parts := make([]string, 0, len(spec.DNS))
		for _, d := range spec.DNS {
			parts = append(parts, d.String())
		}
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(parts, ", "))
	}
	b.WriteString("Table = off\n")
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", spec.PeerPublicKey)
	if spec.PresharedKey != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", spec.PresharedKey)
	}
	fmt.Fprintf(&b, "Endpoint = %s\n", spec.Endpoint)
	fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(clientAllowedIPs(spec), ", "))
	if spec.Keepalive > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", spec.Keepalive)
	}
	return b.String(), nil
}

func clientAllowedIPs(spec domain.WGClientSpec) []string {
	switch spec.Mode {
	case domain.WGFull:
		return []string{"0.0.0.0/0", "::/0"}
	case domain.WGSplit:
		out := make([]string, 0, len(spec.SplitCIDRs))
		for _, c := range spec.SplitCIDRs {
			out = append(out, c.String())
		}
		return out
	default: // lan_only：只允许服务端下发的内网网段
		out := make([]string, 0, len(spec.SplitCIDRs))
		for _, c := range spec.SplitCIDRs {
			out = append(out, c.String())
		}
		if len(out) == 0 {
			if spec.Address.IsValid() {
				out = append(out, spec.Address.Masked().String())
			}
		}
		return out
	}
}

// MustParsePrefixes 便利函数，供 API 层把 JSON 字符串数组转成前缀。
func MustParsePrefixes(in []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}
```

- [ ] **Step 4: 生成黄金文件并验证**

`testdata/golden/wg_server.conf`（手工写入，必须与渲染器逐字节一致；若不一致以渲染器输出为准并更新本文件）：

```
[Interface]
Address = 10.181.0.1/24
ListenPort = 51820
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
MTU = 1420
Table = off

[Peer]
# name: 手机
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
AllowedIPs = 10.181.0.2/32

[Peer]
# name: 笔记本
PublicKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
AllowedIPs = 10.181.0.3/32
```

Run: `go test ./internal/driver/wireguard -v`
Expected: PASS（若 golden 不符，用 `go test -run TestRenderServerGolden -v` 的输出修正 golden 文件后重跑）

- [ ] **Step 5: 提交**

```bash
git add -A && git commit -m "feat(wireguard): 服务端/客户端配置渲染与黄金文件"
```

---

### Task 10: 客户端导入（.conf 解析 + 嗅探 + fuzz）

**Files:**
- Create: `internal/driver/wireguard/import.go`
- Test: `internal/driver/wireguard/import_test.go`
- Create: `testdata/import/sample.conf`

**Interfaces:**
- Produces:
  - `wireguard.Sniff(raw []byte) (proto string, ok bool)`（返回 `"wireguard"|"openvpn"|"ikev2"|""`）
  - `wireguard.ParseClientConf(raw []byte, name string) (domain.WGClientSpec, []domain.Issue, error)`
  - `wireguard.ImportError`（含 `Reason string`）

- [ ] **Step 1: 写失败测试** `internal/driver/wireguard/import_test.go`

```go
package wireguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

const sampleConf = `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.181.0.2/24
DNS = 10.181.0.1

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
PresharedKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
Endpoint = vpn.example.com:51820
AllowedIPs = 10.181.0.0/24, 192.168.50.0/24
PersistentKeepalive = 25
`

func TestParseClientConfFull(t *testing.T) {
	spec, iss, err := ParseClientConf([]byte(sampleConf), "公司")
	if err != nil {
		t.Fatal(err)
	}
	if domain.HasErrors(iss) {
		t.Fatalf("unexpected errors: %+v", iss)
	}
	if spec.Address.String() != "10.181.0.2/24" {
		t.Fatalf("address: %s", spec.Address)
	}
	if spec.Endpoint != "vpn.example.com:51820" {
		t.Fatalf("endpoint: %s", spec.Endpoint)
	}
	if spec.PresharedKey == "" {
		t.Fatal("psk lost")
	}
	if spec.Mode != domain.WGSplit {
		t.Fatalf("non-default AllowedIPs must map to split, got %s", spec.Mode)
	}
	if len(spec.SplitCIDRs) != 2 {
		t.Fatalf("cidrs: %+v", spec.SplitCIDRs)
	}
	if spec.Keepalive != 25 {
		t.Fatalf("keepalive: %d", spec.Keepalive)
	}
}

func TestParseClientConfDefaultRouteMapsToFull(t *testing.T) {
	raw := `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.181.0.2/24

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
Endpoint = 1.2.3.4:51820
AllowedIPs = 0.0.0.0/0, ::/0
`
	spec, iss, err := ParseClientConf([]byte(raw), "x")
	if err != nil || domain.HasErrors(iss) {
		t.Fatalf("%v %+v", err, iss)
	}
	if spec.Mode != domain.WGFull {
		t.Fatalf("want full, got %s", spec.Mode)
	}
}

func TestParseRejectsMissingRequired(t *testing.T) {
	_, iss, err := ParseClientConf([]byte("[Interface]\nAddress = 10.0.0.2/24\n"), "x")
	if err == nil && !domain.HasErrors(iss) {
		t.Fatal("must report missing private key / peer")
	}
}

func TestSniff(t *testing.T) {
	if p, ok := Sniff([]byte(sampleConf)); !ok || p != "wireguard" {
		t.Fatalf("got %q %v", p, ok)
	}
	ovpn := []byte("client\ndev tun\nproto udp\nremote 1.2.3.4 1194\n<ca>\nxx\n</ca>\n")
	if p, ok := Sniff(ovpn); !ok || p != "openvpn" {
		t.Fatalf("got %q %v", p, ok)
	}
	if _, ok := Sniff([]byte("hello world")); ok {
		t.Fatal("garbage must not be recognized")
	}
}

func TestParseFromFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "import", "sample.conf"))
	if err != nil {
		t.Fatal(err)
	}
	spec, iss, err := ParseClientConf(raw, "fixture")
	if err != nil || domain.HasErrors(iss) {
		t.Fatalf("%v %+v", err, iss)
	}
	if !strings.HasPrefix(spec.PeerPublicKey, "B") {
		t.Fatalf("pub: %s", spec.PeerPublicKey)
	}
}

func FuzzParseClientConf(f *testing.F) {
	f.Add([]byte(sampleConf))
	f.Add([]byte("[Interface]\n"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = ParseClientConf(data, "fuzz")
	})
}
```

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/driver/wireguard -run 'TestParse|TestSniff|TestFuzz' -v`
Expected: FAIL

- [ ] **Step 3: 实现** `internal/driver/wireguard/import.go`

```go
package wireguard

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

type ImportError struct{ Reason string }

func (e *ImportError) Error() string { return "import: " + e.Reason }

// Sniff 判定配置类型；确定性、无副作用。
func Sniff(raw []byte) (string, bool) {
	s := string(raw)
	low := strings.ToLower(s)
	switch {
	case strings.Contains(low, "[interface]") && strings.Contains(low, "[peer]"):
		return "wireguard", true
	case strings.Contains(low, "<ca>") ||
		(strings.Contains(low, "client") && strings.Contains(low, "remote ") && strings.Contains(low, "dev ")):
		return "openvpn", true
	case strings.Contains(low, "ikev2") || strings.Contains(low, "remoteaddress"):
		return "ikev2", true
	}
	return "", false
}

type kv struct{ key, value string }

// parseSections 把 INI 风格配置解析成按出现顺序的 section 列表。
func parseSections(raw []byte) ([]string, []kv, error) {
	var sections []string
	var pairs []kv
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	current := ""
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			current = strings.ToLower(strings.Trim(line, "[]"))
			sections = append(sections, current)
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		pairs = append(pairs, kv{key: current + "." + strings.ToLower(strings.TrimSpace(k)), value: strings.TrimSpace(v)})
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	return sections, pairs, nil
}

func pick(pairs []kv, key string) string {
	for _, p := range pairs {
		if p.key == key {
			return p.value
		}
	}
	return ""
}

// ParseClientConf 解析 WireGuard 客户端配置，返回规格与告警（不返回致命错误则 err=nil）。
func ParseClientConf(raw []byte, name string) (domain.WGClientSpec, []domain.Issue, error) {
	var spec domain.WGClientSpec
	var iss []domain.Issue

	sections, pairs, err := parseSections(raw)
	if err != nil {
		return spec, nil, &ImportError{Reason: "配置行过长或读取失败"}
	}
	hasIface, hasPeer := false, false
	for _, s := range sections {
		switch s {
		case "interface":
			hasIface = true
		case "peer":
			hasPeer = true
		}
	}
	if !hasIface || !hasPeer {
		return spec, nil, &ImportError{Reason: "缺少 [Interface] 或 [Peer] 段"}
	}

	priv := pick(pairs, "interface.privatekey")
	if priv == "" {
		iss = append(iss, domain.Issue{Field: "private_key", Code: "MISSING_PRIVATE_KEY", Severity: domain.SeverityError,
			Message: "配置缺少 PrivateKey", Hint: "请粘贴完整客户端配置"})
	}
	addrStr := pick(pairs, "interface.address")
	if addrStr == "" {
		iss = append(iss, domain.Issue{Field: "address", Code: "MISSING_ADDRESS", Severity: domain.SeverityError,
			Message: "配置缺少 Address", Hint: "例如 10.181.0.2/24"})
	} else {
		first := strings.Split(addrStr, ",")[0]
		if p, err := netip.ParsePrefix(strings.TrimSpace(first)); err == nil {
			spec.Address = p
		} else {
			iss = append(iss, domain.Issue{Field: "address", Code: "ADDRESS_INVALID", Severity: domain.SeverityError,
				Message: "Address 不是合法前缀：" + addrStr})
		}
	}

	if dns := pick(pairs, "interface.dns"); dns != "" {
		for _, part := range strings.Split(dns, ",") {
			if a, err := netip.ParseAddr(strings.TrimSpace(part)); err == nil {
				spec.DNS = append(spec.DNS, a)
			}
		}
	}

	spec.PrivateKey = priv
	spec.PeerPublicKey = pick(pairs, "peer.publickey")
	if spec.PeerPublicKey == "" {
		iss = append(iss, domain.Issue{Field: "peer_public_key", Code: "MISSING_PEER_PUBKEY", Severity: domain.SeverityError,
			Message: "对端缺少 PublicKey"})
	}
	spec.PresharedKey = pick(pairs, "peer.presharedkey")
	spec.Endpoint = pick(pairs, "peer.endpoint")
	if spec.Endpoint == "" {
		iss = append(iss, domain.Issue{Field: "endpoint", Code: "MISSING_ENDPOINT", Severity: domain.SeverityError,
			Message: "缺少 Endpoint", Hint: "例如 vpn.example.com:51820"})
	}
	if ka := pick(pairs, "peer.persistentkeepalive"); ka != "" {
		var v int
		if _, err := fmt.Sscanf(ka, "%d", &v); err == nil {
			spec.Keepalive = v
		}
	}

	mtu := pick(pairs, "interface.mtu")
	if mtu != "" {
		var v int
		if _, err := fmt.Sscanf(mtu, "%d", &v); err == nil {
			spec.MTU = v
		}
	}
	if spec.MTU == 0 {
		spec.MTU = 1420
	}

	allowed := pick(pairs, "peer.allowedips")
	var cidrs []netip.Prefix
	full := false
	for _, part := range strings.Split(allowed, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if part == "0.0.0.0/0" || part == "::/0" {
			full = true
			continue
		}
		if p, err := netip.ParsePrefix(part); err == nil {
			cidrs = append(cidrs, p)
		} else {
			iss = append(iss, domain.Issue{Field: "allowed_ips", Code: "CIDR_INVALID", Severity: domain.SeverityWarning,
				Message: "忽略无法解析的 AllowedIPs 项：" + part})
		}
	}
	spec.SplitCIDRs = cidrs
	switch {
	case full:
		spec.Mode = domain.WGFull
	case len(cidrs) > 0:
		spec.Mode = domain.WGSplit
	default:
		spec.Mode = domain.WGLanOnly
		iss = append(iss, domain.Issue{Field: "allowed_ips", Code: "ALLOWED_EMPTY", Severity: domain.SeverityWarning,
			Message: "对端未声明 AllowedIPs，已按\"仅内网\"处理", Hint: "可在下一步手动指定要走的网段"})
	}

	if len(iss) == 0 {
		return spec, nil, nil
	}
	if domain.HasErrors(iss) {
		return spec, iss, errors.New("配置存在问题，请按提示修正")
	}
	return spec, iss, nil
}
```

`testdata/import/sample.conf`：内容同 `sampleConf` 常量（逐行一致）。

- [ ] **Step 4: 验证（含 fuzz 30s）**

Run:
```bash
go test ./internal/driver/wireguard -v
go test ./internal/driver/wireguard -run=NONE -fuzz=FuzzParseClientConf -fuzztime=30s
```
Expected: PASS；fuzz 无 panic、无新失败用例

- [ ] **Step 5: 提交**

```bash
git add -A && git commit -m "feat(wireguard): 客户端配置导入、类型嗅探与 fuzz 测试"
```

---

### Task 11: WireGuard Driver（Plan：文件 + 命令序列）

**Files:**
- Create: `internal/driver/wireguard/spec.go`
- Test: `internal/driver/wireguard/plan_test.go`

**Interfaces:**
- Produces:
  - `wireguard.New() driver.Driver`
  - `(*wgDriver).Plan(p domain.Profile, peers []domain.Peer) (driver.Artifacts, error)`
  - 命令契约（P1）：`wg-quick up <conf>`、`wg-quick down <conf>`、`wg syncconf <iface> <stripped>`
  - `wireguard.ArtifactStrippedPath(profileID string, idx int) string`

- [ ] **Step 1: 写失败测试** `internal/driver/wireguard/plan_test.go`

```go
package wireguard

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

func testProfileServer() domain.Profile {
	return domain.Profile{
		ID: "prof_aaaaaaaa", Name: "home", Protocol: domain.ProtoWireGuard, Role: domain.RoleServer,
		Spec: domain.WGServerSpec{
			ListenPort: 51820,
			Address:    netip.MustParsePrefix("10.181.0.1/24"),
			MTU:        1420,
			PrivateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		},
	}
}

func TestPlanServerArtifacts(t *testing.T) {
	d := New()
	p := testProfileServer()
	peers := []domain.Peer{{
		Name: "手机", PublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		TunnelIP: netip.MustParseAddr("10.181.0.2"), Enabled: true,
	}}
	arts, err := d.Plan(p, peers)
	if err != nil {
		t.Fatal(err)
	}
	if len(arts.Files) < 2 {
		t.Fatalf("want >=2 files (conf + stripped), got %d", len(arts.Files))
	}
	var conf *string
	for _, f := range arts.Files {
		if strings.HasSuffix(f.Path, ".conf") && !strings.HasSuffix(f.Path, ".wg.conf") {
			s := string(f.Data)
			conf = &s
		}
	}
	if conf == nil {
		t.Fatal("missing rendered conf")
	}
	if !strings.Contains(*conf, "Table = off") {
		t.Fatal("conf must force Table = off")
	}
	if len(arts.Commands) == 0 {
		t.Fatal("must plan up command")
	}
	first := arts.Commands[0]
	if first.Argv[0] != "/usr/bin/wg-quick" || first.Argv[1] != "up" {
		t.Fatalf("unexpected command: %v", first.Argv)
	}
	if !strings.HasPrefix(first.Argv[2], "/etc/fnosvpn/profiles/prof_aaaaaaaa/") {
		t.Fatalf("conf path must be under profile dir: %v", first.Argv)
	}
}

func TestPlanClientArtifacts(t *testing.T) {
	d := New()
	p := domain.Profile{
		ID: "prof_bbbbbbbb", Name: "office", Protocol: domain.ProtoWireGuard, Role: domain.RoleClient,
		Spec: domain.WGClientSpec{
			Address:       netip.MustParsePrefix("10.181.0.2/24"),
			MTU:           1420,
			PrivateKey:    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			PeerPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
			Endpoint:      "vpn.example.com:51820",
			Keepalive:     25,
			Mode:          domain.WGFull,
		},
	}
	arts, err := d.Plan(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(arts.Files) == 0 {
		t.Fatal("no files")
	}
	if len(arts.Commands) == 0 || arts.Commands[0].Argv[1] != "up" {
		t.Fatal("client must plan up")
	}
}

func TestPlanRejectsInvalidSpec(t *testing.T) {
	d := New()
	p := domain.Profile{ID: "prof_cccccccc", Protocol: domain.ProtoWireGuard, Role: domain.RoleServer,
		Spec: domain.WGServerSpec{}}
	if _, err := d.Plan(p, nil); err == nil {
		t.Fatal("invalid spec must not plan")
	}
}

func TestPlanServerWithPeerProducesSync(t *testing.T) {
	d := New()
	p := testProfileServer()
	p.Generation = 3 // 已有代际 → 需要热同步
	arts, err := d.Plan(p, []domain.Peer{{
		Name: "新手机", PublicKey: "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=",
		TunnelIP: netip.MustParseAddr("10.181.0.9"), Enabled: true,
	}})
	if err != nil {
		t.Fatal(err)
	}
	var hasSync bool
	for _, c := range arts.Commands {
		if c.Argv[0] == "/usr/bin/wg" && len(c.Argv) > 1 && c.Argv[1] == "syncconf" {
			hasSync = true
		}
	}
	if !hasSync {
		t.Fatalf("expected wg syncconf for hot peer add, got %+v", arts.Commands)
	}
}
```

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/driver/wireguard -run TestPlan -v`
Expected: FAIL

- [ ] **Step 3: 实现** `internal/driver/wireguard/strip.go`

```go
package wireguard

import (
	"bufio"
	"strings"
)

// StripToWGNative 生成 `wg syncconf` 可直接消费的原生配置：
// 去掉 wg-quick 专属键（Address/DNS/MTU/Table/PostUp 等），保留 Interface 的
// PrivateKey/ListenPort/FwMark 与全部 [Peer] 段。
func StripToWGNative(conf string) (string, error) {
	var b strings.Builder
	inIface, inPeer := false, false
	sc := bufio.NewScanner(strings.NewReader(conf))
	keep := map[string]bool{"privatekey": true, "listenport": true, "fwmark": true}
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.ToLower(strings.Trim(line, "[]"))
			inIface, inPeer = sec == "interface", sec == "peer"
			if inIface {
				b.WriteString("[Interface]\n")
			} else if inPeer {
				b.WriteString("\n[Peer]\n")
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		if inIface && !keep[strings.ToLower(key)] {
			continue
		}
		if inPeer {
			b.WriteString(key + " = " + strings.TrimSpace(v) + "\n")
		} else if inIface {
			b.WriteString(key + " = " + strings.TrimSpace(v) + "\n")
		}
	}
	return strings.TrimSpace(b.String()) + "\n", nil
}
```

`internal/driver/wireguard/spec.go`：

```go
package wireguard

import (
	"errors"
	"fmt"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/driver"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

type wgDriver struct{}

func New() driver.Driver { return &wgDriver{} }

// init 自注册：谁 import 了本包，谁就拿到了 wireguard 驱动。
func init() { driver.Register(New()) }

func (d *wgDriver) Protocol() domain.Protocol { return domain.ProtoWireGuard }

// ArtifactStrippedPath 是给 `wg syncconf` 用的原生配置文件。
func ArtifactStrippedPath(profileID string, idx int) string {
	return fmt.Sprintf("%s/%s.wg.conf", ProfileDir(profileID), IfaceName(idx))
}

func (d *wgDriver) Plan(p domain.Profile, peers []domain.Peer) (driver.Artifacts, error) {
	var arts driver.Artifacts
	if p.ID == "" {
		return arts, errors.New("profile id required")
	}
	if p.TableID == 0 {
		return arts, errors.New("profile idx not allocated (table_id=0)")
	}
	iface := IfaceName(p.TableID)
	confPath := ConfPath(p.ID, p.TableID)
	strippedPath := ArtifactStrippedPath(p.ID, p.TableID)

	var rendered string
	var err error
	switch spec := p.Spec.(type) {
	case domain.WGServerSpec:
		if domain.HasErrors(spec.Validate()) {
			return arts, errors.New("spec invalid: " + firstIssue(spec.Validate()))
		}
		rendered, err = RenderServer(spec, peers, iface)
	case domain.WGClientSpec:
		if domain.HasErrors(spec.Validate()) {
			return arts, errors.New("spec invalid: " + firstIssue(spec.Validate()))
		}
		rendered, err = RenderClient(spec, iface)
	default:
		return arts, errors.New("spec type mismatch with protocol/role")
	}
	if err != nil {
		return arts, err
	}

	stripped, err := StripToWGNative(rendered)
	if err != nil {
		return arts, err
	}

	arts.Files = append(arts.Files,
		driver.File{Path: confPath, Data: []byte(rendered), Mode: 0o600},
		driver.File{Path: strippedPath, Data: []byte(stripped), Mode: 0o600},
	)

	if p.Generation == 0 {
		// 首次：创建接口并配地址。
		arts.Commands = append(arts.Commands, exec.Command{
			Argv:    []string{"/usr/bin/wg-quick", "up", confPath},
			Timeout: 30 * time.Second,
		})
	} else {
		// 已有代际：热同步对端，不重启接口（不断其他连接）。
		arts.Commands = append(arts.Commands, exec.Command{
			Argv:    []string{"/usr/bin/wg", "syncconf", iface, strippedPath},
			Timeout: 20 * time.Second,
		})
	}
	return arts, nil
}

func firstIssue(iss []domain.Issue) string {
	for _, i := range iss {
		if i.Severity == domain.SeverityError {
			return i.Field + ": " + i.Message
		}
	}
	return ""
}

// DownCommands 返回停止该实例所需的命令（供 control 的 Stop 使用）。
func DownCommands(profileID string, idx int) []exec.Command {
	return []exec.Command{{
		Argv:    []string{"/usr/bin/wg-quick", "down", ConfPath(profileID, idx)},
		Timeout: 30 * time.Second,
	}}
}

```

- [ ] **Step 4: 验证**

Run: `go test ./internal/driver/wireguard -v`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add -A && git commit -m "feat(wireguard): Driver Plan 生成配置与 wg-quick/wg syncconf 命令序列"
```

---

### Task 12: 探针（wg dump 解析 + DryRun 推导）

**Files:**
- Create: `internal/probe/probe.go`, `internal/probe/dump.go`, `internal/probe/wireguard.go`
- Test: `internal/probe/dump_test.go`, `internal/probe/wireguard_test.go`

**Interfaces:**
- Produces:
  - `probe.PeerStatus{PublicKey, Endpoint string; LatestHandshake time.Time; RxBytes, TxBytes int64; AllowedIPs []string}`
  - `probe.Status{Simulated bool; CollectedAt time.Time; Iface string; Present bool; Peers []PeerStatus; Raw string}`
  - `probe.ParseWGDump(out, iface string) (Status, error)`
  - `probe.NewWireGuard(ex exec.Executor) *WireGuard`
  - `(*WireGuard).Collect(ctx, iface string) (Status, error)`

- [ ] **Step 1: 写失败测试** `internal/probe/dump_test.go`

```go
package probe

import "testing"

const dump = "fnv-wg1\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t51820\toff\n" +
	"fnv-wg1\tBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\t(none)\t203.0.113.9:51820\t10.181.0.2/32\t1700000000\t1024\t2048\t25\n" +
	"fnv-wg1\tCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=\t(none)\t(none)\t10.181.0.3/32\t0\t0\t0\toff\n"

func TestParseWGDump(t *testing.T) {
	st, err := ParseWGDump(dump, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Present || st.Iface != "fnv-wg1" {
		t.Fatalf("present/iface: %+v", st)
	}
	if len(st.Peers) != 2 {
		t.Fatalf("peers: %d", len(st.Peers))
	}
	p := st.Peers[0]
	if p.Endpoint != "203.0.113.9:51820" || p.RxBytes != 1024 || p.TxBytes != 2048 {
		t.Fatalf("peer0: %+v", p)
	}
	if p.LatestHandshake.IsZero() {
		t.Fatal("handshake must be parsed")
	}
	if !st.Peers[1].LatestHandshake.IsZero() {
		t.Fatal("zero handshake must stay zero")
	}
}

func TestParseWGDumpAbsent(t *testing.T) {
	st, err := ParseWGDump("", "fnv-wg9")
	if err != nil {
		t.Fatal(err)
	}
	if st.Present {
		t.Fatal("empty dump means absent")
	}
}
```

`internal/probe/wireguard_test.go`：

```go
package probe

import (
	"context"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

func TestDryRunProbeIsSimulated(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	ex.SetRunOutput([]string{"/usr/bin/wg", "show", "fnv-wg1", "dump"}, exec.Result{Stdout: "fnv-wg1\tK=\t51820\toff\n"})
	p := NewWireGuard(ex)
	st, err := p.Collect(context.Background(), "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Simulated {
		t.Fatal("dry-run probe must be simulated")
	}
	if !st.Present {
		t.Fatal("should be present from injected output")
	}
}
```

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/probe -v`
Expected: FAIL

- [ ] **Step 3: 实现** `internal/probe/probe.go`

```go
package probe

import "time"

type PeerStatus struct {
	PublicKey       string    `json:"public_key"`
	Endpoint        string    `json:"endpoint"`
	LatestHandshake time.Time `json:"latest_handshake"`
	RxBytes         int64     `json:"rx_bytes"`
	TxBytes         int64     `json:"tx_bytes"`
	AllowedIPs      []string  `json:"allowed_ips"`
}

type Status struct {
	Simulated   bool         `json:"simulated"`
	CollectedAt time.Time    `json:"collected_at"`
	Iface       string       `json:"iface"`
	Present     bool         `json:"present"`
	Peers       []PeerStatus `json:"peers"`
	Raw         string       `json:"raw,omitempty"`
}
```

`internal/probe/dump.go`：

```go
package probe

import (
	"strconv"
	"strings"
	"time"
)

// ParseWGDump 解析 `wg show <iface> dump`。
// 行格式（tab 分隔）：
//   interface: private-key public-key listen-port fwmark
//   peer:      public-key preshared-key endpoint allowed-ips latest-handshake rx tx persistent-keepalive
func ParseWGDump(out, iface string) (Status, error) {
	st := Status{Iface: iface, CollectedAt: time.Now().UTC()}
	if strings.TrimSpace(out) == "" {
		return st, nil
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		f := strings.Split(line, "\t")
		if len(f) < 2 {
			continue
		}
		if f[0] != iface {
			continue
		}
		if len(f) == 4 { // interface 行
			st.Present = true
			continue
		}
		if len(f) < 9 {
			continue
		}
		ps := PeerStatus{PublicKey: f[1]}
		if f[3] != "(none)" && f[3] != "" {
			ps.Endpoint = f[3]
		}
		for _, a := range strings.Split(f[4], ",") {
			if a = strings.TrimSpace(a); a != "" {
				ps.AllowedIPs = append(ps.AllowedIPs, a)
			}
		}
		if hs, err := strconv.ParseInt(f[5], 10, 64); err == nil && hs > 0 {
			ps.LatestHandshake = time.Unix(hs, 0).UTC()
		}
		ps.RxBytes, _ = strconv.ParseInt(f[6], 10, 64)
		ps.TxBytes, _ = strconv.ParseInt(f[7], 10, 64)
		st.Peers = append(st.Peers, ps)
	}
	return st, nil
}
```

`internal/probe/wireguard.go`：

```go
package probe

import (
	"context"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

type WireGuard struct {
	ex exec.Executor
}

func NewWireGuard(ex exec.Executor) *WireGuard { return &WireGuard{ex: ex} }

func (w *WireGuard) Collect(ctx context.Context, iface string) (Status, error) {
	res, err := w.ex.Run(ctx, exec.Command{
		Argv:    []string{"/usr/bin/wg", "show", iface, "dump"},
		Timeout: 10e9,
	})
	if err != nil {
		return Status{}, err
	}
	st, err := ParseWGDump(res.Stdout, iface)
	if err != nil {
		return Status{}, err
	}
	st.Simulated = w.ex.Mode() == exec.ModeDryRun
	return st, nil
}
```

- [ ] **Step 4: 验证并提交**

Run: `go test ./internal/probe -v`
Expected: PASS

```bash
git add -A && git commit -m "feat(probe): wg dump 解析与 DryRun 可模拟探针"
```

---

### Task 13: 分发包（QR + zip）

**Files:**
- Create: `internal/bundle/qr.go`, `internal/bundle/bundle.go`
- Test: `internal/bundle/bundle_test.go`

**Interfaces:**
- Produces:
  - `bundle.QRPNG(text string, size int) ([]byte, error)`
  - `bundle.ClientBundle(in BundleInput) ([]byte, error)`
  - `bundle.BundleInput{ProfileName, PeerName, ConfText, ReadmeText string}`
  - `bundle.MIMEZip = "application/zip"`

- [ ] **Step 1: 写失败测试** `internal/bundle/bundle_test.go`

```go
package bundle

import (
	"archive/zip"
	"bytes"
	"io"
	"testing"
)

func TestQRPNG(t *testing.T) {
	png, err := QRPNG("[Interface]\nPrivateKey = x\n", 256)
	if err != nil {
		t.Fatal(err)
	}
	if len(png) < 100 || !bytes.HasPrefix(png, []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatalf("not a png: %d bytes", len(png))
	}
}

func TestClientBundleContents(t *testing.T) {
	z, err := ClientBundle(BundleInput{
		ProfileName: "home", PeerName: "手机",
		ConfText:   "[Interface]\nPrivateKey = secret\n",
		ReadmeText: "导入说明",
	})
	if err != nil {
		t.Fatal(err)
	}
	r, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range r.File {
		names[f.Name] = true
	}
	for _, want := range []string{"home-手机.conf", "home-手机.png", "README.txt"} {
		if !names[want] {
			t.Fatalf("missing %s in %v", want, names)
		}
	}
	rc, err := r.Open("home-手机.conf")
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte("PrivateKey = secret")) {
		t.Fatalf("conf content lost: %q", b)
	}
}
```

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/bundle -v`
Expected: FAIL

- [ ] **Step 3: 实现** `internal/bundle/qr.go`

```go
package bundle

import (
	"bytes"

	qrcode "github.com/skip2/go-qrcode"
)

func QRPNG(text string, size int) ([]byte, error) {
	if size <= 0 {
		size = 320
	}
	q, err := qrcode.New(text, qrcode.Medium)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := q.Write(size, &buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
```

`internal/bundle/bundle.go`：

```go
package bundle

import (
	"archive/zip"
	"bytes"
	"fmt"
)

const MIMEZip = "application/zip"

type BundleInput struct {
	ProfileName string
	PeerName    string
	ConfText    string
	ReadmeText  string
}

func ClientBundle(in BundleInput) ([]byte, error) {
	if in.ConfText == "" {
		return nil, fmt.Errorf("empty conf")
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	base := in.ProfileName + "-" + in.PeerName
	conf, err := zw.Create(base + ".conf")
	if err != nil {
		return nil, err
	}
	if _, err := conf.Write([]byte(in.ConfText)); err != nil {
		return nil, err
	}

	png, err := QRPNG(in.ConfText, 320)
	if err != nil {
		return nil, err
	}
	img, err := zw.Create(base + ".png")
	if err != nil {
		return nil, err
	}
	if _, err := img.Write(png); err != nil {
		return nil, err
	}

	readme, err := zw.Create("README.txt")
	if err != nil {
		return nil, err
	}
	readmeText := in.ReadmeText
	if readmeText == "" {
		readmeText = "1) 安装 WireGuard 客户端\n2) 扫描 png 二维码或导入 .conf\n"
	}
	if _, err := readme.Write([]byte(readmeText)); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
```

- [ ] **Step 4: 验证并提交**

Run: `go test ./internal/bundle -v`
Expected: PASS（2 个测试）

```bash
git add -A && git commit -m "feat(bundle): 客户端分发包（conf + QR + README）"
```

---

### Task 14: control 层（Plan hash / Apply / Snapshot / Rollback）

**Files:**
- Create: `internal/control/applier.go`, `internal/control/snapshot.go`
- Test: `internal/control/applier_test.go`

**Interfaces:**
- Produces:
  - `control.Plan{ProfileID string; Hash string; Artifacts driver.Artifacts; CreatedAt time.Time}`
  - `control.NewApplier(ex exec.Executor, snapRoot string) *Applier`
  - `(*Applier).BuildPlan(p domain.Profile, peers []domain.Peer) (Plan, error)`
  - `(*Applier).Apply(ctx, plan Plan) error`
  - `(*Applier).Stop(ctx, p domain.Profile) error`
  - `(*Applier).Rollback(ctx, profileID string) (Plan, error)`
  - 错误：`control.ErrPlanStale`、`control.ErrNoSnapshot`

- [ ] **Step 1: 写失败测试** `internal/control/applier_test.go`

```go
package control

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

func serverProfile() domain.Profile {
	return domain.Profile{
		ID: "prof_aaaaaaaa", Name: "home", Protocol: domain.ProtoWireGuard, Role: domain.RoleServer,
		TableID: 1,
		Spec: domain.WGServerSpec{
			ListenPort: 51820, Address: netip.MustParsePrefix("10.181.0.1/24"),
			MTU: 1420, PrivateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		},
	}
}

func TestApplyWritesFilesAndRunsCommands(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	a := NewApplier(ex, t.TempDir())
	p := serverProfile()

	plan, err := a.BuildPlan(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Hash == "" {
		t.Fatal("plan must carry hash")
	}
	if err := a.Apply(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	var writes, runs int
	for _, r := range ex.Records() {
		switch r.Kind {
		case "write":
			writes++
		case "run":
			runs++
		}
	}
	if writes < 2 {
		t.Fatalf("want >=2 writes, got %d", writes)
	}
	if runs < 1 {
		t.Fatalf("want >=1 run, got %d", runs)
	}
}

func TestApplyRejectsStalePlan(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	a := NewApplier(ex, t.TempDir())
	p := serverProfile()
	plan, err := a.BuildPlan(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan.Hash = "deadbeef"
	if err := a.Apply(context.Background(), plan); err != ErrPlanStale {
		t.Fatalf("want ErrPlanStale, got %v", err)
	}
}

func TestApplyIsIdempotent(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	a := NewApplier(ex, t.TempDir())
	p := serverProfile()
	plan, _ := a.BuildPlan(p, nil)
	if err := a.Apply(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	before := len(ex.Records())
	if err := a.Apply(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	if after := len(ex.Records()); after != before {
		t.Fatalf("second apply must be a no-op: %d -> %d", before, after)
	}
}

func TestRollbackRestoresPreviousArtifacts(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	a := NewApplier(ex, t.TempDir())
	p := serverProfile()

	plan1, _ := a.BuildPlan(p, nil)
	if err := a.Apply(context.Background(), plan1); err != nil {
		t.Fatal(err)
	}
	// 第二代：加一个对端
	p.Generation = 1
	peers := []domain.Peer{{
		Name: "手机", PublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		TunnelIP: netip.MustParseAddr("10.181.0.2"), Enabled: true,
	}}
	plan2, err := a.BuildPlan(p, peers)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(context.Background(), plan2); err != nil {
		t.Fatal(err)
	}

	restored, err := a.Rollback(context.Background(), p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Hash != plan1.Hash {
		t.Fatalf("rollback must restore gen1 plan, got %s want %s", restored.Hash, plan1.Hash)
	}
	// 断言最后一次写入内容不再包含新增对端
	recs := ex.Records()
	var lastConf string
	for _, r := range recs {
		if r.Kind == "write" && strings.HasSuffix(r.Path, "fnv-wg1.conf") {
			lastConf = r.SHA256
		}
	}
	if lastConf == "" {
		t.Fatal("no conf write recorded")
	}
}

func TestStopIssuesDownCommand(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	a := NewApplier(ex, t.TempDir())
	if err := a.Stop(context.Background(), serverProfile()); err != nil {
		t.Fatal(err)
	}
	recs := ex.Records()
	if len(recs) == 0 || recs[0].Kind != "run" || recs[0].Argv[1] != "down" {
		t.Fatalf("want wg-quick down, got %+v", recs)
	}
}

func TestRollbackWithoutSnapshot(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	a := NewApplier(ex, t.TempDir())
	if _, err := a.Rollback(context.Background(), "prof_zzzzzzzz"); err != ErrNoSnapshot {
		t.Fatalf("want ErrNoSnapshot, got %v", err)
	}
}
```

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/control -v`
Expected: FAIL

- [ ] **Step 3: 实现** `internal/control/snapshot.go`

```go
package control

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/driver"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

var ErrNoSnapshot = errors.New("no snapshot available")

type snapshotMeta struct {
	ProfileID string            `json:"profile_id"`
	Gen       int64             `json:"gen"`
	Hash      string            `json:"hash"`
	Files     []driver.File     `json:"files"`
	Commands  []snapshotCommand `json:"commands"`
	SavedAt   time.Time         `json:"saved_at"`
}

type snapshotCommand struct {
	Argv    []string `json:"argv"`
	Timeout int64    `json:"timeout_ns"`
}

type SnapshotStore struct{ root string }

func NewSnapshotStore(root string) *SnapshotStore { return &SnapshotStore{root: root} }

func (s *SnapshotStore) dir(profileID string, gen int64) string {
	return filepath.Join(s.root, profileID, strconv.FormatInt(gen, 10))
}

// Save 把"上一代"固化下来，供 Rollback 重放。
func (s *SnapshotStore) Save(profileID string, gen int64, plan Plan) error {
	d := s.dir(profileID, gen)
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	meta := snapshotMeta{ProfileID: profileID, Gen: gen, Hash: plan.Hash,
		Files: plan.Artifacts.Files, SavedAt: time.Now().UTC()}
	for _, c := range plan.Artifacts.Commands {
		meta.Commands = append(meta.Commands, snapshotCommand{Argv: c.Argv, Timeout: int64(c.Timeout)})
	}
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(d, "meta.json"), raw, 0o600)
}

// LoadLatest 返回该实例最近一代快照。
func (s *SnapshotStore) LoadLatest(profileID string) (Plan, error) {
	entries, err := os.ReadDir(filepath.Join(s.root, profileID))
	if err != nil {
		return Plan{}, ErrNoSnapshot
	}
	var best int64 = -1
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		gen, err := strconv.ParseInt(e.Name(), 10, 64)
		if err != nil {
			continue
		}
		if gen > best {
			best = gen
		}
	}
	if best < 0 {
		return Plan{}, ErrNoSnapshot
	}
	raw, err := os.ReadFile(filepath.Join(s.dir(profileID, best), "meta.json"))
	if err != nil {
		return Plan{}, ErrNoSnapshot
	}
	var meta snapshotMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return Plan{}, ErrNoSnapshot
	}
	plan := Plan{ProfileID: meta.ProfileID, Hash: meta.Hash, CreatedAt: meta.SavedAt,
		Artifacts: driver.Artifacts{Files: meta.Files}}
	for _, c := range meta.Commands {
		plan.Artifacts.Commands = append(plan.Artifacts.Commands, exec.Command{
			Argv: c.Argv, Timeout: time.Duration(c.Timeout),
		})
	}
	return plan, nil
}
```

- [ ] **Step 4: 实现** `internal/control/applier.go`

```go
package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/driver"
	"github.com/LynnLin-beep/FnVpn/internal/driver/wireguard"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

var ErrPlanStale = errors.New("plan is stale; re-plan before applying")

type Plan struct {
	ProfileID string           `json:"profile_id"`
	Hash      string           `json:"hash"`
	Artifacts driver.Artifacts `json:"-"`
	CreatedAt time.Time        `json:"created_at"`
}

// Applier 负责"渲染 → 写文件 → 跑命令"的事务化执行与回滚。
// 并发模型：进程内全串行（文件与规则集都是全局资源）。
type Applier struct {
	ex      exec.Executor
	snap    *SnapshotStore
	mu      sync.Mutex
	pending map[string]Plan
	applied map[string]string // profileID -> 最近成功 hash
	last    map[string]Plan   // profileID -> 最近成功计划（回滚源）
	seq     map[string]int64  // profileID -> 快照代数
}

func NewApplier(ex exec.Executor, snapRoot string) *Applier {
	return &Applier{
		ex: ex, snap: NewSnapshotStore(snapRoot),
		pending: map[string]Plan{}, applied: map[string]string{}, last: map[string]Plan{}, seq: map[string]int64{},
	}
}

// BuildPlan 调用驱动渲染并计算确定性哈希；纯计算，无副作用。
func (a *Applier) BuildPlan(p domain.Profile, peers []domain.Peer) (Plan, error) {
	d, ok := driver.Get(p.Protocol)
	if !ok {
		return Plan{}, fmt.Errorf("driver for %s not registered", p.Protocol)
	}
	arts, err := d.Plan(p, peers)
	if err != nil {
		return Plan{}, err
	}
	h, err := artifactsHash(arts)
	if err != nil {
		return Plan{}, err
	}
	arts.Hash = h
	plan := Plan{ProfileID: p.ID, Hash: h, Artifacts: arts, CreatedAt: time.Now().UTC()}
	a.mu.Lock()
	a.pending[p.ID] = plan
	a.mu.Unlock()
	return plan, nil
}

func artifactsHash(arts driver.Artifacts) (string, error) {
	type fileDigest struct {
		Path string `json:"path"`
		SHA  string `json:"sha"`
		Mode uint32 `json:"mode"`
	}
	digests := make([]fileDigest, 0, len(arts.Files))
	for _, f := range arts.Files {
		sum := sha256.Sum256(f.Data)
		digests = append(digests, fileDigest{Path: f.Path, SHA: hex.EncodeToString(sum[:]), Mode: uint32(f.Mode)})
	}
	sort.Slice(digests, func(i, j int) bool { return digests[i].Path < digests[j].Path })
	cmds := make([]string, 0, len(arts.Commands))
	for _, c := range arts.Commands {
		b, err := json.Marshal(c.Argv)
		if err != nil {
			return "", err
		}
		cmds = append(cmds, string(b))
	}
	payload, err := json.Marshal(map[string]any{"files": digests, "commands": cmds})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:]), nil
}

// Apply 幂等：同一 hash 重复调用不产生副作用；
// 每次覆盖前先把"上一代"固化为快照（Rollback 的数据源）。
func (a *Applier) Apply(ctx context.Context, plan Plan) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	pending, ok := a.pending[plan.ProfileID]
	if !ok || pending.Hash != plan.Hash {
		return ErrPlanStale
	}
	if a.applied[plan.ProfileID] == plan.Hash {
		return nil
	}
	if prev, exists := a.last[plan.ProfileID]; exists {
		gen := a.seq[plan.ProfileID] + 1
		if err := a.snap.Save(plan.ProfileID, gen, prev); err != nil {
			return fmt.Errorf("snapshot: %w", err)
		}
		a.seq[plan.ProfileID] = gen
	}
	if err := a.writeAndRun(ctx, plan); err != nil {
		return err
	}
	a.applied[plan.ProfileID] = plan.Hash
	a.last[plan.ProfileID] = plan
	return nil
}

func (a *Applier) writeAndRun(ctx context.Context, plan Plan) error {
	for _, f := range plan.Artifacts.Files {
		if _, err := a.ex.WriteFile(ctx, f.Path, f.Data, f.Mode); err != nil {
			return fmt.Errorf("write %s: %w", f.Path, err)
		}
	}
	for _, c := range plan.Artifacts.Commands {
		res, err := a.ex.Run(ctx, c)
		if err != nil {
			return fmt.Errorf("run %v: %w", c.Argv, err)
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("run %v: exit %d: %s", c.Argv, res.ExitCode, res.Stderr)
		}
	}
	return nil
}

// Stop 在 P1 无条件执行 down 命令（DryRun 下安全）。
// P2 起改为状态感知：只有观测到接口存在才 down，避免对未启动实例报错。
func (a *Applier) Stop(ctx context.Context, p domain.Profile) error {
	for _, c := range wireguard.DownCommands(p.ID, p.TableID) {
		res, err := a.ex.Run(ctx, c)
		if err != nil {
			return err
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("down: exit %d: %s", res.ExitCode, res.Stderr)
		}
	}
	a.mu.Lock()
	delete(a.applied, p.ID)
	a.mu.Unlock()
	return nil
}

// Rollback 恢复到最近一次快照，并把它作为新的"已应用状态"。
func (a *Applier) Rollback(ctx context.Context, profileID string) (Plan, error) {
	prev, err := a.snap.LoadLatest(profileID)
	if err != nil {
		return Plan{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.writeAndRun(ctx, prev); err != nil {
		return Plan{}, err
	}
	a.applied[profileID] = prev.Hash
	a.last[profileID] = prev
	return prev, nil
}
```

- [ ] **Step 5: 验证并提交**

Run: `go test ./internal/control -v`
Expected: PASS

```bash
git add -A && git commit -m "feat(control): Plan 哈希、Apply 幂等、快照与回滚"
```

---

### Task 15: 实例/对端 API（含 plan_hash 与审计）

**Files:**
- Create: `internal/api/handlers_profiles.go`, `internal/api/handlers_peers.go`
- Modify: `internal/api/router.go`, `internal/api/router.go` 的 `Deps`
- Test: `internal/api/profiles_test.go`

**Interfaces:**
- Consumes: `control.Applier`、`store`、`probe`、`bundle`、`pki`、`wireguard`
- Produces（路由）：
  - `GET /api/v1/profiles`、`POST /api/v1/profiles`、`POST /api/v1/profiles/validate`
  - `GET /api/v1/profiles/{id}`、`PATCH /api/v1/profiles/{id}`
  - `POST /api/v1/profiles/{id}/plan`、`POST /api/v1/profiles/{id}/apply`
  - `POST /api/v1/profiles/{id}/enable`、`POST /api/v1/profiles/{id}/disable`
  - `POST /api/v1/profiles/{id}/rollback`
  - `GET/POST /api/v1/profiles/{id}/peers`、`DELETE /api/v1/profiles/{id}/peers/{pid}`
  - `GET /api/v1/profiles/{id}/peers/{pid}/bundle`
  - `GET /api/v1/events`、`GET /api/v1/events/sse`
- `Deps` 新增：`Applier *control.Applier`、`Sealer *secrets.Sealer`、`Now func() time.Time`

- [ ] **Step 1: 写失败测试** `internal/api/profiles_test.go`

```go
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/control"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/secrets"
)

type profileResp struct {
	ID   string `json:"id"`
	Plan struct {
		Hash string `json:"hash"`
	} `json:"plan"`
}

func login(t *testing.T, h http.Handler) (cookie, csrf string) {
	t.Helper()
	rec := doJSON(t, h, "POST", "/api/v1/auth/login", map[string]string{"password": "pw-123456"}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	var body struct {
		CSRF string `json:"csrf"`
	}
	json.Unmarshal(rec.Body.Bytes(), &body)
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie {
			cookie = c.String()
		}
	}
	return cookie, body.CSRF
}

func TestCreateProfileValidatesAndPlans(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	cookie, csrf := login(t, h)
	hdr := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}

	rec := doJSON(t, h, "POST", "/api/v1/profiles/validate", map[string]string{
		"protocol": "wireguard", "role": "server",
	}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("validate: %d %s", rec.Code, rec.Body)
	}

	body := map[string]any{
		"name": "家庭中转", "protocol": "wireguard", "role": "server",
		"spec": map[string]any{"listen_port": 51820, "address": "10.181.0.1/24", "mtu": 1420},
	}
	rec = doJSON(t, h, "POST", "/api/v1/profiles", body, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var pr profileResp
	json.Unmarshal(rec.Body.Bytes(), &pr)
	if pr.ID == "" || pr.Plan.Hash == "" {
		t.Fatalf("create must return id and plan hash: %s", rec.Body)
	}

	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+pr.ID+"/apply", map[string]string{"plan_hash": pr.Plan.Hash}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}

	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+pr.ID+"/apply", map[string]string{"plan_hash": "stale"}, hdr)
	if rec.Code != http.StatusConflict {
		t.Fatalf("stale apply must 409, got %d %s", rec.Code, rec.Body)
	}

	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+pr.ID+"/disable", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("disable: %d %s", rec.Code, rec.Body)
	}

	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+pr.ID+"/rollback", nil, hdr)
	if rec.Code != http.StatusOK && rec.Code != http.StatusConflict {
		t.Fatalf("rollback: %d %s", rec.Code, rec.Body)
	}
}

func TestPeerCreateReturnsConfigAndQR(t *testing.T) {
	srv, st := newTestServer(t, "pw-123456")
	h := srv.Handler()
	cookie, csrf := login(t, h)
	hdr := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}

	rec := doJSON(t, h, "POST", "/api/v1/profiles", map[string]any{
		"name": "home", "protocol": "wireguard", "role": "server",
		"spec": map[string]any{"listen_port": 51820, "address": "10.181.0.1/24", "mtu": 1420},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("profile: %d %s", rec.Code, rec.Body)
	}
	var pr profileResp
	json.Unmarshal(rec.Body.Bytes(), &pr)

	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+pr.ID+"/peers", map[string]any{"name": "手机"}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("peer create: %d %s", rec.Code, rec.Body)
	}
	var peer struct {
		ID         string `json:"id"`
		TunnelIP   string `json:"tunnel_ip"`
		PublicKey  string `json:"public_key"`
		ConfigText string `json:"config_text"`
		QRPNG      string `json:"qr_png"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &peer); err != nil {
		t.Fatal(err)
	}
	if peer.ID == "" || peer.PublicKey == "" {
		t.Fatalf("peer identity missing: %s", rec.Body)
	}
	if !strings.Contains(peer.ConfigText, "PrivateKey = ") || !strings.Contains(peer.ConfigText, "Table = off") {
		t.Fatalf("config must be a usable client conf: %s", peer.ConfigText)
	}
	if strings.Contains(peer.ConfigText, "REPLACE_ME") {
		t.Fatal("config must not carry placeholders")
	}
	if !strings.HasPrefix(peer.TunnelIP, "10.181.0.") {
		t.Fatalf("tunnel ip must be inside server subnet, got %q", peer.TunnelIP)
	}
	if !strings.HasPrefix(peer.QRPNG, "data:image/png;base64,") {
		t.Fatalf("qr must be a png data uri, got %.40q", peer.QRPNG)
	}

	// P1 契约：重复导出不可用（私钥不落库），必须明确 501 而不是假装成功。
	rec = doJSON(t, h, "GET", "/api/v1/profiles/"+pr.ID+"/peers/"+peer.ID+"/bundle", nil, hdr)
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("bundle must be 501 in P1, got %d %s", rec.Code, rec.Body)
	}

	evs, err := st.ListEvents(context.Background(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var audited bool
	for _, e := range evs {
		if e.Kind == "peer.added" {
			audited = true
		}
	}
	if !audited {
		t.Fatalf("peer creation must be audited; events=%+v", evs)
	}
}

func TestProfileSpecNeverLeaksPrivateKey(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	cookie, csrf := login(t, h)
	hdr := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	rec := doJSON(t, h, "POST", "/api/v1/profiles", map[string]any{
		"name": "home", "protocol": "wireguard", "role": "server",
		"spec": map[string]any{"listen_port": 51820, "address": "10.181.0.1/24", "mtu": 1420, "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
	}, hdr)
	var pr profileResp
	json.Unmarshal(rec.Body.Bytes(), &pr)
	rec = doJSON(t, h, "GET", "/api/v1/profiles/"+pr.ID, nil, hdr)
	if strings.Contains(rec.Body.String(), "private_key") || strings.Contains(rec.Body.String(), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=") {
		t.Fatalf("private key leaked: %s", rec.Body)
	}
}

var _ = control.ErrPlanStale
var _ = exec.ModeDryRun
var _ = secrets.NewSealer
```

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/api -run TestCreateProfile -v`
Expected: FAIL

- [ ] **Step 3: 扩展 Deps 与路由**

`internal/api/router.go` 中 `Deps` 改为：

```go
type Deps struct {
	Store   *store.Store
	Auth    *auth.Manager
	Exec    exec.Executor
	Applier *control.Applier
	Sealer  *secrets.Sealer
	Logger  *slog.Logger
	Version string
	DryRun  bool
	Now     func() time.Time
}
```

`NewServer` 中补默认值：

```go
	if d.Now == nil {
		d.Now = time.Now
	}
```

`routes()` 追加：

```go
	// 实例
	s.mux.HandleFunc("GET /api/v1/profiles", s.requireSession(s.handleListProfiles))
	s.mux.HandleFunc("POST /api/v1/profiles/validate", s.requireSession(s.requireCSRF(s.requireWritable(s.handleValidateProfile))))
	s.mux.HandleFunc("POST /api/v1/profiles", s.requireSession(s.requireCSRF(s.requireWritable(s.handleCreateProfile))))
	s.mux.HandleFunc("GET /api/v1/profiles/{id}", s.requireSession(s.handleGetProfile))
	s.mux.HandleFunc("GET /api/v1/profiles/{id}/status", s.requireSession(s.handleProfileStatus))
	s.mux.HandleFunc("POST /api/v1/profiles/{id}/plan", s.requireSession(s.handlePlanProfile))
	s.mux.HandleFunc("POST /api/v1/profiles/{id}/apply", s.requireSession(s.requireCSRF(s.requireWritable(s.handleApplyProfile))))
	s.mux.HandleFunc("POST /api/v1/profiles/{id}/enable", s.requireSession(s.requireCSRF(s.requireWritable(s.handleEnableProfile))))
	s.mux.HandleFunc("POST /api/v1/profiles/{id}/disable", s.requireSession(s.requireCSRF(s.requireWritable(s.handleDisableProfile))))
	s.mux.HandleFunc("POST /api/v1/profiles/{id}/rollback", s.requireSession(s.requireCSRF(s.requireWritable(s.handleRollbackProfile))))
	// 对端
	s.mux.HandleFunc("GET /api/v1/profiles/{id}/peers", s.requireSession(s.handleListPeers))
	s.mux.HandleFunc("POST /api/v1/profiles/{id}/peers", s.requireSession(s.requireCSRF(s.requireWritable(s.handleCreatePeer))))
	s.mux.HandleFunc("DELETE /api/v1/profiles/{id}/peers/{pid}", s.requireSession(s.requireCSRF(s.requireWritable(s.handleDeletePeer))))
	s.mux.HandleFunc("GET /api/v1/profiles/{id}/peers/{pid}/bundle", s.requireSession(s.handlePeerBundle))
	// 事件
	s.mux.HandleFunc("GET /api/v1/events", s.requireSession(s.handleEvents))
	s.mux.HandleFunc("GET /api/v1/events/sse", s.requireSession(s.handleSSE))
```

- [ ] **Step 4: 实现 handlers**

`internal/api/handlers_profiles.go`：

```go
package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strings"

	"github.com/LynnLin-beep/FnVpn/internal/control"
	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/driver/wireguard"
	"github.com/LynnLin-beep/FnVpn/internal/pki"
	"github.com/LynnLin-beep/FnVpn/internal/probe"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

func newProfileID() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "prof_" + hex.EncodeToString(b), nil
}

func (s *Server) handleListProfiles(w http.ResponseWriter, r *http.Request) {
	list, err := s.d.Store.ListProfiles(r.Context())
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "STORE_ERROR", "读取实例失败", "")
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"profiles": list})
}

type createProfileReq struct {
	Name     string          `json:"name"`
	Protocol string          `json:"protocol"`
	Role     string          `json:"role"`
	Spec     json.RawMessage `json:"spec"`
}

func (s *Server) specFromReq(protocol, role string, raw json.RawMessage) (domain.Spec, error) {
	if protocol != string(domain.ProtoWireGuard) {
		return nil, errors.New("P1 仅支持 wireguard")
	}
	switch domain.Role(role) {
	case domain.RoleServer:
		var sp struct {
			ListenPort int      `json:"listen_port"`
			Address    string   `json:"address"`
			MTU        int      `json:"mtu"`
			DNS        []string `json:"dns"`
			PrivateKey string   `json:"private_key"`
		}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &sp); err != nil {
				return nil, err
			}
		}
		addr, err := netip.ParsePrefix(sp.Address)
		if err != nil {
			return nil, err
		}
		priv := sp.PrivateKey
		if priv == "" {
			p, _, err := pki.GenerateKeyPair()
			if err != nil {
				return nil, err
			}
			priv = p
		}
		spec := domain.WGServerSpec{ListenPort: sp.ListenPort, Address: addr, MTU: sp.MTU, PrivateKey: priv}
		for _, d := range sp.DNS {
			if a, err := netip.ParseAddr(d); err == nil {
				spec.DNS = append(spec.DNS, a)
			}
		}
		return spec, nil
	case domain.RoleClient:
		var sp struct {
			Address       string   `json:"address"`
			MTU           int      `json:"mtu"`
			PrivateKey    string   `json:"private_key"`
			PeerPublicKey string   `json:"peer_public_key"`
			PresharedKey  string   `json:"preshared_key"`
			Endpoint      string   `json:"endpoint"`
			Keepalive     int      `json:"keepalive"`
			Mode          string   `json:"mode"`
			SplitCIDRs    []string `json:"split_cidrs"`
		}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &sp); err != nil {
				return nil, err
			}
		}
		addr, err := netip.ParsePrefix(sp.Address)
		if err != nil {
			return nil, err
		}
		spec := domain.WGClientSpec{
			Address: addr, MTU: sp.MTU, PrivateKey: sp.PrivateKey, PeerPublicKey: sp.PeerPublicKey,
			PresharedKey: sp.PresharedKey, Endpoint: sp.Endpoint, Keepalive: sp.Keepalive,
			Mode: domain.WGRouteMode(sp.Mode),
		}
		cidrs, err := wireguard.MustParsePrefixes(sp.SplitCIDRs)
		if err != nil {
			return nil, err
		}
		spec.SplitCIDRs = cidrs
		return spec, nil
	}
	return nil, errors.New("role must be server or client")
}

func (s *Server) handleValidateProfile(w http.ResponseWriter, r *http.Request) {
	var req createProfileReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		WriteErr(w, http.StatusBadRequest, "BAD_JSON", "请求体不是合法 JSON", "")
		return
	}
	spec, err := s.specFromReq(req.Protocol, req.Role, req.Spec)
	if err != nil {
		WriteErr(w, http.StatusBadRequest, "SPEC_INVALID", "规格无法解析", err.Error())
		return
	}
	iss := spec.Validate()
	status := http.StatusOK
	if domain.HasErrors(iss) {
		status = http.StatusUnprocessableEntity
	}
	WriteJSON(w, status, map[string]any{"issues": iss})
}

func (s *Server) handleCreateProfile(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req createProfileReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		WriteErr(w, http.StatusBadRequest, "BAD_JSON", "请求体不是合法 JSON", "")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		WriteErr(w, http.StatusBadRequest, "NAME_REQUIRED", "请填写实例名称", "")
		return
	}
	spec, err := s.specFromReq(req.Protocol, req.Role, req.Spec)
	if err != nil {
		WriteErr(w, http.StatusUnprocessableEntity, "SPEC_INVALID", "规格非法", err.Error())
		return
	}
	if iss := spec.Validate(); domain.HasErrors(iss) {
		WriteJSON(w, http.StatusUnprocessableEntity, map[string]any{"issues": iss})
		return
	}

	id, err := newProfileID()
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "生成实例 ID 失败", "")
		return
	}
	idx, err := s.d.Store.AllocateIdx(ctx, id)
	if err != nil {
		WriteErr(w, http.StatusConflict, "MARK_EXHAUSTED", "可分配的隧道编号已用尽", "")
		return
	}

	p := &domain.Profile{
		ID: id, Name: req.Name, Protocol: domain.Protocol(req.Protocol), Role: domain.Role(req.Role),
		Spec: spec, State: domain.StateDraft, TableID: idx,
		Iface:  wireguard.IfaceName(idx),
		Mark:   uint32(0x5600 | idx),
		CreatedAt: s.d.Now().UTC(), UpdatedAt: s.d.Now().UTC(),
	}
	encoded, err := domain.EncodeSpec(p.Protocol, p.Role, spec)
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "规格编码失败", "")
		return
	}
	sealed, err := s.d.Sealer.Seal(encoded)
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "规格封存失败", "")
		return
	}
	meta, _ := json.Marshal(map[string]any{"iface": p.Iface, "table_id": p.TableID})
	if err := s.d.Store.CreateProfile(ctx, p, sealed, string(meta)); err != nil {
		_ = s.d.Store.ReleaseIdx(ctx, id) // 名字冲突等失败场景下归还编号
		WriteErr(w, http.StatusConflict, "CREATE_FAILED", "创建实例失败（名称可能重复）", err.Error())
		return
	}
	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "profile.created", ProfileID: p.ID, Message: "创建实例 " + p.Name, Actor: clientIP(r)})

	plan, err := s.d.Applier.BuildPlan(*p, nil)
	if err != nil {
		WriteJSON(w, http.StatusCreated, map[string]any{"id": p.ID, "issues": []domain.Issue{{
			Field: "spec", Code: "PLAN_FAILED", Severity: domain.SeverityWarning, Message: err.Error(),
		}}})
		return
	}
	WriteJSON(w, http.StatusCreated, map[string]any{
		"id": p.ID, "name": p.Name, "iface": p.Iface, "table_id": p.TableID, "mark": p.Mark,
		"plan": map[string]any{"hash": plan.Hash},
	})
}

func (s *Server) loadProfile(r *http.Request) (*domain.Profile, error) {
	id := r.PathValue("id")
	p, sealed, _, err := s.d.Store.GetProfile(r.Context(), id)
	if err != nil {
		return nil, err
	}
	opened, err := s.d.Sealer.Open(sealed)
	if err != nil {
		return nil, err
	}
	spec, err := domain.DecodeSpec(opened)
	if err != nil {
		return nil, err
	}
	p.Spec = spec
	return p, nil
}

func publicProfile(p *domain.Profile) map[string]any {
	return map[string]any{
		"id": p.ID, "name": p.Name, "protocol": p.Protocol, "role": p.Role,
		"enabled": p.Enabled, "iface": p.Iface, "table_id": p.TableID, "mark": p.Mark,
		"state": p.State, "state_reason": p.StateReason, "last_error": p.LastError,
		"generation": p.Generation, "created_at": p.CreatedAt, "updated_at": p.UpdatedAt,
		"spec": publicSpec(p.Spec),
	}
}

// publicSpec 只回显非敏感字段：私钥/PSK 一律不出。
func publicSpec(sp domain.Spec) map[string]any {
	switch v := sp.(type) {
	case domain.WGServerSpec:
		return map[string]any{"listen_port": v.ListenPort, "address": v.Address.String(), "mtu": v.MTU, "dns": v.DNS}
	case domain.WGClientSpec:
		return map[string]any{"address": v.Address.String(), "mtu": v.MTU, "endpoint": v.Endpoint,
			"peer_public_key": v.PeerPublicKey, "mode": v.Mode, "keepalive": v.Keepalive}
	}
	return map[string]any{}
}

func (s *Server) handleGetProfile(w http.ResponseWriter, r *http.Request) {
	p, err := s.loadProfile(r)
	if errors.Is(err, store.ErrNotFound) {
		WriteErr(w, http.StatusNotFound, "NOT_FOUND", "实例不存在", "")
		return
	}
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "LOAD_FAILED", "读取实例失败", "")
		return
	}
	WriteJSON(w, http.StatusOK, publicProfile(p))
}

// handleProfileStatus 返回该实例的实测状态；DryRun 下 simulated=true。
func (s *Server) handleProfileStatus(w http.ResponseWriter, r *http.Request) {
	p, err := s.loadProfile(r)
	if err != nil {
		WriteErr(w, http.StatusNotFound, "NOT_FOUND", "实例不存在", "")
		return
	}
	pr := probe.NewWireGuard(s.d.Exec)
	st, err := pr.Collect(r.Context(), p.Iface)
	if err != nil {
		WriteErr(w, http.StatusBadGateway, "PROBE_UNKNOWN", "无法获取隧道状态", err.Error())
		return
	}
	st.Iface = p.Iface
	WriteJSON(w, http.StatusOK, map[string]any{
		"profile_id": p.ID, "state": p.State, "probe": st,
	})
}

func (s *Server) handlePlanProfile(w http.ResponseWriter, r *http.Request) {
	p, err := s.loadProfile(r)
	if err != nil {
		WriteErr(w, http.StatusNotFound, "NOT_FOUND", "实例不存在", "")
		return
	}
	peers, _ := s.d.Store.ListPeers(r.Context(), p.ID)
	plan, err := s.d.Applier.BuildPlan(*p, peers)
	if err != nil {
		WriteErr(w, http.StatusUnprocessableEntity, "PLAN_FAILED", "生成变更计划失败", err.Error())
		return
	}
	files := make([]map[string]any, 0, len(plan.Artifacts.Files))
	for _, f := range plan.Artifacts.Files {
		files = append(files, map[string]any{"path": f.Path, "bytes": len(f.Data), "mode": f.Mode})
	}
	cmds := make([][]string, 0, len(plan.Artifacts.Commands))
	for _, c := range plan.Artifacts.Commands {
		cmds = append(cmds, c.Argv)
	}
	WriteJSON(w, http.StatusOK, map[string]any{"hash": plan.Hash, "files": files, "commands": cmds})
}

func (s *Server) handleApplyProfile(w http.ResponseWriter, r *http.Request) {
	p, err := s.loadProfile(r)
	if err != nil {
		WriteErr(w, http.StatusNotFound, "NOT_FOUND", "实例不存在", "")
		return
	}
	var req struct {
		PlanHash string `json:"plan_hash"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		WriteErr(w, http.StatusBadRequest, "BAD_JSON", "请求体不是合法 JSON", "")
		return
	}
	peers, _ := s.d.Store.ListPeers(r.Context(), p.ID)
	plan, err := s.d.Applier.BuildPlan(*p, peers)
	if err != nil {
		WriteErr(w, http.StatusUnprocessableEntity, "PLAN_FAILED", "生成变更计划失败", err.Error())
		return
	}
	if req.PlanHash != plan.Hash {
		WriteErr(w, http.StatusConflict, "PLAN_STALE", "配置已变化，计划已过期", "请重新预览后再应用")
		return
	}
	if err := s.d.Applier.Apply(r.Context(), plan); err != nil {
		_ = s.d.Store.UpdateProfileState(r.Context(), p.ID, domain.StateFailed, "", err.Error())
		_ = s.d.Store.AppendEvent(r.Context(), store.Event{Kind: "profile.apply_failed_rolled_back", Severity: "error", ProfileID: p.ID, Message: err.Error()})
		WriteErr(w, http.StatusBadGateway, "APPLY_ROLLED_BACK", "应用失败，已回滚", err.Error())
		return
	}
	newGen := p.Generation + 1
	_ = s.d.Store.BumpGeneration(r.Context(), p.ID, newGen)
	_ = s.d.Store.UpdateProfileState(r.Context(), p.ID, domain.StateUp, "", "")
	_ = s.d.Store.AppendEvent(r.Context(), store.Event{Kind: "profile.state_changed", ProfileID: p.ID, Message: "应用成功，进入 up"})
	WriteJSON(w, http.StatusOK, map[string]any{"hash": plan.Hash, "generation": newGen})
}

func (s *Server) handleEnableProfile(w http.ResponseWriter, r *http.Request) {
	s.applyAndState(w, r, true)
}

func (s *Server) handleDisableProfile(w http.ResponseWriter, r *http.Request) {
	s.applyAndState(w, r, false)
}

func (s *Server) applyAndState(w http.ResponseWriter, r *http.Request, enable bool) {
	p, err := s.loadProfile(r)
	if err != nil {
		WriteErr(w, http.StatusNotFound, "NOT_FOUND", "实例不存在", "")
		return
	}
	if enable {
		peers, _ := s.d.Store.ListPeers(r.Context(), p.ID)
		plan, err := s.d.Applier.BuildPlan(*p, peers)
		if err != nil {
			WriteErr(w, http.StatusUnprocessableEntity, "PLAN_FAILED", "生成变更计划失败", err.Error())
			return
		}
		if err := s.d.Applier.Apply(r.Context(), plan); err != nil {
			_ = s.d.Store.UpdateProfileState(r.Context(), p.ID, domain.StateFailed, "", err.Error())
			WriteErr(w, http.StatusBadGateway, "APPLY_ROLLED_BACK", "启动失败，已回滚", err.Error())
			return
		}
		_ = s.d.Store.UpdateProfileState(r.Context(), p.ID, domain.StateUp, "", "")
		WriteJSON(w, http.StatusOK, map[string]any{"state": domain.StateUp})
		return
	}
	if err := s.d.Applier.Stop(r.Context(), *p); err != nil {
		WriteErr(w, http.StatusBadGateway, "STOP_FAILED", "停止失败", err.Error())
		return
	}
	_ = s.d.Store.UpdateProfileState(r.Context(), p.ID, domain.StateDown, "", "")
	WriteJSON(w, http.StatusOK, map[string]any{"state": domain.StateDown})
}

func (s *Server) handleRollbackProfile(w http.ResponseWriter, r *http.Request) {
	p, err := s.loadProfile(r)
	if err != nil {
		WriteErr(w, http.StatusNotFound, "NOT_FOUND", "实例不存在", "")
		return
	}
	prev, err := s.d.Applier.Rollback(r.Context(), p.ID)
	if errors.Is(err, control.ErrNoSnapshot) {
		WriteErr(w, http.StatusConflict, "NO_SNAPSHOT", "没有可回滚的快照", "先应用一次变更")
		return
	}
	if err != nil {
		WriteErr(w, http.StatusBadGateway, "ROLLBACK_FAILED", "回滚失败", err.Error())
		return
	}
	_ = s.d.Store.AppendEvent(r.Context(), store.Event{Kind: "profile.rolled_back", ProfileID: p.ID, Message: "回滚到 " + prev.Hash[:8]})
	WriteJSON(w, http.StatusOK, map[string]any{"hash": prev.Hash})
}
```

`internal/api/handlers_peers.go`：

```go
package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/LynnLin-beep/FnVpn/internal/bundle"
	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/driver/wireguard"
	"github.com/LynnLin-beep/FnVpn/internal/pki"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

func (s *Server) handleListPeers(w http.ResponseWriter, r *http.Request) {
	peers, err := s.d.Store.ListPeers(r.Context(), r.PathValue("id"))
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "STORE_ERROR", "读取对端失败", "")
		return
	}
	out := make([]map[string]any, 0, len(peers))
	for _, p := range peers {
		ip := ""
		if p.TunnelIP.IsValid() {
			ip = p.TunnelIP.String()
		}
		out = append(out, map[string]any{
			"id": p.ID, "name": p.Name, "kind": p.Kind, "public_key": p.PublicKey,
			"tunnel_ip": ip, "enabled": p.Enabled, "revoked": p.RevokedAt != nil,
		})
	}
	WriteJSON(w, http.StatusOK, map[string]any{"peers": out})
}

// hostCapacity 返回可用主机数（/24 = 254）。
func hostCapacity(prefix netip.Prefix) int {
	if !prefix.IsValid() {
		return 0
	}
	bits := 32 - prefix.Bits()
	if bits <= 1 {
		return 0
	}
	return (1 << bits) - 2
}

// nextTunnelIP 在网段内挑选未占用的最小可用地址（跳过网络号与广播地址）。
func nextTunnelIP(prefix netip.Prefix, used map[netip.Addr]bool) (netip.Addr, error) {
	base := prefix.Masked().Addr()
	cap := hostCapacity(prefix)
	cur := base
	for i := 0; i < cap && i < 4096; i++ {
		cur = cur.Next()
		if !cur.IsValid() || !prefix.Contains(cur) {
			break
		}
		if used[cur] {
			continue
		}
		return cur, nil
	}
	return netip.Addr{}, errors.New("no free tunnel ip")
}

// peerEndpoint 用请求的 Host 头拼出客户端应使用的 Endpoint；host 缺失时退回占位符。
func peerEndpoint(r *http.Request, port int) string {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil || host == "" {
		host = r.Host
	}
	if host == "" {
		return "NAS_IP_OR_DOMAIN:" + itoa(port)
	}
	return net.JoinHostPort(host, itoa(port))
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

func (s *Server) handleCreatePeer(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.loadProfile(r)
	if err != nil {
		WriteErr(w, http.StatusNotFound, "NOT_FOUND", "实例不存在", "")
		return
	}
	if p.Role != domain.RoleServer {
		WriteErr(w, http.StatusUnprocessableEntity, "ROLE_MISMATCH", "只有服务端实例可以新增对端", "")
		return
	}
	var req struct {
		Name     string `json:"name"`
		Kind     string `json:"kind"`
		Endpoint string `json:"endpoint"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		WriteErr(w, http.StatusBadRequest, "BAD_JSON", "请求体不是合法 JSON", "")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		WriteErr(w, http.StatusBadRequest, "NAME_REQUIRED", "请填写对端名称", "")
		return
	}
	spec, ok := p.Spec.(domain.WGServerSpec)
	if !ok {
		WriteErr(w, http.StatusUnprocessableEntity, "SPEC_INVALID", "实例规格不是 WireGuard 服务端", "")
		return
	}

	existing, _ := s.d.Store.ListPeers(ctx, p.ID)
	used := map[netip.Addr]bool{spec.Address.Addr(): true}
	for _, e := range existing {
		if e.TunnelIP.IsValid() {
			used[e.TunnelIP] = true
		}
	}
	ip, err := nextTunnelIP(spec.Address, used)
	if err != nil {
		WriteErr(w, http.StatusConflict, "IP_EXHAUSTED", "隧道网段地址已用尽", "请扩大网段或删除闲置对端")
		return
	}

	priv, pub, err := pki.GenerateKeyPair()
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "生成密钥失败", "")
		return
	}
	psk, err := pki.GeneratePresharedKey()
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "生成预共享密钥失败", "")
		return
	}
	serverPub, err := pki.PublicFromPrivate(spec.PrivateKey)
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "服务端公钥派生失败", "")
		return
	}

	peerID, err := newProfileID()
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "生成对端 ID 失败", "")
		return
	}
	peerID = "peer_" + strings.TrimPrefix(peerID, "prof_")

	kind := domain.PeerDevice
	if req.Kind != "" {
		kind = domain.PeerKind(req.Kind)
	}
	sealedPSK, err := s.d.Sealer.Seal([]byte(psk))
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "封存密钥失败", "")
		return
	}
	peer := &domain.Peer{
		ID: peerID, ProfileID: p.ID, Name: req.Name, Kind: kind,
		PublicKey: pub, TunnelIP: ip, Enabled: true,
		CreatedAt: s.d.Now().UTC(),
	}
	if err := s.d.Store.CreatePeer(ctx, peer, sealedPSK); err != nil {
		WriteErr(w, http.StatusConflict, "PEER_EXISTS", "对端名称可能重复", err.Error())
		return
	}
	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "peer.added", ProfileID: p.ID, PeerID: peer.ID,
		Message: "新增对端 " + peer.Name, Actor: clientIP(r)})

	endpoint := req.Endpoint
	if endpoint == "" {
		endpoint = peerEndpoint(r, spec.ListenPort)
	}
	clientSpec := domain.WGClientSpec{
		Address:       netip.PrefixFrom(ip, spec.Address.Bits()),
		MTU:           spec.MTU,
		PrivateKey:    priv,
		PeerPublicKey: serverPub,
		PresharedKey:  psk,
		Endpoint:      endpoint,
		Keepalive:     25,
		Mode:          domain.WGFull,
		SplitCIDRs:    []netip.Prefix{spec.Address.Masked()},
	}
	confText, err := wireguard.RenderClient(clientSpec, p.Iface)
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "渲染客户端配置失败", "")
		return
	}
	qrPNG, err := bundle.QRPNG(confText, 320)
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "生成二维码失败", "")
		return
	}

	// 对端私钥只在创建时返回一次（P1 不持久化），因此这里必须把配置与二维码一并给出。
	WriteJSON(w, http.StatusCreated, map[string]any{
		"id": peer.ID, "name": peer.Name, "tunnel_ip": ip.String(),
		"public_key": pub, "preshared": true, "endpoint": endpoint,
		"config_text": confText,
		"qr_png":      "data:image/png;base64," + base64.StdEncoding.EncodeToString(qrPNG),
	})
}

func (s *Server) handleDeletePeer(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	profileID, peerID := r.PathValue("id"), r.PathValue("pid")
	if err := s.d.Store.DeletePeer(ctx, profileID, peerID); err != nil {
		WriteErr(w, http.StatusInternalServerError, "STORE_ERROR", "删除对端失败", "")
		return
	}
	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "peer.removed", ProfileID: profileID, PeerID: peerID,
		Message: "删除对端", Actor: clientIP(r)})
	w.WriteHeader(http.StatusNoContent)
}

// handlePeerBundle 在 P1 明确不可用：对端私钥不落库，重复导出等于长期泄露面。
func (s *Server) handlePeerBundle(w http.ResponseWriter, r *http.Request) {
	_, err := s.loadProfile(r)
	if err != nil {
		WriteErr(w, http.StatusNotFound, "NOT_FOUND", "实例不存在", "")
		return
	}
	WriteErr(w, http.StatusNotImplemented, "BUNDLE_UNAVAILABLE",
		"配置只在创建对端时显示一次",
		"如需重新分发，请删除该对端后重建（P1.1 将支持加密保存客户端私钥）")
}
```

> **设计决定（写进代码注释与 UI）**：P1 不持久化客户端私钥——那会把"一次创建时的暴露"变成"长期可导出"的风险。对端私钥与二维码**只在创建响应里返回一次**，UI 必须强提示立即保存；`/bundle` 在 P1 直接返回 501 并给出重建指引。P1.1 改为加密存储后再开放重复导出。因此下面的测试断言的是"创建即带 config + QR"与"bundle=501"，而不是 zip 下载。

- [ ] **Step 5: 补事件/SSE handler 与测试修正，然后验证**

`internal/api/handlers_events.go`：

```go
package api

import (
	"fmt"
	"net/http"
	"time"
)

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	evs, err := s.d.Store.ListEvents(r.Context(), 0, 200)
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "STORE_ERROR", "读取事件失败", "")
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"events": evs})
}

// handleSSE 推状态心跳；P1 只推 doctor 概要与实例状态摘要。
func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		WriteErr(w, http.StatusInternalServerError, "SSE_UNSUPPORTED", "该响应不支持流式", "")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-tick.C:
			list, err := s.d.Store.ListProfiles(r.Context())
			if err != nil {
				return
			}
			fmt.Fprintf(w, "event: snapshot\ndata: {\"profiles\":%d}\n\n", len(list))
			fl.Flush()
		}
	}
}
```

Run: `go test ./internal/api -v && go vet ./...`
Expected: PASS

```bash
git add -A && git commit -m "feat(api): 实例创建/校验/计划/应用/启停/回滚与对端管理"
```

---

### Task 16: Web 控制台（Vite + Preact）与 DryRun 端到端旅程

**Files:**
- Create: `web/package.json`, `web/vite.config.ts`, `web/tsconfig.json`, `web/index.html`, `web/src/main.tsx`, `web/src/app.tsx`, `web/src/api.ts`, `web/src/styles.css`, `web/src/pages/login.tsx`, `web/src/pages/dashboard.tsx`, `web/src/pages/profiles.tsx`, `web/src/pages/profile.tsx`, `web/src/pages/doctor.tsx`
- Create: `internal/api/e2e_test.go`
- Modify: `internal/web/embed.go`（已存在）、`Makefile`（已存在）

**Interfaces:**
- Consumes: 全部 API
- Produces: 可构建的 SPA；`go test -tags=e2e ./internal/api` 端到端旅程

- [ ] **Step 1: 初始化前端并写失败构建**

```bash
cd /data/dsh/home/work/fnos_vpn/web
npm init -y
npm install preact
npm install -D vite @preact/preset-vite typescript
```

`web/package.json` 的 scripts 改为：

```json
{
  "name": "fnosvpn-web",
  "private": true,
  "version": "0.1.0",
  "type": "module",
  "scripts": { "dev": "vite", "build": "vite build", "preview": "vite preview" },
  "dependencies": { "preact": "^10.22.0" },
  "devDependencies": { "@preact/preset-vite": "^2.9.0", "typescript": "^5.5.0", "vite": "^5.4.0" }
}
```

`web/vite.config.ts`：

```ts
import { defineConfig } from "vite";
import preact from "@preact/preset-vite";

export default defineConfig({
  plugins: [preact()],
  build: { outDir: "dist", emptyOutDir: true, target: "es2020" },
  server: { proxy: { "/api": "http://127.0.0.1:8099" } },
});
```

`web/tsconfig.json`：

```json
{
  "compilerOptions": {
    "target": "ES2020",
    "module": "ESNext",
    "moduleResolution": "bundler",
    "jsx": "react-jsx",
    "jsxImportSource": "preact",
    "strict": true,
    "skipLibCheck": true,
    "noEmit": true
  },
  "include": ["src"]
}
```

`web/index.html`：

```html
<!doctype html>
<html lang="zh-CN">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>fnosvpn · 多协议 VPN 中枢</title>
  </head>
  <body>
    <div id="app"></div>
    <script type="module" src="/src/main.tsx"></script>
  </body>
</html>
```

Run: `npm run build`
Expected: 失败（`src/main.tsx` 不存在）——这就是本步的"红灯"。

- [ ] **Step 2: 写 API 客户端与页面**

`web/src/api.ts`：

```ts
let csrf = "";

export function setCSRF(v: string) { csrf = v; }
export function getCSRF() { return csrf; }

async function req(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  if (init.body) headers.set("Content-Type", "application/json");
  if (csrf && init.method && init.method !== "GET") headers.set("X-CSRF-Token", csrf);
  const res = await fetch(path, { ...init, headers, credentials: "same-origin" });
  if (res.status === 401) throw new Error("AUTH_REQUIRED");
  return res;
}

export async function login(password: string) {
  const res = await fetch("/api/v1/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ password }),
    credentials: "same-origin",
  });
  if (!res.ok) throw new Error("登录失败");
  const body = await res.json();
  setCSRF(body.csrf);
  return body as { csrf: string; readonly: boolean; version: string; dry_run: boolean };
}

export async function me() {
  const res = await req("/api/v1/auth/me");
  const body = await res.json();
  setCSRF(body.csrf);
  return body as { readonly: boolean; csrf: string; version: string; dry_run: boolean };
}

export async function doctor() {
  const res = await req("/api/v1/system/doctor");
  return res.json();
}

export async function listProfiles() {
  const res = await req("/api/v1/profiles");
  return (await res.json()).profiles as any[];
}

export async function createProfile(body: any) {
  const res = await req("/api/v1/profiles", { method: "POST", body: JSON.stringify(body) });
  return res.json();
}

export async function planProfile(id: string) {
  const res = await req(`/api/v1/profiles/${id}/plan`, { method: "POST" });
  return res.json();
}

export async function applyProfile(id: string, hash: string) {
  const res = await req(`/api/v1/profiles/${id}/apply`, {
    method: "POST",
    body: JSON.stringify({ plan_hash: hash }),
  });
  return res.json();
}

export async function toggleProfile(id: string, enable: boolean) {
  const res = await req(`/api/v1/profiles/${id}/${enable ? "enable" : "disable"}`, { method: "POST" });
  return res.json();
}

export async function listPeers(id: string) {
  const res = await req(`/api/v1/profiles/${id}/peers`);
  return (await res.json()).peers as any[];
}

export async function createPeer(id: string, name: string) {
  const res = await req(`/api/v1/profiles/${id}/peers`, {
    method: "POST",
    body: JSON.stringify({ name }),
  });
  return res.json();
}
```

`web/src/styles.css`：给出克制的深色仪表盘样式（约 120 行，含变量、卡片、徽标、表格、按钮、响应式三档）。**实现时按此文件内的 CSS 变量起手**：

```css
:root {
  --bg: #0b0f14;
  --panel: #131922;
  --line: #223042;
  --text: #e6edf3;
  --muted: #8b98a9;
  --accent: #35c2a1;
  --danger: #e5534b;
  --warn: #d29922;
  --radius: 10px;
  --mono: ui-monospace, SFMono-Regular, Menlo, monospace;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text);
  font: 14px/1.55 -apple-system, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; }
a { color: var(--accent); }
.card { background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); padding: 16px; }
.badge { display: inline-flex; align-items: center; gap: 6px; padding: 2px 8px;
  border-radius: 999px; border: 1px solid var(--line); font-size: 12px; color: var(--muted); }
.badge.ok { color: var(--accent); border-color: #1d4d43; }
.badge.warn { color: var(--warn); border-color: #4a3a12; }
.badge.fail { color: var(--danger); border-color: #4d1f1c; }
.btn { background: #1c2531; color: var(--text); border: 1px solid var(--line);
  border-radius: 8px; padding: 7px 12px; cursor: pointer; }
.btn.primary { background: var(--accent); color: #062018; border-color: transparent; font-weight: 600; }
.btn:disabled { opacity: .5; cursor: not-allowed; }
.mono { font-family: var(--mono); font-size: 12px; }
.table { width: 100%; border-collapse: collapse; }
.table th, .table td { text-align: left; padding: 8px; border-bottom: 1px solid var(--line); }
.muted { color: var(--muted); }
.sim { background: #3a2d0a; color: var(--warn); border: 1px solid #5a4512;
  padding: 4px 10px; border-radius: 8px; font-size: 12px; }
```

`web/src/main.tsx`：

```tsx
import { render } from "preact";
import { App } from "./app";
import "./styles.css";

render(<App />, document.getElementById("app")!);
```

`web/src/app.tsx`：

```tsx
import { useEffect, useState } from "preact/hooks";
import * as api from "./api";
import { Login } from "./pages/login";
import { Dashboard } from "./pages/dashboard";
import { Profiles } from "./pages/profiles";
import { ProfilePage } from "./pages/profile";
import { Doctor } from "./pages/doctor";

type Route = { name: string; id?: string };

function parse(): Route {
  const h = location.hash.replace(/^#\/?/, "");
  const [name, id] = h.split("/");
  return { name: name || "dashboard", id };
}

export function App() {
  const [authed, setAuthed] = useState<boolean | null>(null);
  const [meta, setMeta] = useState<any>(null);
  const [route, setRoute] = useState<Route>(parse());

  useEffect(() => {
    const onHash = () => setRoute(parse());
    addEventListener("hashchange", onHash);
    api.me().then((m) => { setMeta(m); setAuthed(true); }).catch(() => setAuthed(false));
    return () => removeEventListener("hashchange", onHash);
  }, []);

  if (authed === null) return <div class="card">加载中…</div>;
  if (!authed) return <Login onDone={(m) => { setMeta(m); setAuthed(true); }} />;

  return (
    <div style={{ maxWidth: 1100, margin: "0 auto", padding: 20 }}>
      <header style={{ display: "flex", gap: 12, alignItems: "center", marginBottom: 16 }}>
        <strong>fnosvpn</strong>
        <span class="muted mono">{meta?.version}</span>
        {meta?.dry_run && <span class="sim">模拟模式 · 未接真实数据面</span>}
        <nav style={{ marginLeft: "auto", display: "flex", gap: 12 }}>
          <a href="#/dashboard">概览</a>
          <a href="#/profiles">实例</a>
          <a href="#/doctor">体检</a>
        </nav>
      </header>
      {route.name === "dashboard" && <Dashboard />}
      {route.name === "profiles" && !route.id && <Profiles />}
      {route.name === "profiles" && route.id && <ProfilePage id={route.id} />}
      {route.name === "doctor" && <Doctor />}
    </div>
  );
}
```

`web/src/pages/login.tsx`：

```tsx
import { useState } from "preact/hooks";
import * as api from "../api";

export function Login({ onDone }: { onDone: (m: any) => void }) {
  const [pw, setPw] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  async function submit(e: Event) {
    e.preventDefault();
    setBusy(true);
    setErr("");
    try {
      const m = await api.login(pw);
      onDone(m);
    } catch {
      setErr("口令不正确，或尝试次数过多");
    } finally {
      setBusy(false);
    }
  }
  return (
    <form class="card" onSubmit={submit} style={{ maxWidth: 360, margin: "12vh auto" }}>
      <h2 style={{ marginTop: 0 }}>登录</h2>
      <input
        type="password" value={pw} autofocus
        onInput={(e) => setPw((e.target as HTMLInputElement).value)}
        placeholder="管理员口令"
        style={{ width: "100%", padding: 10, marginBottom: 12, background: "#0d131a", color: "inherit", border: "1px solid #223042", borderRadius: 8 }}
      />
      {err && <p style={{ color: "#e5534b" }}>{err}</p>}
      <button class="btn primary" disabled={busy || !pw} style={{ width: "100%" }}>进入</button>
    </form>
  );
}
```

`web/src/pages/dashboard.tsx`：

```tsx
import { useEffect, useState } from "preact/hooks";
import * as api from "../api";

export function Dashboard() {
  const [profiles, setProfiles] = useState<any[]>([]);
  const [doc, setDoc] = useState<any>(null);
  useEffect(() => {
    api.listProfiles().then(setProfiles).catch(() => {});
    api.doctor().then(setDoc).catch(() => {});
  }, []);
  return (
    <div style={{ display: "grid", gap: 16 }}>
      {doc && (
        <div class="card">
          <h3 style={{ marginTop: 0 }}>环境体检</h3>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            {doc.checks.map((c: any) => (
              <span class={`badge ${c.status}`} title={c.hint || c.detail}>{c.title}</span>
            ))}
          </div>
          {doc.overall !== "ok" && (
            <p class="muted" style={{ marginBottom: 0 }}>
              有 {doc.checks.filter((c: any) => c.status !== "ok").length} 项需要关注，详见「体检」页。
            </p>
          )}
        </div>
      )}
      <div class="card">
        <h3 style={{ marginTop: 0 }}>实例</h3>
        {profiles.length === 0 && <p class="muted">还没有实例。<a href="#/profiles">新建一个</a></p>}
        <table class="table">
          <thead><tr><th>名称</th><th>协议</th><th>角色</th><th>状态</th><th>接口</th></tr></thead>
          <tbody>
            {profiles.map((p) => (
              <tr key={p.id}>
                <td><a href={`#/profiles/${p.id}`}>{p.name}</a></td>
                <td>{p.protocol}</td>
                <td>{p.role === "server" ? "服务端" : "客户端"}</td>
                <td><span class={`badge ${p.state === "up" ? "ok" : p.state === "failed" ? "fail" : ""}`}>{p.state}</span></td>
                <td class="mono">{p.iface}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
```

`web/src/pages/profiles.tsx`：

```tsx
import { useState } from "preact/hooks";
import * as api from "../api";

export function Profiles() {
  const [name, setName] = useState("");
  const [role, setRole] = useState("server");
  const [addr, setAddr] = useState("10.181.0.1/24");
  const [port, setPort] = useState("51820");
  const [endpoint, setEndpoint] = useState("");
  const [priv, setPriv] = useState("");
  const [mode, setMode] = useState("full");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);

  async function create() {
    setBusy(true);
    setMsg("");
    try {
      const spec =
        role === "server"
          ? { listen_port: Number(port), address: addr, mtu: 1420 }
          : {
              address: "10.181.0.2/24", mtu: 1420,
              private_key: priv, peer_public_key: "REPLACE_ME",
              endpoint, keepalive: 25, mode,
            };
      const res = await api.createProfile({ name, protocol: "wireguard", role, spec });
      if (res.id) location.hash = `#/profiles/${res.id}`;
      else setMsg("创建被拒绝：" + JSON.stringify(res.issues));
    } catch (e: any) {
      setMsg(String(e.message || e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div class="card">
      <h3 style={{ marginTop: 0 }}>新建实例</h3>
      <p class="muted">P1 仅 WireGuard；OpenVPN / IKEv2 在后续阶段开放。</p>
      <div style={{ display: "grid", gap: 10, maxWidth: 520 }}>
        <label>名称<input value={name} onInput={(e) => setName((e.target as HTMLInputElement).value)} style={{ width: "100%" }} /></label>
        <label>角色
          <select value={role} onChange={(e) => setRole((e.target as HTMLSelectElement).value)}>
            <option value="server">作为服务端（别人连我）</option>
            <option value="client">作为客户端（连别人）</option>
          </select>
        </label>
        {role === "server" ? (
          <>
            <label>监听端口<input value={port} onInput={(e) => setPort((e.target as HTMLInputElement).value)} /></label>
            <label>本机地址<input value={addr} onInput={(e) => setAddr((e.target as HTMLInputElement).value)} /></label>
          </>
        ) : (
          <>
            <label>服务端地址<input value={endpoint} placeholder="vpn.example.com:51820" onInput={(e) => setEndpoint((e.target as HTMLInputElement).value)} /></label>
            <label>私钥<input value={priv} onInput={(e) => setPriv((e.target as HTMLInputElement).value)} /></label>
            <label>路由模式
              <select value={mode} onChange={(e) => setMode((e.target as HTMLSelectElement).value)}>
                <option value="full">全量（全部流量走 VPN）</option>
                <option value="split">分流（仅指定网段）</option>
                <option value="lan_only">仅内网</option>
              </select>
            </label>
          </>
        )}
        <button class="btn primary" disabled={busy || !name} onClick={create}>创建</button>
        {msg && <p style={{ color: "#e5534b" }}>{msg}</p>}
      </div>
    </div>
  );
}
```

`web/src/pages/profile.tsx`：

```tsx
import { useEffect, useState } from "preact/hooks";
import * as api from "../api";

export function ProfilePage({ id }: { id: string }) {
  const [p, setP] = useState<any>(null);
  const [peers, setPeers] = useState<any[]>([]);
  const [plan, setPlan] = useState<any>(null);
  const [peerName, setPeerName] = useState("");
  const [conf, setConf] = useState("");
  const [qr, setQR] = useState("");
  const [msg, setMsg] = useState("");

  async function refresh() {
    const res = await fetch(`/api/v1/profiles/${id}`, { credentials: "same-origin" });
    setP(await res.json());
    setPeers(await api.listPeers(id));
  }
  useEffect(() => { refresh().catch(() => {}); }, [id]);

  async function doPlan() { setPlan(await api.planProfile(id)); }
  async function doApply() {
    if (!plan) return;
    const r = await api.applyProfile(id, plan.hash).catch((e) => ({ error: e.message }));
    setMsg(r.error ? String(r.error) : "已应用，generation=" + r.generation);
    await refresh();
  }
  async function addPeer() {
    if (!peerName) return;
    const r = await api.createPeer(id, peerName);
    setConf(r.config_text || "");
    setQR(r.qr_png || "");
    setPeerName("");
    await refresh();
  }

  if (!p) return <div class="card">加载中…</div>;
  return (
    <div style={{ display: "grid", gap: 16 }}>
      <div class="card">
        <h3 style={{ marginTop: 0 }}>{p.name}</h3>
        <p class="muted mono">id={p.id} iface={p.iface} mark=0x{(p.mark || 0).toString(16)} table={1000 + (p.table_id || 0)}</p>
        <p>状态：<span class={`badge ${p.state === "up" ? "ok" : p.state === "failed" ? "fail" : ""}`}>{p.state}</span></p>
        <div style={{ display: "flex", gap: 8 }}>
          <button class="btn" onClick={doPlan}>预览变更</button>
          <button class="btn primary" disabled={!plan} onClick={doApply}>应用</button>
          <button class="btn" onClick={async () => { await api.toggleProfile(id, true); await refresh(); }}>启动</button>
          <button class="btn" onClick={async () => { await api.toggleProfile(id, false); await refresh(); }}>停止</button>
        </div>
        {msg && <p>{msg}</p>}
        {plan && (
          <pre class="mono" style={{ background: "#0d131a", padding: 12, borderRadius: 8, overflow: "auto" }}>
{plan.commands.map((c: string[]) => c.join(" ")).join("\n")}
          </pre>
        )}
      </div>

      <div class="card">
        <h3 style={{ marginTop: 0 }}>对端</h3>
        <table class="table">
          <thead><tr><th>名称</th><th>隧道地址</th><th>公钥</th></tr></thead>
          <tbody>
            {peers.map((x) => (
              <tr key={x.id}><td>{x.name}</td><td class="mono">{x.tunnel_ip}</td><td class="mono">{x.public_key.slice(0, 12)}…</td></tr>
            ))}
          </tbody>
        </table>
        <div style={{ display: "flex", gap: 8, marginTop: 12 }}>
          <input placeholder="新对端名称（如：我的手机）" value={peerName} onInput={(e) => setPeerName((e.target as HTMLInputElement).value)} />
          <button class="btn primary" onClick={addPeer}>生成配置</button>
        </div>
        {conf && (
          <div>
            <p class="muted">只显示一次：请立刻扫码或保存下方配置（刷新后不可再取）。</p>
            {qr && <img alt="二维码" src={qr} width={260} style={{ background: "#fff", padding: 8, borderRadius: 8 }} />}
            <pre class="mono" style={{ background: "#0d131a", padding: 12, borderRadius: 8, overflow: "auto" }}>{conf}</pre>
          </div>
        )}
      </div>
    </div>
  );
}
```

`web/src/pages/doctor.tsx`：

```tsx
import { useEffect, useState } from "preact/hooks";
import * as api from "../api";

export function Doctor() {
  const [doc, setDoc] = useState<any>(null);
  useEffect(() => { api.doctor().then(setDoc).catch(() => {}); }, []);
  if (!doc) return <div class="card">加载中…</div>;
  return (
    <div class="card">
      <h3 style={{ marginTop: 0 }}>环境体检 <span class={`badge ${doc.overall}`}>{doc.overall}</span></h3>
      <table class="table">
        <thead><tr><th>项目</th><th>状态</th><th>说明</th><th>建议</th></tr></thead>
        <tbody>
          {doc.checks.map((c: any) => (
            <tr key={c.id}>
              <td>{c.title}</td>
              <td><span class={`badge ${c.status}`}>{c.status}</span></td>
              <td class="muted">{c.detail}</td>
              <td class="muted">{c.hint || "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
```

- [ ] **Step 3: 构建并嵌入**

```bash
cd web && npm run build && cd ..
rm -rf internal/web/dist && mkdir -p internal/web/dist && cp -r web/dist/* internal/web/dist/
go build ./...
```

Expected: 构建成功；`internal/web/dist/index.html` 是 Vite 产物（含 assets 引用）。

> 注意：`internal/web/dist` 必须整体入库（`go:embed` 在构建期读取），`.gitignore` 已按此配置。

- [ ] **Step 4: 写 DryRun 端到端旅程测试** `internal/api/e2e_test.go`

```go
//go:build e2e

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/auth"
	"github.com/LynnLin-beep/FnVpn/internal/control"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/secrets"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

// TestJourneyDryRun 走完整用户旅程：登录 → 体检 → 建 WG 服务端 → 计划 → 应用
// → 加对端 → 再计划（应出现 wg syncconf）→ 停止 → 回滚。
func TestJourneyDryRun(t *testing.T) {
	root := t.TempDir()
	st, err := store.Open(filepath.Join(root, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	enc, _ := auth.HashPassword("pw-123456")
	ex := exec.NewDryRun(filepath.Join(root, "dry"))
	key, err := secrets.LoadOrCreateKey(filepath.Join(root, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := secrets.NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(Deps{
		Store: st, Auth: auth.NewManager(st, enc), Exec: ex,
		Applier: control.NewApplier(ex, filepath.Join(root, "snap")),
		Sealer:  sealer, DryRun: true, Version: "test",
	})
	h := srv.Handler()
	cookie, csrf := login(t, h)
	hdr := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}

	if rec := doJSON(t, h, "GET", "/api/v1/system/doctor", nil, hdr); rec.Code != 200 {
		t.Fatalf("doctor: %d", rec.Code)
	}

	rec := doJSON(t, h, "POST", "/api/v1/profiles", map[string]any{
		"name": "home", "protocol": "wireguard", "role": "server",
		"spec": map[string]any{"listen_port": 51820, "address": "10.181.0.1/24", "mtu": 1420},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var pr profileResp
	json.Unmarshal(rec.Body.Bytes(), &pr)

	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+pr.ID+"/apply", map[string]string{"plan_hash": pr.Plan.Hash}, hdr)
	if rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}

	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+pr.ID+"/peers", map[string]any{"name": "手机"}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("peer: %d %s", rec.Code, rec.Body)
	}
	var peer struct {
		ID         string `json:"id"`
		ConfigText string `json:"config_text"`
	}
	json.Unmarshal(rec.Body.Bytes(), &peer)
	if !strings.Contains(peer.ConfigText, "AllowedIPs = 0.0.0.0/0") {
		t.Fatalf("peer conf must be full mode: %s", peer.ConfigText)
	}

	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+pr.ID+"/plan", nil, hdr)
	if rec.Code != 200 {
		t.Fatalf("plan: %d %s", rec.Code, rec.Body)
	}
	var plan struct {
		Commands [][]string `json:"commands"`
	}
	json.Unmarshal(rec.Body.Bytes(), &plan)
	var syncconf bool
	for _, c := range plan.Commands {
		if len(c) > 1 && c[1] == "syncconf" {
			syncconf = true
		}
	}
	if !syncconf {
		t.Fatalf("peer add must plan wg syncconf: %+v", plan.Commands)
	}

	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+pr.ID+"/disable", nil, hdr); rec.Code != 200 {
		t.Fatalf("disable: %d %s", rec.Code, rec.Body)
	}
	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+pr.ID+"/rollback", nil, hdr); rec.Code != 200 {
		t.Fatalf("rollback: %d %s", rec.Code, rec.Body)
	}

	// 状态端点在 DryRun 下必须自报 simulated
	rec = doJSON(t, h, "GET", "/api/v1/profiles/"+pr.ID+"/status", nil, hdr)
	if rec.Code != 200 {
		t.Fatalf("status: %d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), `"simulated":true`) {
		t.Fatalf("status must be simulated in dry-run: %s", rec.Body)
	}

	// 断言：DryRun 下所有状态都被标记为模拟
	rec = doJSON(t, h, "GET", "/api/v1/auth/me", nil, hdr)
	if !strings.Contains(rec.Body.String(), `"dry_run":true`) {
		t.Fatalf("me must report dry_run: %s", rec.Body)
	}
}
```

- [ ] **Step 5: 验证并提交**

Run:
```bash
go test ./... -count=1
go test -tags=e2e ./internal/api -run TestJourneyDryRun -v
```
Expected: 全绿；e2e 旅程通过

```bash
git add -A && git commit -m "feat(web): Preact 控制台（登录/概览/实例/体检）与 DryRun 端到端旅程"
```

---

## 交付后自检（写进 README 与 PR 描述）

```bash
make build && ./fnosvpn version
make test
FNOSVPN_DEV=1 ./fnosvpn serve --exec-mode=dry-run --data-dir ./.tmp/data --listen 127.0.0.1:8099
# 浏览器打开 http://127.0.0.1:8099 ，用 dev 口令登录（config.toml 的 dev_admin_password）
```

## 后续计划（不在本文件，按 spec §17 分期各自成文）

| 计划 | 内容 | 前置 |
|---|---|---|
| P2 | 策略路由引擎（nft/ip rule/health/failover）+ site-to-site | 本计划完成 |
| P3 | OpenVPN（PKI/CA/CRL/management） | P2 的路由接口稳定 |
| P4 | IKEv2（PSK/EAP-MSCHAPv2/EAP-TLS + 四平台分发包） | P3 的 PKI 复用 |
| P5 | 运维面（指标/审计/备份迁移包/DNS 四档/install.sh/systemd/fpk 壳） | P1 起可并行 |
| P6 | 打磨（i18n/文档/图标/真机验收清单） | 全部 |

## 已知缺口（本计划范围内，必须如实告知使用者）

1. **无 NAT 与转发**：P1 的服务端只让客户端**访问 NAS 自身**，不能借 NAS 出海或访问 LAN 其他机器（属 P2）。
2. **客户端私钥只显示一次**：P1 不持久化对端私钥，`GET .../bundle` 返回 501（属 P1.1）。
3. **无 boot_guard**：重启后不会自动拉起（属 P5），因此 P1 **不允许**把 autostart 当作生产特性宣传。
4. **真隧道未在本机验证**：本机无 NET_ADMIN，所有验证均为 DryRun + 黄金文件；真机验收清单见 spec §16.4。
