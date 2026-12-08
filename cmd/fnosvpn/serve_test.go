package main

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// serveArgs 拼出一次"完全落在临时目录里"的 serve 调用（不碰 /var/lib、不碰 /etc）。
func serveArgs(addr, dir string) []string {
	return []string{
		"serve",
		"--listen", addr,
		"--data-dir", dir,
		"--master-key", filepath.Join(dir, "master.key"),
		"--exec-mode", "dry-run",
		"--exec-root", filepath.Join(dir, "dryroot"),
		"--log-level", "error",
	}
}

// 端口被占用必须**立刻失败并指向 --listen**，绝不静默换端口：
// 用户以为服务在 A、实际在 B，比启动失败难查得多。
func TestServeFailsWhenPortIsBusy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	dir := t.TempDir()

	var stdout, stderr bytes.Buffer
	if code := run(serveArgs(addr, dir), &stdout, &stderr); code != 1 {
		t.Fatalf("busy port must exit 1, got %d (stderr=%q)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), addr) {
		t.Fatalf("stderr must name the address, got %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "--listen") {
		t.Fatalf("stderr must point at --listen, got %q", stderr.String())
	}
	// 先占端口再装配：失败时不该已经在数据目录里留下任何东西。
	if _, err := os.Stat(filepath.Join(dir, "state.db")); err == nil {
		t.Fatal("serve must fail before touching the data dir")
	}
}

// serve 必须真的对外提供 API，并在收到 SIGTERM 后优雅退出（退出码 0）。
func TestServeRunsAndShutsDownGracefully(t *testing.T) {
	// serve 要绑定用户给定的确切地址，所以先抢一个空闲端口再让出来。
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	_ = probe.Close()

	dir := t.TempDir()
	var stderr bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- run(serveArgs(addr, dir), io.Discard, &stderr) }()

	// 等端口真的能响应 HTTP（最多 10s：首次启动要建库 + 生成主密钥 + 算 argon2）。
	deadline := time.Now().Add(10 * time.Second)
	var (
		resp *http.Response
		gerr error
	)
	for {
		if time.Now().After(deadline) {
			t.Fatalf("serve did not become reachable; stderr=%q", stderr.String())
		}
		resp, gerr = http.Get("http://" + addr + "/api/v1/auth/me")
		if gerr == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	// 未登录 → 401：证明路由与会话中间件都在真实进程里生效。
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("me without session must 401, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// 没给 DevAdminPassword ⇒ 首次启动必须把生成的随机口令打到 stderr，且说明"只显示一次"。
	if !strings.Contains(stderr.String(), "只显示一次") {
		t.Fatalf("generated password notice missing from stderr: %q", stderr.String())
	}

	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM: %v", err)
	}
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("graceful shutdown must exit 0, got %d (stderr=%q)", code, stderr.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not shut down after SIGTERM")
	}
}

// listenUnix 必须能处理"上次被 SIGKILL 留下的 socket 文件"，
// 并且拒绝在另一个活实例的 socket 上再起一个（否则两个进程抢同一个网关路径）。
func TestListenUnixReclaimsStaleSocketAndDetectsLiveOne(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "app.sock")

	ln, err := listenUnix(sock)
	if err != nil {
		t.Fatalf("首次监听应成功: %v", err)
	}
	if _, err := os.Stat(sock); err != nil {
		t.Fatalf("socket 文件应存在: %v", err)
	}
	if _, err := listenUnix(sock); err == nil {
		t.Fatal("活着的 socket 上再次监听必须报错（否则两实例抢同一入口）")
	}
	if err := ln.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	// Go 关闭 unix listener 时会顺手删掉 socket 文件，所以这里不存在是正常的。
	if err := os.Remove(sock); err != nil && !os.IsNotExist(err) {
		t.Fatalf("remove: %v", err)
	}

	// 模拟被 SIGKILL 留下的残留文件：直接用普通文件占位
	if err := os.WriteFile(sock, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	ln2, err := listenUnix(sock)
	if err != nil {
		t.Fatalf("残留 socket 应被清理后重新监听: %v", err)
	}
	_ = ln2.Close()
}
