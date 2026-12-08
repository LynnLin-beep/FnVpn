package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/app"
	"github.com/LynnLin-beep/FnVpn/internal/config"
)

// serveShutdownTimeout 是优雅关闭的上限：收到 SIGTERM 后在途请求最多等这么久。
const serveShutdownTimeout = 10 * time.Second

// serveReadHeaderTimeout 防慢速 header 攻击（管理面监听在局域网，也照样要有上限）。
const serveReadHeaderTimeout = 10 * time.Second

// runServe 实现 `fnosvpn serve`。
//
// 关键顺序与理由：
//  1. **先 net.Listen**：端口冲突是最常见的部署失败，必须早于任何落盘动作报出来。
//     这里绝不静默换端口——用户以为服务在 A，实际在 B，比启动失败难查得多。
//  2. 再装配依赖（库/主密钥/口令引导/Executor/Applier）。
//  3. srv.Serve + signal.NotifyContext(SIGINT/SIGTERM) → Shutdown（10s）。
func runServe(args []string, _ io.Writer, stderr io.Writer) int {
	cfg, err := config.Load(args)
	if err != nil {
		fmt.Fprintf(stderr, "config: %v\n", err)
		return 2
	}
	logger := newLogger(cfg.LogLevel, stderr)
	app.Version = versionString()
	// 首次启动生成的管理员口令只走这个 writer（stderr），绝不进日志。
	app.Stderr = stderr

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		fmt.Fprintf(stderr, "serve: 无法监听 %s: %v\n", cfg.Listen, err)
		fmt.Fprintf(stderr, "serve: 地址被占用或不可用，请用 --listen 指定其它地址（例如 --listen 127.0.0.1:8099）\n")
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	a, err := app.Build(ctx, cfg, logger)
	if err != nil {
		_ = ln.Close()
		fmt.Fprintf(stderr, "serve: 装配失败: %v\n", err)
		return 1
	}
	defer func() { _ = a.Close() }()

	srv := &http.Server{Handler: a.Handler, ReadHeaderTimeout: serveReadHeaderTimeout}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	logger.Info("serve: 已监听", "listen", cfg.Listen, "exec_mode", cfg.ExecMode)

	// fnOS 统一网关：额外监听 ${TRIM_APPDEST}/app.sock。
	// 失败不致命（端口服务仍然可用），但要明确告警——否则网关入口会"打不开"且无迹可循。
	var unixSrv *http.Server
	if cfg.ListenUnix != "" {
		if uln, uerr := listenUnix(cfg.ListenUnix); uerr != nil {
			logger.Warn("serve: unix socket 监听失败（统一网关入口将不可用）", "path", cfg.ListenUnix, "err", uerr)
		} else {
			unixSrv = &http.Server{Handler: a.Handler, ReadHeaderTimeout: serveReadHeaderTimeout}
			go func() {
				if serr := unixSrv.Serve(uln); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
					logger.Warn("serve: unix socket 服务异常退出", "path", cfg.ListenUnix, "err", serr)
				}
			}()
			logger.Info("serve: 已监听 unix socket", "path", cfg.ListenUnix)
		}
	}

	select {
	case err := <-errCh:
		// Serve 在 Shutdown/Close 之后返回 ErrServerClosed，那不是故障。
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(stderr, "serve: 服务异常退出: %v\n", err)
			return 1
		}
		return 0
	case <-ctx.Done():
	}

	// 关闭阶段用**独立**的 ctx：signal ctx 此刻已经取消，拿它做 Shutdown 会立刻超时，
	// 在途请求被无谓掐断。
	shutdownCtx, cancel := context.WithTimeout(context.Background(), serveShutdownTimeout)
	defer cancel()
	if unixSrv != nil {
		_ = unixSrv.Shutdown(shutdownCtx)
	}
	if err := srv.Shutdown(shutdownCtx); err != nil {
		fmt.Fprintf(stderr, "serve: 关闭超时，仍有在途请求未完成: %v\n", err)
		return 1
	}
	logger.Info("serve: 已优雅关闭")
	return 0
}

// listenUnix 在 path 上建立 Unix Socket 监听，并处理"上次残留的 socket 文件"。
//
// 为什么要先删：进程被 SIGKILL 后 socket 文件会留在磁盘上，直接 Listen 会
// EADDRINUSE 且没有任何可读的线索（文件不是普通文件，ls 也看不出死活）。
// 只在"确实没有活着的监听者"时才删，避免误删另一个正在运行的实例的 socket。
func listenUnix(path string) (net.Listener, error) {
	if _, err := os.Stat(path); err == nil {
		if c, derr := net.Dial("unix", path); derr == nil {
			_ = c.Close()
			return nil, fmt.Errorf("socket 已被占用（另一个实例在运行？）: %s", path)
		}
		if rerr := os.Remove(path); rerr != nil {
			return nil, fmt.Errorf("清理残留 socket 失败: %w", rerr)
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	// 统一网关以系统身份连接；0660 足以让它读到，同时不给其它普通用户。
	if uerr := os.Chmod(path, 0o660); uerr != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("设置 socket 权限失败: %w", uerr)
	}
	return ln, nil
}
