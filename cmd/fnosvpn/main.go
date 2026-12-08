package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/LynnLin-beep/FnVpn/internal/app"
	"github.com/LynnLin-beep/FnVpn/internal/config"
	"github.com/LynnLin-beep/FnVpn/internal/pki"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

// version 由 -ldflags "-X main.version=..." 覆盖。
var version = "dev"

func versionString() string { return version }

const usageText = `usage:
  fnosvpn serve [flags]   启动管理服务
  fnosvpn genkey [--pub]  生成一对 WireGuard 密钥（--pub 只打印公钥）
  fnosvpn admin reset-password [flags]
                          重置管理员口令并打印（仅 root；供安装期/忘记口令时使用）
  fnosvpn version         打印版本

serve flags:
  -config <path>        config.toml 路径
  -listen <addr>        监听地址（默认 127.0.0.1:8099）
  -data-dir <path>      数据目录
  -exec-mode <mode>     live|dry-run
  -exec-root <path>     dry-run 影子根
  -log-level <level>    debug|info|warn|error
  -master-key <path>    主密钥路径
  -trust-proxy          采信 X-Forwarded-For（仅在自有反向代理之后开启）
`

func usage(w io.Writer) { fmt.Fprint(w, usageText) }

// run 执行一次 CLI 调用并返回退出码。子命令剥离在这里完成：
// config.Load 只接受 flag，遇到位置参数会报错，因此 `serve` 不能漏传给它。
// 不调用 os.Exit 以便测试覆盖退出码契约。
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "version", "--version":
		fmt.Fprintf(stdout, "fnosvpn %s\n", versionString())
		return 0
	case "serve":
		return runServe(args[1:], stdout, stderr)
	case "genkey":
		return runGenkey(args[1:], stdout, stderr)
	case "admin":
		return runAdmin(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "fnosvpn: unknown command %q\n", args[0])
		usage(stderr)
		return 2
	}
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// runAdmin 是安装期与救急用的管理命令。
//
// 为什么必须在 CLI 里做：fpk 的安装钩子以 root 运行，需要在**服务启动之前**
// 就拿到一份可用口令，并把它写进应用中心可见的日志；而服务自身只在"首次引导"
// 时打印一次到 journal，运维很难找到。reset-password 把这一步变成显式、可重放的操作。
func runAdmin(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, "usage: fnosvpn admin reset-password [flags]\n")
		return 2
	}
	switch args[0] {
	case "reset-password":
		return runAdminResetPassword(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "fnosvpn: unknown admin command %q\n", args[0])
		return 2
	}
}

func runAdminResetPassword(args []string, stdout, stderr io.Writer) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "fnosvpn: 重置管理员口令需要 root（sudo fnosvpn admin reset-password）")
		return 1
	}
	cfg, err := config.Load(args)
	if err != nil {
		fmt.Fprintf(stderr, "config: %v\n", err)
		return 2
	}
	ctx := context.Background()
	st, err := store.Open(filepath.Join(cfg.DataDir, "state.db"))
	if err != nil {
		fmt.Fprintf(stderr, "fnosvpn: 打开数据库失败: %v\n", err)
		return 1
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		fmt.Fprintf(stderr, "fnosvpn: 初始化数据库失败: %v\n", err)
		return 1
	}
	pw, err := app.ResetAdminPassword(ctx, st)
	if err != nil {
		fmt.Fprintf(stderr, "fnosvpn: %v\n", err)
		return 1
	}
	// 单行输出到 stdout：便于安装脚本直接捕获，不夹杂任何其它内容。
	fmt.Fprintln(stdout, pw)
	fmt.Fprintln(stderr, "fnosvpn: 管理员口令已重置（只显示这一次，请立即保存）")
	return 0
}

// newLogger 构造进程 logger（一律写 stderr：stdout 保留给命令输出）。
//
// 有意不在这里做任何"脱敏"：正确的做法是调用方**从不**把密钥/口令交给 logger，
// 而不是依赖 logger 过滤——过滤规则一定会漏。
func newLogger(level string, w io.Writer) *slog.Logger {
	var lv slog.Level
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		lv = slog.LevelDebug
	case "warn":
		lv = slog.LevelWarn
	case "error":
		lv = slog.LevelError
	default:
		lv = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: lv}))
}

// runGenkey 实现 `fnosvpn genkey [--pub]`。
//
// 密钥只写 stdout（终端/管道，由用户自己决定去向），永不写 stderr：
// stderr 会进日志。错误消息里也不回显密钥内容。
func runGenkey(args []string, stdout, stderr io.Writer) int {
	pubOnly := false
	switch {
	case len(args) == 0:
	case len(args) == 1 && args[0] == "--pub":
		pubOnly = true
	default:
		fmt.Fprintf(stderr, "genkey: unknown option %q\n", strings.Join(args, " "))
		usage(stderr)
		return 2
	}
	priv, pub, err := pki.GenerateKeyPair()
	if err != nil {
		fmt.Fprintf(stderr, "genkey: %v\n", err)
		return 1
	}
	if pubOnly {
		fmt.Fprintln(stdout, pub)
		return 0
	}
	fmt.Fprintf(stdout, "private: %s\npublic:  %s\n", priv, pub)
	return 0
}
