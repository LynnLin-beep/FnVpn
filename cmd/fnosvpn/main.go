package main

import (
	"fmt"
	"io"
	"os"

	"github.com/fnosvpn/fnosvpn/internal/config"
)

// version 由 -ldflags "-X main.version=..." 覆盖。
var version = "dev"

func versionString() string { return version }

const usageText = `usage:
  fnosvpn serve [flags]   启动服务（真实接线见后续任务）
  fnosvpn version         打印版本

serve flags:
  -config <path>        config.toml 路径
  -listen <addr>        监听地址（默认 127.0.0.1:8099）
  -data-dir <path>      数据目录
  -exec-mode <mode>     live|dry-run
  -exec-root <path>     dry-run 影子根
  -log-level <level>    debug|info|warn|error
  -master-key <path>    主密钥路径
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
		cfg, err := config.Load(args[1:])
		if err != nil {
			fmt.Fprintf(stderr, "config: %v\n", err)
			return 2
		}
		_ = cfg // 后续任务接线
		fmt.Fprintln(stderr, "serve: not implemented yet")
		return 1
	default:
		fmt.Fprintf(stderr, "fnosvpn: unknown command %q\n", args[0])
		usage(stderr)
		return 2
	}
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
