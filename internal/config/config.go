package config

import (
	"errors"
	"flag"
	"fmt"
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

	// ListenUnix 是可选 Unix Socket 路径。fnOS「统一网关」要求应用监听
	// ${TRIM_APPDEST}/app.sock，由系统校验 NAS 登录态后转发到它；
	// 端口服务（listen）仍然保留，供直连/排障使用。
	ListenUnix string `toml:"listen_unix"`

	// TrustProxy 表示管理服务是否部署在可信反向代理之后（决定是否采信 X-Forwarded-For）。
	//
	// 默认 false：XFF 是客户端完全可控的头，直连场景下采信它等于让攻击者每次请求
	// 换一个源 IP —— "5 次失败锁定"与"20 次/分钟限流"会同时失效。
	// 只有确认前面是自己可控的代理时才开。
	TrustProxy bool `toml:"trust_proxy"`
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
	fs.StringVar(&cfg.ListenUnix, "listen-unix", cfg.ListenUnix, "optional unix socket path (fnOS gateway)")
	fs.BoolVar(&cfg.TrustProxy, "trust-proxy", cfg.TrustProxy, "trust X-Forwarded-For (behind your own proxy)")
	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	// flag 包遇到首个非 flag 参数即停止解析，其余 flag 会被静默丢弃。
	// 这里显式拒绝位置参数，避免 `serve --listen X` 这类调用悄悄退回默认值。
	if fs.NArg() > 0 {
		return Config{}, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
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
	if !set["listen-unix"] && file.ListenUnix != "" {
		dst.ListenUnix = file.ListenUnix
	}
	if file.DevAdminPassword != "" && dst.DevAdminPassword == "" {
		dst.DevAdminPassword = file.DevAdminPassword
	}
	// bool 没有"未给出"这个状态：默认 false，所以只需要处理"toml 里明确是 true"。
	// 命令行显式给了 -trust-proxy（含 -trust-proxy=false）时以它为准。
	if !set["trust-proxy"] && file.TrustProxy {
		dst.TrustProxy = true
	}
}
