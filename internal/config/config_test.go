package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeTOML 写一份临时 config.toml，返回路径。
func writeTOML(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatalf("write toml: %v", err)
	}
	return p
}

// TestLoad 覆盖 Load 的合并契约：flag > config.toml > Default()，
// 以及 dry-run 派生 ExecRoot、exec_mode 校验、位置参数拒绝。
func TestLoad(t *testing.T) {
	tests := []struct {
		name    string
		toml    string   // 非空时自动前置 --config <临时文件>
		args    []string // 不含 --config
		want    Config
		wantErr string // 非空表示期望错误，值为错误信息须包含的子串
	}{
		{
			name: "1_默认值",
			want: Config{
				Listen:           "127.0.0.1:8099",
				DataDir:          "/var/lib/fnosvpn",
				ExecMode:         "live",
				ExecRoot:         "",
				LogLevel:         "info",
				MasterKeyPath:    "/etc/fnosvpn/master.key",
				DevAdminPassword: "",
			},
		},
		{
			name: "2_命令行覆盖默认值",
			args: []string{
				"--listen", "0.0.0.0:9999",
				"--data-dir", "/srv/data",
				"--log-level", "debug",
				"--master-key", "/srv/master.key",
			},
			want: Config{
				Listen:           "0.0.0.0:9999",
				DataDir:          "/srv/data",
				ExecMode:         "live",
				ExecRoot:         "",
				LogLevel:         "debug",
				MasterKeyPath:    "/srv/master.key",
				DevAdminPassword: "",
			},
		},
		{
			name: "3_toml覆盖默认值",
			toml: `
listen = "0.0.0.0:9999"
data_dir = "/srv/data"
exec_mode = "live"
exec_root = "/srv/shadow"
log_level = "debug"
master_key_path = "/srv/master.key"
dev_admin_password = "s3cr3t"
`,
			want: Config{
				Listen:           "0.0.0.0:9999",
				DataDir:          "/srv/data",
				ExecMode:         "live",
				ExecRoot:         "/srv/shadow",
				LogLevel:         "debug",
				MasterKeyPath:    "/srv/master.key",
				DevAdminPassword: "s3cr3t",
			},
		},
		{
			name: "4_命令行优先于toml",
			toml: `
listen = "0.0.0.0:9999"
log_level = "debug"
master_key_path = "/srv/master.key"
`,
			args: []string{"--listen", "127.0.0.1:1234"},
			want: Config{
				Listen:           "127.0.0.1:1234", // flag 赢
				DataDir:          "/var/lib/fnosvpn",
				ExecMode:         "live",
				ExecRoot:         "",
				LogLevel:         "debug", // toml 赢默认值
				MasterKeyPath:    "/srv/master.key",
				DevAdminPassword: "",
			},
		},
		{
			name: "5a_dry-run由toml派生exec_root",
			toml: `
exec_mode = "dry-run"
data_dir = "/srv/d"
`,
			want: Config{
				Listen:           "127.0.0.1:8099",
				DataDir:          "/srv/d",
				ExecMode:         "dry-run",
				ExecRoot:         "/srv/d/dryroot", // 派生
				LogLevel:         "info",
				MasterKeyPath:    "/etc/fnosvpn/master.key",
				DevAdminPassword: "",
			},
		},
		{
			name: "5b_dry-run由命令行派生exec_root",
			args: []string{"--exec-mode=dry-run", "--data-dir=/srv/f"},
			want: Config{
				Listen:           "127.0.0.1:8099",
				DataDir:          "/srv/f",
				ExecMode:         "dry-run",
				ExecRoot:         "/srv/f/dryroot", // 派生
				LogLevel:         "info",
				MasterKeyPath:    "/etc/fnosvpn/master.key",
				DevAdminPassword: "",
			},
		},
		{
			name: "5c_显式exec_root不被派生覆盖",
			toml: `
exec_mode = "dry-run"
data_dir = "/srv/d"
exec_root = "/srv/shadow"
`,
			want: Config{
				Listen:           "127.0.0.1:8099",
				DataDir:          "/srv/d",
				ExecMode:         "dry-run",
				ExecRoot:         "/srv/shadow",
				LogLevel:         "info",
				MasterKeyPath:    "/etc/fnosvpn/master.key",
				DevAdminPassword: "",
			},
		},
		{
			name:    "6a_exec_mode非法值来自命令行",
			args:    []string{"--exec-mode=nope"},
			wantErr: "exec-mode must be live or dry-run",
		},
		{
			name:    "6b_exec_mode非法值来自toml",
			toml:    `exec_mode = "nope"` + "\n",
			wantErr: "exec-mode must be live or dry-run",
		},
		{
			// 回归护栏：flag 包遇到首个位置参数就停止解析，
			// 若不检查 NArg，`serve --listen X` 会把 flag 静默吞掉。
			name:    "7a_位置参数被拒绝（serve子命令未剥离）",
			args:    []string{"serve", "--listen", "0.0.0.0:9999"},
			wantErr: "unexpected positional arguments: [serve --listen 0.0.0.0:9999]",
		},
		{
			name:    "7b_flag之后的位置参数被拒绝",
			args:    []string{"--listen", "127.0.0.1:1234", "stray"},
			wantErr: "unexpected positional arguments: [stray]",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			args := make([]string, 0, len(tc.args)+2)
			if tc.toml != "" {
				args = append(args, "--config", writeTOML(t, tc.toml))
			}
			args = append(args, tc.args...)

			got, err := Load(args)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("期望错误（含 %q），实际 err=nil, cfg=%+v（位置参数/非法值被静默忽略？）", tc.wantErr, got)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("错误信息不含 %q，实际: %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("非预期错误: %v", err)
			}
			if got != tc.want {
				t.Fatalf("Load() 结构不符\n got: %+v\nwant: %+v", got, tc.want)
			}
		})
	}
}

// TestLoadMissingTOML --config 指向不存在的文件必须报错（不得静默回落到默认值）。
func TestLoadMissingTOML(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist.toml")
	if _, err := Load([]string{"--config", missing}); err == nil {
		t.Fatal("期望缺失配置文件报错，实际 err=nil")
	}
}

// TestLoadRejectsPositionalWithResolvedConfig 确认位置参数错误优先于其它校验，
// 且错误里能看清是哪个 token（Task 2 接线 serve 时的可诊断性）。
func TestLoadRejectsPositionalWithResolvedConfig(t *testing.T) {
	cfg, err := Load([]string{"serve", "--listen", "0.0.0.0:9999"})
	if err == nil {
		t.Fatalf("期望错误，实际 err=nil cfg=%+v", cfg)
	}
	if !strings.Contains(err.Error(), "serve") {
		t.Fatalf("错误信息应点名 offending token，实际: %v", err)
	}
}

// TestTrustProxyPrecedence 锁定 trust_proxy 的三档合并：flag > toml > 默认(false)。
//
// 为什么单独测：bool 没有"未给出"这个状态，默认值又是 false（最安全的那个），
// 合并逻辑一旦写反（例如"toml 一定覆盖 dst"），就会出现"配置文件里一句
// trust_proxy = false 也压不掉 --trust-proxy"这种难查的行为。
func TestTrustProxyPrecedence(t *testing.T) {
	t.Run("默认false", func(t *testing.T) {
		cfg, err := Load(nil)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.TrustProxy {
			t.Fatal("trust_proxy 默认必须是 false（直连场景采信 XFF 会让锁定与限流失效）")
		}
	})

	t.Run("toml开启", func(t *testing.T) {
		cfg, err := Load([]string{"--config", writeTOML(t, "trust_proxy = true\n")})
		if err != nil {
			t.Fatal(err)
		}
		if !cfg.TrustProxy {
			t.Fatal("toml 里的 trust_proxy = true 必须生效")
		}
	})

	t.Run("flag覆盖toml为false", func(t *testing.T) {
		cfg, err := Load([]string{
			"--config", writeTOML(t, "trust_proxy = true\n"),
			"--trust-proxy=false",
		})
		if err != nil {
			t.Fatal(err)
		}
		if cfg.TrustProxy {
			t.Fatal("命令行显式 --trust-proxy=false 必须压过 toml")
		}
	})

	t.Run("flag开启", func(t *testing.T) {
		cfg, err := Load([]string{"--trust-proxy"})
		if err != nil {
			t.Fatal(err)
		}
		if !cfg.TrustProxy {
			t.Fatal("--trust-proxy 必须生效")
		}
	})

	t.Run("toml为false时不被默认值污染", func(t *testing.T) {
		cfg, err := Load([]string{"--config", writeTOML(t, "trust_proxy = false\n")})
		if err != nil {
			t.Fatal(err)
		}
		if cfg.TrustProxy {
			t.Fatal("toml false 必须保持 false")
		}
	})
}

// listen_unix 是 fnOS 统一网关的挂载点，必须能从配置文件读入，也必须允许命令行覆盖。
func TestListenUnixFromFileAndFlag(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(path, []byte(`listen_unix = "/var/apps/fnosvpn/target/app.sock"`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", path})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenUnix != "/var/apps/fnosvpn/target/app.sock" {
		t.Fatalf("listen_unix 未从文件读入: %q", cfg.ListenUnix)
	}
	cfg, err = Load([]string{"--config", path, "--listen-unix", "/tmp/x.sock"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenUnix != "/tmp/x.sock" {
		t.Fatalf("命令行应覆盖文件: %q", cfg.ListenUnix)
	}
}
