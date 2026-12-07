package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/fnosvpn/fnosvpn/internal/pki"
)

func TestVersionString(t *testing.T) {
	got := versionString()
	if got == "" {
		t.Fatal("version string must not be empty")
	}
	if got != "dev" && len(got) < 5 {
		t.Fatalf("unexpected version string %q", got)
	}
}

// TestRun 锁定 CLI 的退出码与流向契约：
// version 始终 exit 0；serve 为占位（exit 1）；用法/配置错误 exit 2。
func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string // 非空表示 stdout 须包含该子串
		wantStderr string // 非空表示 stderr 须包含该子串
	}{
		{
			name:       "version子命令退出0",
			args:       []string{"version"},
			wantCode:   0,
			wantStdout: "fnosvpn dev",
		},
		{
			name:       "version长标志退出0",
			args:       []string{"--version"},
			wantCode:   0,
			wantStdout: "fnosvpn dev",
		},
		{
			name:       "serve占位退出1",
			args:       []string{"serve"},
			wantCode:   1,
			wantStderr: "serve: not implemented yet",
		},
		{
			// Finding 1 的核心：serve 之后的 flag 必须真正抵达 config.Load。
			name:       "serve后置flag被解析（非法exec_mode）",
			args:       []string{"serve", "--exec-mode=nope"},
			wantCode:   2,
			wantStderr: "exec-mode must be live or dry-run",
		},
		{
			name:       "serve不被当作位置参数",
			args:       []string{"serve", "--listen", "0.0.0.0:9999"},
			wantCode:   1,
			wantStderr: "serve: not implemented yet",
		},
		{
			name:       "未知子命令退出2并打印用法",
			args:       []string{"frobnicate"},
			wantCode:   2,
			wantStderr: "unknown command",
		},
		{
			name:       "无参数打印用法退出2",
			args:       nil,
			wantCode:   2,
			wantStderr: "usage:",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			got := run(tc.args, &stdout, &stderr)
			if got != tc.wantCode {
				t.Fatalf("run(%q) exit = %d, want %d (stdout=%q stderr=%q)",
					tc.args, got, tc.wantCode, stdout.String(), stderr.String())
			}
			if tc.wantStdout != "" && !strings.Contains(stdout.String(), tc.wantStdout) {
				t.Fatalf("stdout = %q, 期望包含 %q", stdout.String(), tc.wantStdout)
			}
			if tc.wantStderr != "" && !strings.Contains(stderr.String(), tc.wantStderr) {
				t.Fatalf("stderr = %q, 期望包含 %q", stderr.String(), tc.wantStderr)
			}
		})
	}
}

// TestRunGenkeyPrintsKeyPair 锁定 genkey 的流向契约：
// 密钥只走 stdout（含私钥），stderr 必须为空——stderr 会进日志。
// 断言失败时**绝不回显 stdout**：那里面有私钥。
func TestRunGenkeyPrintsKeyPair(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"genkey"}, &stdout, &stderr); code != 0 {
		t.Fatalf("genkey exit = %d, want 0 (stderr length=%d)", code, stderr.Len())
	}
	if stderr.Len() != 0 {
		t.Fatalf("genkey must not write to stderr (got %d bytes)", stderr.Len())
	}
	lines := strings.Split(strings.TrimRight(stdout.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("genkey must print exactly 2 lines, got %d", len(lines))
	}
	priv, ok := cutPrefix(strings.TrimSpace(lines[0]), "private:")
	if !ok {
		t.Fatal("first line must start with \"private: \"")
	}
	pub, ok := cutPrefix(strings.TrimSpace(lines[1]), "public:")
	if !ok {
		t.Fatal("second line must start with \"public: \"")
	}
	priv, pub = strings.TrimSpace(priv), strings.TrimSpace(pub)
	if err := pki.ValidateKey(priv); err != nil {
		t.Fatal("printed private key is not a valid WireGuard key shape")
	}
	if err := pki.ValidateKey(pub); err != nil {
		t.Fatal("printed public key is not a valid WireGuard key shape")
	}
	derived, err := pki.PublicFromPrivate(priv)
	if err != nil {
		t.Fatal("printed private key cannot be derived")
	}
	if derived != pub {
		t.Fatal("printed public key does not match the printed private key")
	}
}

// TestRunGenkeyPubOnly 锁定 --pub：只打印一行公钥，且不泄漏私钥。
func TestRunGenkeyPubOnly(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"genkey", "--pub"}, &stdout, &stderr); code != 0 {
		t.Fatalf("genkey --pub exit = %d, want 0", code)
	}
	if stderr.Len() != 0 || strings.Contains(stdout.String(), "private:") {
		t.Fatal("genkey --pub must print only the public key on stdout")
	}
	out := strings.TrimRight(stdout.String(), "\n")
	if strings.Contains(out, "\n") {
		t.Fatalf("genkey --pub must print a single line, got %d lines", strings.Count(out, "\n")+1)
	}
	if err := pki.ValidateKey(out); err != nil {
		t.Fatal("genkey --pub output is not a valid WireGuard key shape")
	}
}

// TestRunGenkeyRejectsUnknownOption 未知选项必须退出 2，并且不打印任何密钥。
func TestRunGenkeyRejectsUnknownOption(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"genkey", "--secret"}, &stdout, &stderr); code != 2 {
		t.Fatalf("genkey --secret exit = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "unknown option") {
		t.Fatal("stderr must explain the unknown option")
	}
	if stdout.Len() != 0 {
		t.Fatal("rejected genkey must not print key material")
	}
}

func cutPrefix(s, prefix string) (string, bool) {
	return strings.CutPrefix(s, prefix)
}
