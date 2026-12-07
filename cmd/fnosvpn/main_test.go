package main

import (
	"bytes"
	"strings"
	"testing"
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
