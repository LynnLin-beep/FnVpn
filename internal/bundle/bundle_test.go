package bundle

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"strings"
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

// TestQRPNGRejectsEmpty 锁定「空载荷不得生成一张空白二维码」：空白二维码扫出来是空串，
// 用户会以为导入成功但配置为空，属于典型的静默失败。
func TestQRPNGRejectsEmpty(t *testing.T) {
	for _, in := range []string{"", "   ", "\n\t\r\n"} {
		png, err := QRPNG(in, 256)
		if err == nil {
			t.Fatalf("empty payload %q must be rejected, got %d bytes", in, len(png))
		}
		if len(png) != 0 {
			t.Fatalf("rejected payload must not return bytes, got %d", len(png))
		}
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

// TestClientBundleSanitizesZipSlip 是 zip slip 防线：
// 条目名由用户可控的 profile/peer 名拼成，若保留 `/`、`\`、`..`，
// 恶意名字（如 "../../etc"）能在解压时逃出目标目录覆盖任意文件。
func TestClientBundleSanitizesZipSlip(t *testing.T) {
	cases := []struct{ profile, peer string }{
		{"../../etc", "a/b"},
		{`..\..\windows`, `a\b`},
		{"../../..", "../../.."},
		{"home", "手机"},
	}
	for _, tc := range cases {
		z, err := ClientBundle(BundleInput{
			ProfileName: tc.profile, PeerName: tc.peer,
			ConfText: "[Interface]\nPrivateKey = secret\n",
		})
		if err != nil {
			t.Fatalf("%q/%q: %v", tc.profile, tc.peer, err)
		}
		r, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
		if err != nil {
			t.Fatal(err)
		}
		if len(r.File) != 3 {
			t.Fatalf("%q/%q: entries = %d, want 3", tc.profile, tc.peer, len(r.File))
		}
		seen := map[string]bool{}
		for _, f := range r.File {
			if strings.ContainsAny(f.Name, `/\`) {
				t.Fatalf("%q/%q: entry %q contains a path separator", tc.profile, tc.peer, f.Name)
			}
			if strings.Contains(f.Name, "..") {
				t.Fatalf("%q/%q: entry %q contains ..", tc.profile, tc.peer, f.Name)
			}
			if strings.ContainsAny(f.Name, "\x00\n\r") {
				t.Fatalf("%q/%q: entry %q contains a control character", tc.profile, tc.peer, f.Name)
			}
			if seen[f.Name] {
				t.Fatalf("%q/%q: duplicate entry %q", tc.profile, tc.peer, f.Name)
			}
			seen[f.Name] = true
		}
	}
}

// TestClientBundleRejectsEmptyConf 锁定「空配置不得打成压缩包」。
func TestClientBundleRejectsEmptyConf(t *testing.T) {
	for _, conf := range []string{"", "  \n\t"} {
		if _, err := ClientBundle(BundleInput{ProfileName: "home", PeerName: "phone", ConfText: conf}); err == nil {
			t.Fatalf("empty conf %q must be rejected", conf)
		}
	}
}

// TestClientBundleDefaultReadme 确保 README 永远有内容（空说明文件等于没说明）。
func TestClientBundleDefaultReadme(t *testing.T) {
	z, err := ClientBundle(BundleInput{
		ProfileName: "home", PeerName: "phone",
		ConfText: "[Interface]\nPrivateKey = secret\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	r, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
	if err != nil {
		t.Fatal(err)
	}
	rc, err := r.Open("README.txt")
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(bytes.TrimSpace(b)) == 0 {
		t.Fatal("default README must not be empty")
	}
}

// TestClientBundlePNGEntryIsPNG 确保 .png 条目真的是 PNG（不是空文件/文本）。
func TestClientBundlePNGEntryIsPNG(t *testing.T) {
	z, err := ClientBundle(BundleInput{
		ProfileName: "home", PeerName: "phone",
		ConfText: "[Interface]\nPrivateKey = secret\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	r, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
	if err != nil {
		t.Fatal(err)
	}
	rc, err := r.Open("home-phone.png")
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(b, []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatalf("png entry is not a png (%d bytes)", len(b))
	}
}

// TestQRPNGSizeBounds 覆盖 M1：size 的语义写死在这里。
//   - size <= 0（含 0 与负数）→ 用默认值，不报错；
//   - 正数但不在 [MinQRSize, MaxQRSize] → ErrBadSize。
func TestQRPNGSizeBounds(t *testing.T) {
	for _, size := range []int{0, -1, -4096, MinQRSize, 256, MaxQRSize} {
		if _, err := QRPNG("payload", size); err != nil {
			t.Fatalf("size %d must be accepted: %v", size, err)
		}
	}
	for _, size := range []int{1, 63, MaxQRSize + 1, 100000} {
		if _, err := QRPNG("payload", size); !errors.Is(err, ErrBadSize) {
			t.Fatalf("size %d must be rejected with ErrBadSize, got %v", size, err)
		}
	}
}

// TestClientBundleNameEdgeCases 覆盖 I4：名字以点结尾/只有点/全是分隔符/为空时，
// 拼上扩展名后**不得**再生出 `..`，也不得出现 `/`、`\`，且条目名非空。
func TestClientBundleNameEdgeCases(t *testing.T) {
	profiles := []string{".", "a.", "..", "a/b", "../../etc", "", "   ", "...", `..\..`}
	for _, profile := range profiles {
		for _, peer := range []string{"p", ".", "..", ""} {
			z, err := ClientBundle(BundleInput{
				ProfileName: profile, PeerName: peer,
				ConfText: "[Interface]\nPrivateKey = secret\n",
			})
			if err != nil {
				t.Fatalf("profile %q peer %q: %v", profile, peer, err)
			}
			r, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
			if err != nil {
				t.Fatalf("profile %q peer %q: %v", profile, peer, err)
			}
			if len(r.File) != 3 {
				t.Fatalf("profile %q peer %q: entries = %d, want 3", profile, peer, len(r.File))
			}
			seen := map[string]bool{}
			for _, f := range r.File {
				if f.Name == "" {
					t.Fatalf("profile %q peer %q: empty entry name", profile, peer)
				}
				if strings.ContainsAny(f.Name, `/\`) {
					t.Fatalf("profile %q peer %q: entry %q has a path separator", profile, peer, f.Name)
				}
				if strings.Contains(f.Name, "..") {
					t.Fatalf("profile %q peer %q: entry %q re-created ..", profile, peer, f.Name)
				}
				if strings.ContainsAny(f.Name, "\x00\n\r") {
					t.Fatalf("profile %q peer %q: entry %q has a control char", profile, peer, f.Name)
				}
				if seen[f.Name] {
					t.Fatalf("profile %q peer %q: duplicate entry %q", profile, peer, f.Name)
				}
				seen[f.Name] = true
			}
		}
	}
}
