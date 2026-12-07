package netctl

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fnosvpn/fnosvpn/internal/exec"
)

// goldenJSON 读取 testdata/golden 下的样本（nft -j 的真实形状）。
func goldenJSON(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "golden", name))
	if err != nil {
		t.Fatalf("golden %s missing: %v", name, err)
	}
	return string(b)
}

func TestParseNftJSONCounters(t *testing.T) {
	got, err := ParseNftJSONCounters([]byte(goldenJSON(t, "nft_json_counters.json")))
	if err != nil {
		t.Fatal(err)
	}
	// 只关心带 comment 的 rule（我们给每条规则都写了 comment，见 render_nft.go）。
	if len(got) != 3 {
		t.Fatalf("want 3 commented rules, got %d: %+v", len(got), got)
	}
	if got[0].Comment != "guard:management" || got[0].Packets != 12345 || got[0].Bytes != 9876543 {
		t.Fatalf("%+v", got[0])
	}
	if got[1].Comment != "pol_a1b2c3d4:hop1" || got[1].Chain != "mark_out" {
		t.Fatalf("%+v", got[1])
	}
	if got[1].Handle != 3 || got[1].Packets != 42 || got[1].Bytes != 4200 {
		t.Fatalf("%+v", got[1])
	}
	// mark_pre 里的转发规则同样要采到（站点/转发流量只能靠它归因）。
	if got[2].Chain != "mark_pre" || got[2].Comment != "pol_a1b2c3d4:hop1:fwd" {
		t.Fatalf("%+v", got[2])
	}
}

// metainfo 的位置不定、条目数组是**扁平**的（table/chain/rule 混排在一个 [] 里）。
// 解析必须按元素类型分派，不能依赖"第一项是 metainfo"或"表项在规则项之前"。
func TestParseNftJSONCountersFlatArrayAnyOrder(t *testing.T) {
	raw := `{"nftables":[
	 {"rule":{"family":"inet","table":"fnosvpn","chain":"mark_out","handle":7,
	   "comment":"pol_zz:hop1","expr":[{"counter":{"packets":1,"bytes":2}}]}},
	 {"chain":{"family":"inet","table":"fnosvpn","name":"mark_out","handle":1}},
	 {"table":{"family":"inet","name":"fnosvpn","handle":1}},
	 {"metainfo":{"version":"1.0.6","release_name":"Lester Gooch","json_schema_version":1}}
	]}`
	got, err := ParseNftJSONCounters([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Chain != "mark_out" || got[0].Comment != "pol_zz:hop1" ||
		got[0].Packets != 1 || got[0].Bytes != 2 {
		t.Fatalf("%+v", got)
	}
}

// 没有 counter 的带 comment 规则：返回零值计数器而不是丢弃它。
//
// 丢掉它会让「渲染漏了 counter」这件事在观测面完全消失（用户看到"没有这条规则的计数"，
// 分不清是规则不存在还是没计数）。返回 0 并保留 comment，UI 才能说"这条规则没有计数"。
func TestParseNftJSONCountersMissingCounterIsZero(t *testing.T) {
	raw := `{"nftables":[{"rule":{"chain":"mark_out","handle":9,"comment":"pol_no_counter:hop1",
		"expr":[{"return":null}]}}]}`
	got, err := ParseNftJSONCounters([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Comment != "pol_no_counter:hop1" || got[0].Packets != 0 || got[0].Bytes != 0 {
		t.Fatalf("%+v", got)
	}
}

// 没有 comment 的规则一律不纳观测面：comment 是「计数器 → 策略」的唯一映射键，
// 拿不到键就不该猜（那些规则可能是别人手加的，我们也不去动它）。
func TestParseNftJSONCountersSkipsUncommented(t *testing.T) {
	raw := `{"nftables":[
	 {"rule":{"chain":"mark_out","handle":1,"expr":[{"counter":{"packets":5,"bytes":50}}]}},
	 {"rule":{"chain":"mark_out","handle":2,"comment":"","expr":[{"counter":{"packets":6,"bytes":60}}]}}
	]}`
	got, err := ParseNftJSONCounters([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("want no rows, got %+v", got)
	}
}

// 畸形 JSON ⇒ 显式失败（返回 error），**绝不 panic**，也绝不返回"空+成功"
// （那会把"解析不懂"伪造成"没有任何计数器"）。
func TestParseNftJSONCountersMalformed(t *testing.T) {
	cases := map[string]string{
		"截断":         `{"nftables":[{"rule":{"chain":"mark_out"`,
		"不是 JSON":    `nft: command failed: Operation not permitted`,
		"空":          ``,
		"类型不符":       `{"nftables":"not-an-array"}`,
		"counter 非数": `{"nftables":[{"rule":{"comment":"x","expr":[{"counter":{"packets":"lots","bytes":1}}]}}]}`,
		"根是数组":       `[]`,
		"null 根":     `null`,
	}
	for name, raw := range cases {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("%s: parser must not panic, got %v", name, r)
				}
			}()
			got, err := ParseNftJSONCounters([]byte(raw))
			if name == "null 根" {
				// json.Unmarshal("null") 成功且得到零值文档：等价于"没有 nftables 键"。
				// 它仍然是**可用**的输入（真实 nft 不会这么输出），不算畸形。
				if err != nil || len(got) != 0 {
					t.Fatalf("%s: %v %+v", name, err, got)
				}
				return
			}
			if err == nil {
				t.Fatalf("%s: malformed input must fail explicitly, got %+v", name, got)
			}
			if got != nil {
				t.Fatalf("%s: no partial rows on failure, got %+v", name, got)
			}
		}()
	}
}

func TestReadIfaceCounters(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "class", "net", "fnv-wg1", "statistics")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "rx_bytes"), []byte("1048576\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "tx_bytes"), []byte("2048\n"), 0o644)
	got := ReadIfaceCounters(root, "fnv-wg1")
	if !got.Observed || got.RxBytes != 1048576 || got.TxBytes != 2048 {
		t.Fatalf("%+v", got)
	}
	// 接口不存在 ⇒ Observed=false（不得读成「零流量」）。
	if miss := ReadIfaceCounters(root, "fnv-wg9"); miss.Observed {
		t.Fatalf("%+v", miss)
	}
	// 只有一半的计数文件（被截断/权限不足）同样不算观测到：半个计数比没有更危险
	// （用户会以为"只出不进"）。
	half := filepath.Join(root, "class", "net", "fnv-wg2", "statistics")
	if err := os.MkdirAll(half, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(half, "rx_bytes"), []byte("1\n"), 0o644)
	if h := ReadIfaceCounters(root, "fnv-wg2"); h.Observed {
		t.Fatalf("half-populated statistics must not be observed: %+v", h)
	}
	// 非数字内容（内核不会这么输出，但 sysfs 是外部输入）同样 fail-closed。
	bad := filepath.Join(root, "class", "net", "fnv-wg3", "statistics")
	if err := os.MkdirAll(bad, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(bad, "rx_bytes"), []byte("oops\n"), 0o644)
	_ = os.WriteFile(filepath.Join(bad, "tx_bytes"), []byte("2\n"), 0o644)
	if h := ReadIfaceCounters(root, "fnv-wg3"); h.Observed {
		t.Fatalf("unparsable statistics must not be observed: %+v", h)
	}
	// 空接口名不得被拼成 "class/net//statistics" 去读一个"看起来存在"的目录。
	if h := ReadIfaceCounters(root, ""); h.Observed {
		t.Fatalf("%+v", h)
	}
}

// Counters：DryRun 下没注入输出 ⇒ observed=false 且**没有错误**（表还不存在不是故障）；
// 注入输出 ⇒ observed=true；注入的 JSON 坏掉 ⇒ 显式错误 + observed=false。
func TestLoaderCounters(t *testing.T) {
	root := t.TempDir()
	ex := exec.NewDryRun(root)
	l := NewLoader(ex, filepath.Join(root, "run"))
	argv := []string{nftBin, "-j", "list", "table", "inet", tableName}

	// ① 未注入（空 stdout + rc=0）＝ 未观测，不是"零计数"。
	got, observed, err := l.Counters(context.Background())
	if err != nil || observed || len(got) != 0 {
		t.Fatalf("uninjected: got=%+v observed=%v err=%v", got, observed, err)
	}
	// ② 表不存在（rc≠0）＝ 未观测，且不是错误。
	ex.SetRunOutput(argv, exec.Result{ExitCode: 1, Stderr: "No such file or directory"})
	got, observed, err = l.Counters(context.Background())
	if err != nil || observed || len(got) != 0 {
		t.Fatalf("absent table: got=%+v observed=%v err=%v", got, observed, err)
	}
	// ③ 真观测。
	ex.SetRunOutput(argv, exec.Result{Stdout: goldenJSON(t, "nft_json_counters.json")})
	got, observed, err = l.Counters(context.Background())
	if err != nil || !observed || len(got) != 3 {
		t.Fatalf("observed: got=%+v observed=%v err=%v", got, observed, err)
	}
	// ④ 畸形输出 ⇒ 显式失败（不许把"看不懂"当成"没有计数器"）。
	ex.SetRunOutput(argv, exec.Result{Stdout: `{"nftables":[{`})
	got, observed, err = l.Counters(context.Background())
	if err == nil || observed || got != nil {
		t.Fatalf("malformed: got=%+v observed=%v err=%v", got, observed, err)
	}
	if !strings.Contains(err.Error(), "nft json") {
		t.Fatalf("error must name the failing source: %v", err)
	}
}
