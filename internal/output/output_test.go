package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"mdnsscanner/internal/banner"
	"mdnsscanner/internal/mdns"
	"mdnsscanner/internal/mock"
	"mdnsscanner/internal/probe"
)

// buildMockResult 用模拟数据集生成真实聚合结果（与 CLI 线路一致：parse → aggregate）。
func buildMockResult(t *testing.T) probe.Result {
	t.Helper()
	resp := mock.BuildResponse(1)
	data, err := resp.Pack()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := mdns.ParseResponse(data)
	if err != nil {
		t.Fatal(err)
	}
	return probe.Result{IP: "192.168.1.100", Port: 5353, Banner: banner.Aggregate(parsed.Records)}
}

func TestParseFormat(t *testing.T) {
	for _, ok := range []string{"text", "json", "yaml"} {
		if _, err := ParseFormat(ok); err != nil {
			t.Errorf("ParseFormat(%q) = %v", ok, err)
		}
	}
	if _, err := ParseFormat("xml"); err == nil {
		t.Error("xml 应返回错误")
	}
}

func TestWriteText(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, FormatText, []probe.Result{buildMockResult(t)}); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	for _, want := range []string{
		"target: 192.168.1.100:5353",
		"host: slw-nas.local",
		"9/tcp workstation:",
		"Name=slw-nas [24:5e:be:69:a3:13]",
		"IPv4=192.168.1.100",
		"IPv6=fe80::265e:beff:fe69:a313",
		"Hostname=slw-nas.local",
		"TTL=10",
		"5000/tcp http:",
		"path=/",
		"445/tcp smb:",
		"5000/tcp qdiscover:",
		"accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214",
		"device-info:",
		"model=Xserve",
		"548/tcp afpovertcp:",
		"answers:",
		"- _workstation._tcp.local",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("text 输出缺少: %q", want)
		}
	}
}

func TestWriteYAML(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, FormatYAML, []probe.Result{buildMockResult(t)}); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	for _, want := range []string{
		"ip: 192.168.1.100",
		"port: 5353",
		"host: slw-nas.local",
		"9/tcp workstation:",
		`Name: 'slw-nas [24:5e:be:69:a3:13]'`,
		`IPv6: 'fe80::265e:beff:fe69:a313'`, // 含冒号须加引号
		"TTL: 10",
		"path: /",
		// 引号防类型漂移：纯数字 value 必须保持字符串语义
		`accessPort: "86"`,
		`fwBuildNum: "20260214"`,
		"model: TS-X64",
		"displayModel: TS-464C",
		"model: Xserve",
		"answers:",
		"- _qdiscover._tcp.local",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("yaml 输出缺少: %q", want)
		}
	}
}

func TestWriteJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, FormatJSON, []probe.Result{buildMockResult(t)}); err != nil {
		t.Fatal(err)
	}
	var parsed []struct {
		IP     string `json:"ip"`
		Port   int    `json:"port"`
		Host   string `json:"host"`
		Banner struct {
			Services []struct {
				Port    int               `json:"port"`
				Service string            `json:"service"`
				Name    string            `json:"name"`
				TXTKV   map[string]string `json:"txt_kv"`
			} `json:"services"`
			PTR []string `json:"answers_ptr"`
		} `json:"banner"`
	}
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("json 解析失败: %v\n%s", err, buf.String())
	}
	if len(parsed) != 1 || parsed[0].IP != "192.168.1.100" || parsed[0].Port != 5353 {
		t.Fatalf("顶层字段错误: %+v", parsed)
	}
	if parsed[0].Host != "slw-nas.local" {
		t.Errorf("host = %q", parsed[0].Host)
	}
	svc := parsed[0].Banner.Services
	if len(svc) != 6 {
		t.Fatalf("services = %d, want 6", len(svc))
	}
	var qdiscover *struct {
		Port    int               `json:"port"`
		Service string            `json:"service"`
		Name    string            `json:"name"`
		TXTKV   map[string]string `json:"txt_kv"`
	}
	for i := range svc {
		if svc[i].Service == "qdiscover" {
			qdiscover = &svc[i]
		}
	}
	if qdiscover == nil {
		t.Fatal("json 缺少 qdiscover 服务")
	}
	if qdiscover.TXTKV["fwBuildNum"] != "20260214" || qdiscover.TXTKV["accessPort"] != "86" {
		t.Errorf("qdiscover txt_kv = %v", qdiscover.TXTKV)
	}
	if len(parsed[0].Banner.PTR) != 6 {
		t.Errorf("answers_ptr = %v", parsed[0].Banner.PTR)
	}
}

// TestWriteErrorResult 验证探测失败的结果在各格式下可正常输出（不 panic）。
func TestWriteErrorResult(t *testing.T) {
	results := []probe.Result{
		{IP: "10.0.0.1", Port: 5353, Err: probe.ErrNoResponse},
	}
	for _, f := range []Format{FormatText, FormatYAML, FormatJSON} {
		var buf bytes.Buffer
		if err := Write(&buf, f, results); err != nil {
			t.Errorf("format %v: %v", f, err)
		}
		if !strings.Contains(buf.String(), "no mdns response") {
			t.Errorf("format %v 未包含错误信息", f)
		}
	}
}

func TestYAMLScalar(t *testing.T) {
	cases := []struct{ in, want string }{
		{"86", `"86"`},                     // 纯数字 → 引号防漂移
		{"20260214", `"20260214"`},         // 纯数字 → 引号防漂移
		{"5.2.9", "5.2.9"},                 // 非合法数字 → 原样
		{"true", `"true"`},                 // 布尔字面量 → 引号
		{"null", `"null"`},                 // null 字面量 → 引号
		{"slw-nas", "slw-nas"},             // 普通串 → 原样
		{"a:b", `'a:b'`},                   // 含冒号 → 单引号
		{"a b", "a b"},                     // 空格在中间 → 原样
		{" leading", `' leading'`},         // 前导空格 → 单引号
		{"- item", `'- item'`},             // 列表前缀 → 单引号
		{"it's", `'it''s'`},                // 单引号转义翻倍
		{"", `""`},                         // 空串
		{"fe80::265e:beff:fe69:a313", `'fe80::265e:beff:fe69:a313'`}, // IPv6
	}
	for _, c := range cases {
		if got := yamlScalar(c.in); got != c.want {
			t.Errorf("yamlScalar(%q) = %s, want %s", c.in, got, c.want)
		}
	}
}
