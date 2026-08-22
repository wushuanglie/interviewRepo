package mdns

import (
	"net"
	"testing"

	"github.com/miekg/dns"

	"mdnsscanner/internal/mock"
)

func TestBuildQueryQU(t *testing.T) {
	packets := BuildQueries(0x1234, []string{"_http._tcp.local."}, false)
	if len(packets) != 1 {
		t.Fatalf("want 1 packet, got %d", len(packets))
	}
	msg := new(dns.Msg)
	if err := msg.Unpack(packets[0]); err != nil {
		t.Fatal(err)
	}
	if len(msg.Question) != 1 {
		t.Fatalf("want 1 question, got %d", len(msg.Question))
	}
	q := msg.Question[0]
	if q.Name != "_http._tcp.local." {
		t.Errorf("name = %q", q.Name)
	}
	if q.Qtype != dns.TypePTR {
		t.Errorf("qtype = %v, want PTR", q.Qtype)
	}
	if q.Qclass != dns.ClassINET|QUBit {
		t.Errorf("qclass = %#x, want %#x (QU 位须置 1)", q.Qclass, dns.ClassINET|QUBit)
	}
}

func TestBuildQuerySplit(t *testing.T) {
	types := []string{"_a._tcp.local.", "_b._tcp.local.", "_c._udp.local."}
	packets := BuildQueries(0x42, types, true)
	if len(packets) != 3 {
		t.Fatalf("split 模式应每类型一包，got %d", len(packets))
	}
}

func TestParseMockResponse(t *testing.T) {
	resp := mock.BuildResponse(0x1234)
	data, err := resp.Pack()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseResponse(data)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.ID != 0x1234 {
		t.Errorf("id = %#x", parsed.ID)
	}
	// 6 PTR + 5 SRV + 6 TXT + 1 A + 1 AAAA = 19 条
	if len(parsed.Records) != 19 {
		t.Fatalf("want 19 records, got %d", len(parsed.Records))
	}
	var ptr, srv, txt, a, aaaa int
	for _, r := range parsed.Records {
		switch r.Type {
		case "PTR":
			ptr++
		case "SRV":
			srv++
		case "TXT":
			txt++
		case "A":
			a++
		case "AAAA":
			aaaa++
		}
	}
	if ptr != 6 || srv != 5 || txt != 6 || a != 1 || aaaa != 1 {
		t.Errorf("ptr=%d srv=%d txt=%d a=%d aaaa=%d", ptr, srv, txt, a, aaaa)
	}
	// 实例名含空格与 MAC，须原样保留
	found := false
	for _, r := range parsed.Records {
		if r.Type == "PTR" && r.Target == "slw-nas [24:5e:be:69:a3:13]._workstation._tcp.local" {
			found = true
		}
	}
	if !found {
		t.Error("workstation 实例名（含空格/MAC）未原样保留")
	}
}

func TestParseResponseRejectsQuery(t *testing.T) {
	// 查询包（QR=0）应被拒绝
	packets := BuildQueries(1, []string{"_http._tcp.local."}, false)
	if _, err := ParseResponse(packets[0]); err != ErrNotResponse {
		t.Errorf("want ErrNotResponse, got %v", err)
	}
}

// TestParseResponseLowercase 验证域名字段统一小写规范化（RFC 4343 大小写不敏感），
// 否则大写形式的 PTR/SRV/A 记录将无法在聚合层关联。
func TestParseResponseLowercase(t *testing.T) {
	m := new(dns.Msg)
	m.Id = 7
	m.Response = true
	m.Answer = []dns.RR{
		&dns.PTR{
			Hdr: dns.RR_Header{Name: "_HTTP._TCP.local.", Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 10},
			Ptr: "SLW-NAS._HTTP._TCP.local.",
		},
	}
	m.Extra = []dns.RR{
		&dns.SRV{
			Hdr:    dns.RR_Header{Name: "SLW-NAS._HTTP._TCP.local.", Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: 10},
			Port:   80,
			Target: "SLW-NAS.LOCAL.",
		},
		&dns.A{
			Hdr: dns.RR_Header{Name: "SLW-NAS.LOCAL.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 10},
			A:   net.ParseIP("10.1.2.3").To4(),
		},
	}
	data, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseResponse(data)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Records[0].Name != "_http._tcp.local" || parsed.Records[0].Target != "slw-nas._http._tcp.local" {
		t.Errorf("PTR 未小写化: %+v", parsed.Records[0])
	}
	if parsed.Records[1].Name != "slw-nas._http._tcp.local" || parsed.Records[1].Host != "slw-nas.local" {
		t.Errorf("SRV 未小写化: %+v", parsed.Records[1])
	}
	if parsed.Records[2].Name != "slw-nas.local" {
		t.Errorf("A 未小写化: %+v", parsed.Records[2])
	}
}
