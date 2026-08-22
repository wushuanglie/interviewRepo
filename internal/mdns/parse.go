package mdns

import (
	"errors"
	"strings"

	"github.com/miekg/dns"
)

// ErrNotResponse 表示报文不是 DNS 响应（QR=0，例如收到自己的查询回声）。
var ErrNotResponse = errors.New("mdns: packet is not a response")

// Record 是从 mDNS 响应中提取的一条资源记录（已统一字段，Name 已去尾点）。
type Record struct {
	Name string // 记录名
	Type string // "PTR" / "SRV" / "TXT" / "A" / "AAAA"
	TTL  uint32

	Target   string   // PTR：指向的实例名或服务类型名
	Host     string   // SRV：目标主机名
	Port     uint16   // SRV：端口
	Priority uint16   // SRV
	Weight   uint16   // SRV
	Addr     string   // A/AAAA：地址
	TXT      []string // TXT：原始字符串列表
}

// Response 是一次 mDNS 响应的解析结果。
// 注意：mDNS 响应 QDCOUNT=0（无 Question 段），
// 记录间关联须按各记录自身的 Name 域归组（见 banner 包聚合逻辑）。
type Response struct {
	ID      uint16
	Records []Record
}

// ParseResponse 解析 mDNS 响应报文，提取 Answer/Ns/Extra 三段的全部已知记录。
// 实例名允许任意字节（如 "slw-nas [24:5e:be:69:a3:13]"），原样保留。
func ParseResponse(data []byte) (*Response, error) {
	msg := new(dns.Msg)
	if err := msg.Unpack(data); err != nil {
		return nil, err
	}
	if !msg.Response {
		return nil, ErrNotResponse
	}
	resp := &Response{ID: msg.Id}
	for _, section := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range section {
			if rec, ok := convert(rr); ok {
				resp.Records = append(resp.Records, rec)
			}
		}
	}
	return resp, nil
}

func trimDot(s string) string {
	return strings.TrimSuffix(s, ".")
}

// lowerDomain 完成域名规范化：去尾点 → 反转义 → 统一小写。
// DNS 域名大小写不敏感（RFC 4343），设备可能返回大写形式（如 SLW-NAS._HTTP._TCP.local），
// 统一小写后 PTR/SRV/A/AAAA 记录才能按名字正确关联聚合。
// 仅用于域名（Name/Target/Host），TXT 字符串原样保留。
func lowerDomain(s string) string {
	return strings.ToLower(unescapeDomain(trimDot(s)))
}

// unescapeDomain 反转义 DNS presentation format（RFC 4343）：
// miekg/dns 解包时会将特殊字节转义（空格→"\ "、括号→"\("、不可打印→"\DDD"），
// 测绘输出须还原原始字节（如 "slw-nas\ [24:5e:be:69:a3:13]" → "slw-nas [24:5e:be:69:a3:13]"）。
func unescapeDomain(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		c := s[i]
		if c != '\\' {
			b.WriteByte(c)
			i++
			continue
		}
		// \DDD 十进制转义
		if i+3 < len(s) && isDigit(s[i+1]) && isDigit(s[i+2]) && isDigit(s[i+3]) {
			if v := int(s[i+1]-'0')*100 + int(s[i+2]-'0')*10 + int(s[i+3]-'0'); v < 256 {
				b.WriteByte(byte(v))
				i += 4
				continue
			}
		}
		// \X 单字符转义
		if i+1 < len(s) {
			b.WriteByte(s[i+1])
			i += 2
			continue
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func convert(rr dns.RR) (Record, bool) {
	h := rr.Header()
	rec := Record{Name: lowerDomain(h.Name), TTL: h.Ttl}
	switch v := rr.(type) {
	case *dns.PTR:
		rec.Type = "PTR"
		rec.Target = lowerDomain(v.Ptr)
	case *dns.SRV:
		rec.Type = "SRV"
		rec.Host = lowerDomain(v.Target)
		rec.Port = v.Port
		rec.Priority = v.Priority
		rec.Weight = v.Weight
	case *dns.TXT:
		rec.Type = "TXT"
		rec.TXT = append([]string(nil), v.Txt...)
	case *dns.A:
		rec.Type = "A"
		rec.Addr = v.A.String()
	case *dns.AAAA:
		rec.Type = "AAAA"
		rec.Addr = v.AAAA.String()
	default:
		return Record{}, false
	}
	return rec, true
}
