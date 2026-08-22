// Package mdns 实现 mDNS 查询构造与响应解析（RFC 6762 / RFC 6763）。
package mdns

import (
	"github.com/miekg/dns"
)

// QUBit 是 mDNS 单播应答（QU）标志位，置于 Question CLASS 字段高位。
const QUBit = 0x8000

// DefaultServiceTypes 是默认探测的服务类型清单（DNS-SD PTR 查询）。
// 首项 _services._dns-sd._udp.local 用于服务类型枚举。
var DefaultServiceTypes = []string{
	"_services._dns-sd._udp.local.",
	"_workstation._tcp.local.",
	"_http._tcp.local.",
	"_https._tcp.local.",
	"_smb._tcp.local.",
	"_afpovertcp._tcp.local.",
	"_device-info._tcp.local.",
	"_qdiscover._tcp.local.",
	"_ssh._tcp.local.",
	"_sftp-ssh._tcp.local.",
	"_ipp._tcp.local.",
	"_ipps._tcp.local.",
	"_printer._tcp.local.",
	"_scanner._tcp.local.",
	"_uscans._tcp.local.",
	"_googlecast._tcp.local.",
	"_chromecast._tcp.local.",
	"_raop._tcp.local.",
	"_airplay._tcp.local.",
	"_companion-link._tcp.local.",
	"_homekit._tcp.local.",
	"_hap._tcp.local.",
	"_matter._tcp.local.",
	"_adisk._tcp.local.",
	"_nfs._tcp.local.",
	"_webdav._tcp.local.",
	"_ftp._tcp.local.",
	"_telnet._tcp.local.",
	"_rdp._tcp.local.",
	"_vnc._tcp.local.",
	"_mqtt._tcp.local.",
}

// BuildQueries 构造 mDNS legacy 单播查询报文（QU 位置 1，请求单播应答）。
// split=true 时每个服务类型独立成包，兼容只应答首个 Question 的实现。
func BuildQueries(id uint16, serviceTypes []string, split bool) [][]byte {
	if len(serviceTypes) == 0 {
		serviceTypes = DefaultServiceTypes
	}
	if split {
		packets := make([][]byte, 0, len(serviceTypes))
		for _, st := range serviceTypes {
			packets = append(packets, mustPack(newQuery(id, []string{st})))
		}
		return packets
	}
	return [][]byte{mustPack(newQuery(id, serviceTypes))}
}

func newQuery(id uint16, serviceTypes []string) *dns.Msg {
	m := new(dns.Msg)
	m.Id = id
	m.Compress = true
	for _, st := range serviceTypes {
		m.Question = append(m.Question, dns.Question{
			Name:   dns.Fqdn(st),
			Qtype:  dns.TypePTR,
			Qclass: dns.ClassINET | QUBit, // QU 位：请求单播应答
		})
	}
	return m
}

func mustPack(m *dns.Msg) []byte {
	b, err := m.Pack()
	if err != nil {
		// 构造阶段输入固定合法，Pack 不应失败
		panic("mdns: pack query: " + err.Error())
	}
	return b
}
