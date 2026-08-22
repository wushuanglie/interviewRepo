// Package mock 提供模拟 mDNS 服务器，复现示例数据集（QNAP NAS: slw-nas），
// 用于单元测试与端到端验证。
package mock

import (
	"net"

	"github.com/miekg/dns"
)

// 模拟目标数据集常量（与需求示例一致）。
const (
	HostName = "slw-nas.local"
	IPv4     = "192.168.1.100"
	IPv6     = "fe80::265e:beff:fe69:a313"
	TTL      = uint32(10)
)

// BuildResponse 构造与示例数据集完全一致的完整 mDNS 响应报文。
// Answer 段：6 种服务类型 PTR；Extra 段：SRV/TXT/A/AAAA。
// device-info 无 SRV（验证无端口条目容错）；qdiscover TXT 为 QTS 逗号格式。
func BuildResponse(id uint16) *dns.Msg {
	m := new(dns.Msg)
	m.Id = id
	m.Response = true
	m.Authoritative = true
	m.Compress = true

	m.Answer = []dns.RR{
		ptr("_workstation._tcp.local.", "slw-nas [24:5e:be:69:a3:13]._workstation._tcp.local."),
		ptr("_http._tcp.local.", "slw-nas._http._tcp.local."),
		ptr("_smb._tcp.local.", "slw-nas._smb._tcp.local."),
		ptr("_qdiscover._tcp.local.", "slw-nas._qdiscover._tcp.local."),
		ptr("_device-info._tcp.local.", "slw-nas(AFP)._device-info._tcp.local."),
		ptr("_afpovertcp._tcp.local.", "slw-nas(AFP)._afpovertcp._tcp.local."),
	}

	m.Extra = []dns.RR{
		// workstation: 端口 9，实例名带 MAC（Windows 风格）
		srv("slw-nas [24:5e:be:69:a3:13]._workstation._tcp.local.", 9),
		txt("slw-nas [24:5e:be:69:a3:13]._workstation._tcp.local.", ""),
		// http: 端口 5000，path=/
		srv("slw-nas._http._tcp.local.", 5000),
		txt("slw-nas._http._tcp.local.", "path=/"),
		// smb: 端口 445，空 TXT
		srv("slw-nas._smb._tcp.local.", 445),
		txt("slw-nas._smb._tcp.local.", ""),
		// qdiscover: 端口 5000，QTS 逗号格式 TXT（固件/型号深度信息）
		srv("slw-nas._qdiscover._tcp.local.", 5000),
		txt("slw-nas._qdiscover._tcp.local.", "accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214"),
		// device-info: 无 SRV（无端口条目），model=Xserve
		txt("slw-nas(AFP)._device-info._tcp.local.", "model=Xserve"),
		// afpovertcp: 端口 548
		srv("slw-nas(AFP)._afpovertcp._tcp.local.", 548),
		txt("slw-nas(AFP)._afpovertcp._tcp.local.", ""),
		// 主机地址
		a(HostName+".", IPv4),
		aaaa(HostName+".", IPv6),
	}
	return m
}

// SplitResponse 将完整响应拆为两个报文，模拟 mDNS 多包应答场景
// （RFC 6762：应答可分多个 UDP 包到达）：
// 第一包含 Answer 段 6 个 PTR，第二包含 Extra 段 SRV/TXT/A/AAAA。
func SplitResponse(id uint16) (first, second *dns.Msg) {
	full := BuildResponse(id)
	first = new(dns.Msg)
	first.Id = id
	first.Response = true
	first.Authoritative = true
	first.Compress = true
	first.Answer = full.Answer

	second = new(dns.Msg)
	second.Id = id
	second.Response = true
	second.Authoritative = true
	second.Compress = true
	second.Extra = full.Extra
	return first, second
}

func rrHdr(name string, t uint16) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: t, Class: dns.ClassINET, Ttl: TTL}
}

func ptr(name, target string) *dns.PTR {
	return &dns.PTR{Hdr: rrHdr(name, dns.TypePTR), Ptr: target}
}

func srv(name string, port uint16) *dns.SRV {
	return &dns.SRV{Hdr: rrHdr(name, dns.TypeSRV), Port: port, Target: HostName + "."}
}

func txt(name, s string) *dns.TXT {
	return &dns.TXT{Hdr: rrHdr(name, dns.TypeTXT), Txt: []string{s}}
}

func a(name, ip string) *dns.A {
	return &dns.A{Hdr: rrHdr(name, dns.TypeA), A: net.ParseIP(ip).To4()}
}

func aaaa(name, ip string) *dns.AAAA {
	return &dns.AAAA{Hdr: rrHdr(name, dns.TypeAAAA), AAAA: net.ParseIP(ip)}
}

// Serve 在给定 PacketConn 上循环应答 mDNS 查询（legacy 单播：回源地址与源端口）。
// 阻塞直至连接出错。供集成测试与 mockmdns 命令复用。
func Serve(pc net.PacketConn) error {
	buf := make([]byte, 9024)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		q := new(dns.Msg)
		if err := q.Unpack(buf[:n]); err != nil {
			continue
		}
		resp := BuildResponse(q.Id)
		data, err := resp.Pack()
		if err != nil {
			continue
		}
		if _, err := pc.WriteTo(data, addr); err != nil {
			// 对端可能已关闭，忽略本次写错误继续服务
			_ = err
		}
	}
}
