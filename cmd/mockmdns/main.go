// mockmdns 启动模拟 mDNS 服务器（复现 QNAP NAS "slw-nas" 示例数据集），
// 用于 CLI 端到端验证。默认监听 127.0.0.1:5354，避免与系统 mDNS(5353) 冲突。
package main

import (
	"flag"
	"log"
	"net"

	"mdnsscanner/internal/mock"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:5354", "UDP 监听地址")
	flag.Parse()

	pc, err := net.ListenPacket("udp", *listen)
	if err != nil {
		log.Fatalf("listen %s: %v", *listen, err)
	}
	defer pc.Close()
	log.Printf("mock mdns server (slw-nas dataset) listening on %s", pc.LocalAddr())
	if err := mock.Serve(pc); err != nil {
		log.Fatalf("serve: %v", err)
	}
}
