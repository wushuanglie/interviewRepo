# mDNS 网站测绘 CLI 程序 — 实现规划（修订版 v2）

> 修订说明：本版在 v1 基础上修正了 4 处协议描述错误、补充了 4 个工程落地问题（详见文末"修订记录"）。

## 1. 需求分析

**核心功能**：输入 IP 网段 + 端口范围，探测 mDNS 协议资产，输出结构化资产信息。

| 项 | 内容 |
|------|------|
| 输入 | IP 网段（CIDR，如 `192.168.1.0/24`，兼容单 IP、IP 列表文件）+ 端口范围（如 `5353` 或 `5000-6000`，默认 `5353`） |
| 输出 | 每个存活目标：`ip`、`port`、`host`、深度识别的 `banner` |
| 验收标准 | 验证数据集输出的 banner 识别深度 ≥ 示例：含 services（Name/IPv4/IPv6/Hostname/TTL/TXT 属性 path、accessType、model、fwVer 等）+ answers PTR 列表 |

**mDNS 协议要点**（RFC 6762/6763）：
- mDNS = 组播 DNS，默认 UDP 5353，组播组 `224.0.0.251` / `ff02::fb`
- 测绘场景采用 **legacy 单播探测**：向目标 `ip:port` 直接发 mDNS 查询（源端口 ≠ 5353），按 RFC 6762 §6.7 响应方必须单播回源地址与源端口
- 深度信息来源（DNS 记录类型）：
  - `PTR` → 服务实例列表（如 `slw-nas._workstation._tcp.local`）
  - `SRV` → 实例对应 hostname + port（得出 `9/tcp workstation` 这类条目）
  - `TXT` → 服务属性键值对（`path=/`、`accessType=https`、`model=TS-X64`、`fwVer=5.2.9` 等）
  - `A/AAAA` → IPv4/IPv6 地址；`TTL` 直接取自各资源记录头

## 2. 技术选型

| 组件 | 选择 | 理由 |
|------|------|------|
| 语言 | Go | 需求指定；交叉编译方便 |
| CLI 参数 | 标准库 `flag` | 零依赖够用 |
| DNS 报文编解码 | `github.com/miekg/dns` | 成熟稳定，正确处理域名压缩指针（0xC0）与任意字节实例名 |
| 并发模型 | goroutine + worker pool | 大网段高速扫描，并发数可配 |
| 输出 | JSON / YAML / 文本（对齐示例格式） | 机器可读 + 人读 |

**依赖注意**：`miekg/dns` 无 QU 位字段，设置 QU 需手动 `Qclass | 0x8000`（实现时封装在 query 模块内）。

## 3. 模块架构

```
mdns-scanner/
├── main.go                 # CLI 入口、参数解析、调度
├── internal/
│   ├── target/target.go    # CIDR 展开、端口范围解析、(ip,port) 任务生成
│   ├── mdns/query.go       # mDNS 查询报文构造（QU 位、多服务类型 Question 合包）
│   ├── mdns/parse.go       # 响应解析（PTR/SRV/TXT/A/AAAA，QDCOUNT=0 的响应结构）
│   ├── probe/engine.go     # 并发探测引擎（worker pool、超时、多包循环收取、重试）
│   ├── banner/aggregate.go # 深度识别聚合：实例 + SRV + TXT + 地址 → 结构化 banner
│   └── output/output.go    # json/yaml/text 格式化输出
├── cmd/mockmdns/main.go    # 模拟 mDNS 服务器（验证数据集用，支持自定义端口）
└── go.mod
```

**工程前置项**：工作区根目录已有 `test.go`（`package main` + `main` 函数），与新增 `main.go` 同包冲突。处理方案：实现 M1 时将其改造为 `cmd/mockmdns/main.go` 的初始代码或直接删除。

## 4. 关键实现细节

### 4.1 探测策略
- 每个 `(ip, port)` 一个任务：UDP dial → 发查询 → 读超时（默认 2s，`-t` 可配）内**循环收包**（mDNS 响应可能分多个 UDP 包到达，含 goodbye 包），超时或收到合法响应包后结束
- 单个查询包携带多个 Question：`_services._dns-sd._udp.local` PTR（服务枚举）+ 内置服务类型清单（`_http._tcp`、`_smb._tcp`、`_workstation._tcp`、`_afpovertcp._tcp`、`_device-info._tcp`、`_qdiscover._tcp`、`_ssh._tcp`、`_ipp._tcp`、`_googlecast._tcp` 等，字典文件可扩展 `-w`）
- 兜底策略（按序启用）：
  1. **分类型轮询**：部分实现对单包多 Question 只应答首个 Question，可配置 `-split` 逐类型分开发包
  2. **源端口 5353 重试**：个别实现只理会源端口 5353 的查询；多 worker 并发绑定 5353 需 `SO_REUSEADDR`（Windows）/ `SO_REUSEPORT`（Linux），封装为平台差异函数
  3. **组播旁听模式**（可选增强 `-mcast`）：对本机所在二层网络发组播查询旁听应答，覆盖只应答组播的设备

### 4.2 响应解析（与常规 DNS 的差异）
- mDNS 响应 **QDCOUNT=0**（无 Question 段），不能按"应答匹配问题"的常规 DNS 流程解析，必须按每条资源记录自身的 name 域归组
- 实例段允许任意字节：`slw-nas [24:5e:be:69:a3:13]` 含空格与 MAC，解析时保留原始实例名，不得按主机名规则截断或清洗
- TXT 记录：key=value 拆分（value 可含 `=`，仅切第一个）；含二进制 value 的条目按 `<length-byte>` 格式容错

### 4.3 Banner 深度聚合逻辑
```
PTR 应答 ──→ 实例名集合（含服务类型 _workstation._tcp.local 等）
实例名 + SRV ──→ hostname + port ──→ 生成 "9/tcp workstation" 条目
实例名 + TXT ──→ 属性键值对（path=、accessType=、accessPort=、model=、displayModel=、fwVer=、fwBuildNum=...）
A/AAAA（Answer + Additional 段）──→ IPv4/IPv6 字段
各资源记录 TTL ──→ TTL 字段
SRV 缺失容错 ──→ 无端口的条目（如示例 "device-info:"，不强行造端口）
最终结构对齐示例：services{...} + answers{PTR:[...]}
```

### 4.4 并发引擎
- worker pool（默认 800 并发，`-c` 可调），限速 `-rate`（pps，0 为不限）
- 信号量控速，Context 优雅退出（Ctrl+C 时先 flush 已有结果）

### 4.5 日志与错误处理
- `-v` 分级日志（默认仅输出结果；`-v` 输出存活明细；`-vv` 输出调试含原始报文 hex）
- 网络不可达/超时分类统计，扫描结束输出汇总（存活数/超时数/错误数）

## 5. 输出设计（对齐示例深度）

```yaml
ip: 192.168.1.100
port: 5353
host: slw-nas.local
banner:
  services:
    9/tcp workstation:
      Name: "slw-nas [24:5e:be:69:a3:13]"
      IPv4: x.x.x.x
      IPv6: fe80::265e:beff:fe69:a313
      Hostname: slw-nas.local
      TTL: 10
    5000/tcp http:
      ...
      path: /
    5000/tcp qdiscover:
      ...
      accessType: https
      accessPort: 86
      model: TS-X64
      displayModel: TS-464C
      fwVer: 5.2.9
      fwBuildNum: "20260214"
    device-info:
      ...
      model: Xserve
  answers:
    PTR:
      - _workstation._tcp.local
      - _http._tcp.local
      - _smb._tcp.local
      - _qdiscover._tcp.local
      - _device-info._tcp.local
      - _afpovertcp._tcp.local
```

- `-f json|yaml|text` 三格式；`-o file` 落盘（默认 stdout）
- TXT value 中纯数字（如 `fwBuildNum=20260214`）在 YAML 输出时加引号防类型漂移

## 6. 验证方案（测试数据集）

1. **模拟服务器** `cmd/mockmdns`：模拟 QNAP NAS（`slw-nas`）完整 mDNS 行为——收到查询后返回示例全部记录：
   - 6 种服务 PTR（workstation/http/smb/qdiscover/device-info/afpovertcp）+ `_services._dns-sd._udp.local` 枚举 PTR
   - 对应 SRV（端口 9/5000/445/5000/548；device-info 无 SRV）、TXT（http 的 `path=/`、qdiscover 的全套固件/型号属性、device-info 的 `model=Xserve`）
   - A/AAAA（IPv4 + `fe80::265e:beff:fe69:a313`）、TTL=10
   - 支持自定义监听端口（`-listen 127.0.0.1:5354`），避免与 Windows 系统占用 5353 冲突
2. **端到端验证**：启动模拟器 → `mdns-scanner -i 127.0.0.1 -p 5354` → 断言输出覆盖示例所有字段（Name 含 MAC/IPv4/IPv6/Hostname/TTL/TXT 全部 key）
3. **单测覆盖**：CIDR 展开、端口范围解析、TXT 解析（含 `=` 的 value、空 TXT）、任意字节实例名解析、报文 Pack/Unpack round-trip、QDCOUNT=0 响应解析
4. **Windows 环境注意**（当前开发机）：Windows 防火墙可能拦入站 UDP，验证失败时先排查防火墙放行；`netsh advfirewall` 命令写入 README 排障章节

## 7. 开发里程碑

| 阶段 | 内容 | 交付物 |
|------|------|--------|
| M1 | CLI 骨架 + target 模块（CIDR/端口展开）+ 处理 test.go 冲突 | 可编译运行的参数解析 |
| M2 | mDNS 查询构造 + 响应解析（含 QDCOUNT=0、任意字节实例名）+ 单目标探测跑通 | 单 IP 探测出原始记录 |
| M3 | 并发引擎（多包循环收、超时、限速）+ banner 深度聚合 | 网段扫描出结构化 banner |
| M4 | 输出模块（json/yaml/text 三格式） | 输出对齐示例 |
| M5 | 模拟服务器 + 端到端验证 + 单测 | 验收：banner 深度 ≥ 示例 |
| M6 | 兜底优化：分类型轮询、源端口 5353 重试、TC 截断处理、组播旁听（可选） | 健壮性提升 |

## 8. 风险与预案

| 风险 | 影响 | 预案 |
|------|------|------|
| 设备只应答组播查询 | 单播探测漏报 | M6 组播旁听模式 |
| 单包多 Question 只答首个 | 服务枚举不全 | `-split` 分类型轮询 |
| 源端口≠5353 被忽略 | 个别设备无响应 | 源端口 5353 + REUSEADDR/REUSEPORT 重试 |
| 本机/目标防火墙拦 UDP | 探测失败 | 文档排障说明 + 错误分类统计 |
| 大网段扫描打挂网络 | 网络抖动 | `-c` 并发与 `-rate` 限速双保险 |

---

## 修订记录（v1 → v2）

| # | 问题 | 修正 |
|---|------|------|
| 1 | 遗漏工作区 `test.go`（package main）与 `main.go` 同包编译冲突 | M1 明确改造/删除该文件 |
| 2 | QU 位描述不准确：QU 仅影响组播应答行为，legacy 单播查询（源端口≠5353）本身已被 RFC 6762 §6.7 要求单播回源 | 修正协议描述；补充 `miekg/dns` 需手动 `Qclass\|0x8000` 设置 QU |
| 3 | 未说明 mDNS 响应 QDCOUNT=0（无 Question 段） | 解析模块改为按资源记录 name 域归组，不能走常规 DNS 应答匹配流程 |
| 4 | 未处理多包响应（mDNS 应答可分多个 UDP 包到达，含 goodbye 包） | 引擎改为超时窗口内循环收包 |
| 5 | 未处理实例名任意字节（`slw-nas [24:5e:be:69:a3:13]` 含空格/MAC） | 解析保留原始实例名，单测覆盖 |
| 6 | 未考虑 SRV 缺失场景（示例 `device-info` 无端口前缀） | 聚合逻辑容错，无端口的条目不造端口 |
| 7 | 源端口 5353 重试的并发绑定冲突（Windows/Linux socket 选项差异） | 封装平台差异的 REUSEADDR/REUSEPORT |
| 8 | 缺失：日志分级、限速参数、TXT 二进制容错、Windows 防火墙排障、YAML 数字串加引号 | 分别补入 4.5 / 4.4 / 4.2 / 6 / 5 节 |
