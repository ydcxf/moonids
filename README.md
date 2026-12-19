# MoonIDS

MoonIDS 是用 MoonBit 编写的离线 Suricata 7.0 规则检测引擎库。当前初验版已跑通基础规则解析、字节级预筛选、内容匹配与 EVE 风格 JSON Lines 告警，目标是完整兼容 Suricata 7.0.15 离线规则语义。

## 快速运行

安装 [MoonBit 工具链](https://www.moonbitlang.com/download) 后，在仓库根目录运行：

```sh
moon update
moon test --deny-warn
moon run cmd/main
moon run cmd/main -- check examples/demo.rules --vars examples/vars.json
moon run cmd/main -- run examples/demo.rules examples/packets.json --vars examples/vars.json --summary
```

演示会检查三条规则。三份合成报文中，HTTP 和 UDP 各产生一条告警，第三份 HTTP 报文不匹配。摘要中的区间按字节计数，从 0 开始，包含起点、排除终点。

```text
sid 1000001 rev 1 TCP 192.0.2.10 -> 198.51.100.20 Demo report request [0,13) {47 45 54 20 2f 72 65 70 6f 72 74 73 20} [53,57) {44 45 4d 4f}
sid 1000002 rev 1 UDP 192.0.2.10 -> 198.51.100.20 Demo binary marker [0,6) {00 ff 64 65 6d 6f}
```

省略 `--summary` 时，每条告警为一行 JSON。标准告警字段包括 `event_type`、`proto` 和 `alert.signature_id`，MoonIDS 将命中区间放进 `moonids.payload_matches`。报文文件是已解码报文组成的 JSON 数组，见 [examples/packets.json](examples/packets.json)。每条报文使用 `payload_text` 或 `payload_hex` 提供负载。变量文件见 [examples/vars.json](examples/vars.json)，`ips` 和 `ports` 使用独立的变量命名空间。

`check` 和 `run` 默认会因不支持的规则退出。显式传入 `--skip-unsupported` 会报告并整条跳过这些规则，语法错误、重复 SID 和已支持规则的编译错误仍会返回失败。可使用 `check --inventory` 单独统计语法与关键字，用于检查公开规则文件里的词汇覆盖，无需先配置规则变量。

```sh
moon run cmd/main -- check --inventory /path/to/sample.rules
```

## 库用法

```mbt check
///|
test "编译规则并检查合成报文" {
  let rules = @moonids.load(
    "alert tcp any any -> any 80 (msg:\"Demo\"; content:\"hello\"; nocase; sid:1; rev:1;)",
    @moonids.Variables::empty(),
  )
  guard rules.engine is Some(engine) else { fail("invalid rules") }
  let packet : @moonids.Packet = {
    timestamp: "2026-01-01T00:00:00.000000+0000",
    protocol: Tcp,
    src_ip: "192.0.2.10",
    src_port: Some(53001),
    dest_ip: "198.51.100.20",
    dest_port: Some(80),
    payload: b"HELLO",
  }
  let alerts = engine.inspect(packet)
  assert_eq(alerts[0].sid, 1)
  assert_eq(alerts[0].matches, [{ start: 0, end: 5, }])
}
```

## 初验支持范围

| 层 | 支持范围 |
| --- | --- |
| 规则头 | `alert`，`ip` / `tcp` / `udp` / `icmp` / `icmpv6`，`->` 和 `<>`，IPv4 与 IPv6 地址和 CIDR，端口范围、列表、排除项和 `$VAR` |
| 规则选项 | 正向 `content`，内嵌十六进制，ASCII `nocase`，`offset` / `depth`、`distance` / `within`，无参数 `fast_pattern` |
| 规则元数据 | `sid` / `gid` / `rev` / `msg` / `classtype` / `priority`；`metadata` 和 `reference` 可解析，作为附加说明 |
| 扫描与告警 | Aho-Corasick 按原始字节为候选规则预筛选，之后检查规则头和所有内容条件。无内容规则按规则头单独匹配。一次命中输出一条告警 |

当前初验输入为单个已解码报文及其负载。

## 终验目标与后续计划（Suricata 7.0.15 离线规则语义）

MoonIDS 以 **Suricata 7.0.15** 规则文档为语义基准，以完整兼容 Suricata 7.0.15 离线规则语义为目标。终验阶段将在 CI 中接入 Ubuntu 24.04 官方 `suricata` 7.0 套件，构造不少于 250 组合成测试场景与 `suricata -r` 离线回放结果逐条对照，以语义完全一致为目标并记录所有边界情况：

- **规则头与内容**：`alert`/`pass`/`drop`/`reject` 动作（含 `pass` 优先）、`http`/`dns`/`tls` 协议头、否定 `!content`、带 `offset,length` 与 `only` 的 `fast_pattern`、`startswith`/`endswith`/`bsize`/`dsize`/`rawbytes`，以及 `ttl`/`flags`/`itype`/`icode`/`icmp_id`/`icmp_seq`/`urilen`。
- **应用层缓冲区与扩展接口**：HTTP（`http.method`/`http.uri`/`http.uri.raw`/`http.host`/`http.host.raw`/`http.header`/`http.header_names`/`http.user_agent`/`http.cookie`/`http.request_body`/`http.stat_code`/`http.stat_msg`/`http.response_body`/`http.content_type`/`http.protocol` 及旧版 `http_*` 修饰符映射）、DNS（`dns.query`）和 TLS（`tls.sni`/`tls.cert_subject`/`tls.cert_issuer`/`tls.cert_fingerprint` 及 JA3/JA4）；引擎侧同时预留通用自定义缓冲区和 `dataset`/`datarep` 查询回调。
- **字节算子**：完整实现 `byte_test`、`byte_jump`、`byte_extract`、`byte_math` 和 `isdataat`（大端/小端、有符号/无符号、`relative`、位掩码、`string` 解析与偏移参数）。
- **完整 PCRE2 语义**：支持 `pcre:"[!]/pattern/flags"`、常规正则语法、Suricata 标志位 `i`/`s`/`m`/`x`/`R`/`B` 与全部旧版 HTTP 缓冲区标志（`U`/`I`/`H`/`D`/`M`/`C`/`P`/`V`/`W`/`S`/`Y`），同时实现 Suricata 有效规则使用的 PCRE2 扩展语法（前后向环视断言 `(?=...)`/`(?!...)`/`(?<=...)`/`(?<!...)`、反向引用 `\1` 及命名引用、原子组/占有量词、递归 `(?R)` 与条件子模式）。防回溯放大采用与 Suricata 一致的步数和递归深度上限（`match-limit` / `match-limit-recursion`），超限时安全中止。
- **流状态**：支持离线多报文流上下文中的 `flow`（方向与连接状态标志）及 `flowbits`（`set`/`unset`/`toggle`/`isset`/`isnotset`/`noalert`）。
- **架构分层与后续待完善项**：网卡抓包驱动、在线阻断、完整 TCP 流重组和实时 TLS 解密由上游抓包或解码工具负责，不内置于离线规则库中。SMB/SSH/FTP 等其他协议的内置命令行解包器，以及 GeoIP、文件提取、`lua` 等依赖外部数据库或脚本运行时的关键字不是永久排除：规则解析器与 AST 照常读入，引擎保留通用缓冲区和数据提供接口，在终验完成上述核心能力后的后续版本中继续补齐。

EVE 输出使用规则给定的 `classtype`，优先级缺省为 3。

## 验证与规范

CI 运行严格检查、测试、格式检查、生成的包接口核对、Wasm 构建和 CLI 演示。测试覆盖二进制负载、IPv6、相对窗口、错误定位和 50 条规则中精确匹配一条模拟 HTTP 请求的场景。

规范参考 [Suricata 7 规则格式](https://docs.suricata.io/en/suricata-7.0.15/rules/intro.html)、[负载关键字](https://docs.suricata.io/en/suricata-7.0.15/rules/payload-keywords.html) 和 [EVE 告警格式](https://docs.suricata.io/en/suricata-7.0.15/output/eve/eve-json-format.html)。公开 [ET Open](https://rules.emergingthreats.net/open/suricata-7.0/rules/) 文件用于本地语法与关键字抽检。仓库中的规则与报文示例均为自制合成数据。

源代码采用 [Apache-2.0](LICENSE) 许可证。
