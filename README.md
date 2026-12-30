# MoonIDS

[![Linux + Windows](https://github.com/ydcxf/moonids/actions/workflows/ci.yml/badge.svg)](https://github.com/ydcxf/moonids/actions/workflows/ci.yml) [![公开安装验证](https://github.com/ydcxf/moonids/actions/workflows/installed.yml/badge.svg)](https://github.com/ydcxf/moonids/actions/workflows/installed.yml) [![Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

MoonIDS 是用 MoonBit 写的离线 Suricata 规则检查与匹配库。给它一份规则和一组报文，可以查出哪些规则编译失败、哪些 SID 命中了报文，以及匹配的是哪一段字节。命令行读取 JSON 或经典 PCAP，库接口可以直接接收上游解码的报文。

例如请求行中出现 `/%62ooks/42`，规则在 `http.uri` 上看到的是 `/books/42`。想知道是原始内容、规范化结果还是相对偏移出了问题，可以用 `explain` 看每一步。

[打开在线调试台](https://ydcxf.github.io/moonids/) 可直接编辑规则和报文。默认示例的 `content` 命中路径前缀 `[0,7)`，后面的相对正则命中编号 `[7,9)`。把请求里的 `42` 改成 `A7` 再点“运行检测”，即可查看失败步骤。计算在浏览器的 Wasm 工作线程内完成。

## 安装和运行

安装 [MoonBit 工具链](https://www.moonbitlang.com/download)，用 `moon version --all` 确认 `moonc` 至少为 `1.0.0-rc3`。基础演示无需安装 Suricata 或 Python。

### 在已有项目中使用库

在包含 `moon.mod` 的目录运行以下命令，从 [Mooncakes](https://mooncakes.io/docs/ydcxf/moonids) 添加依赖。

```sh
moon add ydcxf/moonids
```

在调用方的 `moon.pkg` 中加入下面的导入项。如果文件中已有 `import` 块，把模块名加到其中即可。

```text
import {
  "ydcxf/moonids",
}
```

接下来就可以调用 `@moonids.load` 了。[独立项目示例](docs/local-module.md) 用一条 HTTP 规则匹配请求路径，运行后输出规则号 `7`。

### 从源码运行命令行示例

```sh
git clone https://github.com/ydcxf/moonids.git
cd moonids
moon version --all
moon update
moon run cmd/main -- check examples/demo.rules --vars examples/vars.json
moon run cmd/main
```

第一条检查输出 `3 parsed, 3 compiled, 0 diagnostics`。无参数演示用 [demo.rules](examples/demo.rules) 检查 [三份合成报文](examples/packets.json)，标准输出是两行 EVE 风格 JSON。HTTP 命中 SID `1000001`，UDP 命中 `1000002`，第三份报文无告警。

## 看一次匹配是怎样发生的

```sh
moon run cmd/main -- run examples/offline.rules examples/offline.json --summary
moon run cmd/main -- explain examples/offline.rules examples/offline.json --sid 2000003
```

[这组规则](examples/offline.rules) 和 [五份报文](examples/offline.json) 演示了三个不同的判断。

| 报文 | 结果 |
| --- | --- |
| 1、2 | GET 请求静默设置 `book.request`。同一连接收到 `200` 且响应体含 `hello` 时才报 `2000002`，随后清除标志 |
| 3、4 | 两个 UDP 样本都以 `MB` 开头。第三个字节分别为 `03` 和 `02`，只有前者通过检查，报 `2000003` |
| 5 | `dns.query` 中的 `books.test` 命中 `2000004` |

下面节选 `explain` 对第 3、4 份报文的输出。第 3 份报文跳过长度字节及三字节数据后，在偏移 6 找到了 `!`。

```text
packet 3 sid 2000003 2026-01-01T00:00:02Z
  [ok] protocol
  [ok] ip
  [ok] port
  [ok] payload #1 content [0,2)
  [ok] payload #2 byte_test cursor=2
  [ok] payload #3 byte_jump cursor=6
  [ok] payload #4 content [6,7)
  [alert] sid 2000003
packet 4 sid 2000003 2026-01-01T00:00:03Z
  [ok] protocol
  [ok] ip
  [ok] port
  [ok] payload #1 content [0,2)
  [fail] payload #2 byte_test cursor=2
```

去掉 `--summary` 得到 JSON Lines。`alert.signature_id` 是 SID，`moonids.matches` 中的 `buffer` 和 `instance` 标明数据来源。区间 `[start,end)` 从 0 开始按字节计算，包含起点、排除终点。`moonids.payload_matches` 只放原始负载区间。规范化 URI 的偏移不能直接用来切原包。

### 自己的规则和报文

```sh
moon run cmd/main -- check --inventory examples/offline.rules
moon run cmd/main -- check --coverage --vars examples/et-vars.json examples/demo.rules examples/offline.rules
moon run cmd/main -- run examples/demo.rules examples/packets.json --vars examples/vars.json --summary
moon run cmd/main -- --help
```

- `check` 严格检查规则。`--inventory` 只统计语法和关键字，`--coverage` 还用指定变量逐文件编译并分类。这两个统计模式在语法错误时返回失败。要把编译错误和未支持规则也作为 CI 失败条件，用普通 `check`。
- `run` 和 `explain` 支持将 JSON 文件换成 `.pcap`。JSON 输入是报文数组，`payload_text` 和 `payload_hex` 二选一。允许补充 `to_server`、`established`、`ttl`、`tcp_flags` 和 ICMP 字段。规则变量格式见 [vars.json](examples/vars.json)。
- 普通 `check`、`run`、`explain` 遇到未支持特性会失败。显式加 `--skip-unsupported` 会报告并跳过整条相关规则。语法错误、重复 SID 和受支持选项的编译错误仍会阻止执行。Native、Wasm 和 Node.js 把诊断写入标准错误。Wasm-GC 的运行时合并两个输出流，因此诊断写为单独的 JSON 记录，读取告警时按 `event_type == "alert"` 筛选。

只想试 PCAP 时，可以用 Python 3 在仓库外的新目录生成无害数据，再回放合并文件。

```sh
python3 tools/differential.py --generate-only --out ../moonids-fixtures
moon run cmd/main -- run ../moonids-fixtures/cases.rules ../moonids-fixtures/all.pcap --summary
```

## 在 MoonBit 里使用

下面的测试会随 `moon test` 一起运行。它同时检查原始 URI、规范化后的 URI 和命中字节区间。

```mbt check
///|
test "在规范化 URI 上报告局部字节区间" {
  let rules = @moonids.load(
    "alert http any any -> any 80 (http.uri; content:\"/books\"; startswith; sid:7;)",
    @moonids.Variables::empty(),
  )
  guard rules.engine is Some(engine) else { fail("rule loading failed") }
  let packet : @moonids.Packet = {
    timestamp: "2026-01-01T00:00:00Z",
    protocol: Tcp,
    src_ip: "192.0.2.10",
    src_port: Some(50001),
    dest_ip: "198.51.100.20",
    dest_port: Some(80),
    payload: b"GET /%62ooks/42 HTTP/1.1\r\nHost: books.test\r\n\r\n",
  }
  let event = packet.decode()
  assert_eq(event.buffer("http.uri.raw"), Some(b"/%62ooks/42"))
  guard engine.inspect_event(event) is [hit] else { fail("expected one alert") }
  assert_eq(hit.alert.sid, 7U)
  assert_eq(hit.buffers, ["http.uri"])
  assert_eq(hit.alert.matches, [{ start: 0, end: 6, }])
  assert_true(engine.limited_sids().is_empty())
}
```

需要流状态时按报文顺序复用 `engine`，换一份独立样本时调用 `clear_flows()`。`inspect(packet)` 直接返回告警，`inspect_event(event)` 还返回动作、缓冲区和实例编号。`read_pcap(bytes)` 返回解码事件和跳过帧数。

## 单独检查正则

在 `moon.pkg` 中导入 `ydcxf/moonids/rx` 后，`@rx.compile` 可以直接处理表达式。需要整个命中的位置时用 `search`，需要捕获组时用 `search_captures`。例如，对 `Book-42` 匹配 `^(?<title>Book)-(?<n>[0-9]+)$`，`hit.named("n")` 返回 `Some((5, 7))`。可选的 `callout` 函数还能在 `(?C7)` 处检查当前分支。详见[可运行示例、升级说明和对照结果](docs/pcre2.md)。

## 已实现的规则与边界

| 层 | 常用关键字和能力 |
| --- | --- |
| 规则头 | `alert`、`pass`、`drop`、`reject`，IP、TCP、UDP、ICMP、HTTP、DNS、TLS，IPv4 / IPv6、CIDR、端口列表、变量、双向匹配 |
| 匹配 | 字节级 Aho–Corasick 预筛选，`content` 与否定、`nocase`、`fast_pattern`、`offset`、`depth`、`distance`、`within`、`startswith`、`endswith`、`pcre` |
| 二进制和字段 | `byte_test`、`byte_jump`、`byte_extract`、`byte_math`、`isdataat`、`bsize`、`dsize`、`urilen`、`ttl`、`flags`、ICMP 字段 |
| 应用数据 | `http.method`、`http.uri`、`http.uri.raw`、`http.header`、`http.user_agent`、`http.request_body`、`http.stat_code`、`http.response_body`、`dns.query`、`tls.sni`、证书与 JA3 / JA3S / JA4 字段、旧版 HTTP 写法、缓冲区转换 |
| 跨包与扩展 | `flow`、`flowbits`、`threshold`、`detection_filter`。库接口支持自定义缓冲区和只读 `dataset` / `datarep` 回调 |

[完整清单与兼容性说明](docs/compatibility.md) 列出了支持的参数、上限和已知差异。内置 PCAP 解码器处理完整 IPv4 数据包，HTTP、DNS 和 TLS 握手需要能在当前输入中解出。项目不抓取网卡数据，不做在线阻断、完整 TCP 重组或 TLS 解密。正则支持前后向环视、反向引用、递归、条件、回溯控制、POSIX 类和 Unicode 匹配，详见 [PCRE2 语法复核表和边界](docs/pcre2.md)。未支持的例子包括 `stream_size`、`xbits`、SMTP 和 SMB。

## 测试与实测数据

```sh
moon check --deny-warn
moon test --deny-warn
moon fmt --check
moon info
moon build --target wasm --release
python3 tools/test_cli.py
python3 tools/test_et_coverage.py
```

[GitHub Actions](.github/workflows/ci.yml) 在 Linux 和 Windows 上分别测试 Native、Wasm、Wasm-GC 和 JavaScript。8 个任务独立检查代码和格式，各跑一遍调试版和发布版测试，再构建 CLI 并核对示例告警。某个组合失败时，其余任务仍会继续。

Linux 还检查公共接口、README 同步、Suricata 和 PCRE2 对照、浏览器模块和性能基准。主分支的 8 个系统与后端组合、常规验证和固定版本对照全部通过后，才会部署网页。基准运行记录见 [e407187 的基准日志](https://github.com/ydcxf/moonids/actions/runs/52531283727/job/162525105244)，命令、样本和批次耗时见[复核指南](docs/verification.md)。

发布后可手动运行[公开安装验证](.github/workflows/installed.yml)。两个系统都从空目录执行 `moon add ydcxf/moonids`，核对自动解析的版本、HTTP 示例输出和 10 组规则正反例。另有 3 项测试直接调用已安装的 `rx` 包，检查捕获组、回调与 UTF-8 起点。

- **规则检查** 本地 ET Open 快照共 52 个文件，53,268 条活跃规则全部解析，52,561 条编译成功（98.67%），706 条含未支持特性，1 条因选项分隔不明确被拒。编译成功不保证与 Suricata 的检测结果相同。
- **告警对照** 主测试用 62 条自制规则回放 696 组场景、5,172 帧，得到 423 条告警。另外 12 组 Host 测试产生 24 条告警，122 组正则测试产生 61 条。合计 830 个场景、508 条告警，场景、SID、次数和顺序与 Suricata 7.0.3 和 7.0.15 一致。
- **正则复核** 四个后端各运行 397 项常规测试。另用 PCRE2 10.45 在每个后端核对 334 个表达式的 6,462 组匹配结果、46 个非法表达式的编译结果及 30 组回调轨迹。测试数据和运行方式见[复核表](docs/pcre2.md)。

| 后端 | 载入并编译 1,000 条规则 | 扫描 128 字节 HTTP 请求 | CLI 体积 |
| --- | ---: | ---: | ---: |
| Native | 13.2 ms | 161,812 包/秒 | 未测 |
| Wasm | 33.3 ms | 77,399 包/秒 | 573,397 字节 |

基准环境为 Ubuntu 24.04、AMD EPYC 7763。每批 50,000 个合成请求，命中率 25%，取预热后 5 批中位数。这是固定路由规则的结果，未计文件读写和 JSON 输出。

## 许可证与参考

MoonIDS 的源代码和自制示例使用 [Apache-2.0](LICENSE)。引擎用 MoonBit 实现，CLI 通过 [moonbitlang/x](https://github.com/moonbitlang/x) 的 `fs` 读文件。Python 用于测试、生成 Unicode 数据表和构建静态演示页。各项来源和许可见[第三方说明](docs/licenses.md)。运行库无需链接 Suricata、libpcap 或 PCRE2。

- 规则语义参考 Suricata 7.0.15 的[规则格式](https://docs.suricata.io/en/suricata-7.0.15/rules/intro.html)、[负载关键字](https://docs.suricata.io/en/suricata-7.0.15/rules/payload-keywords.html)、[HTTP](https://docs.suricata.io/en/suricata-7.0.15/rules/http-keywords.html)、[TLS](https://docs.suricata.io/en/suricata-7.0.15/rules/tls-keywords.html)、[流状态](https://docs.suricata.io/en/suricata-7.0.15/rules/flow-keywords.html)、[阈值](https://docs.suricata.io/en/suricata-7.0.15/rules/thresholding.html)和 [EVE JSON](https://docs.suricata.io/en/suricata-7.0.15/output/eve/eve-json-format.html)。对照时单独调用系统安装的 Suricata。
- 字节正则和握手标识分别参考 [PCRE2 语法](https://www.pcre.org/current/doc/html/pcre2pattern.html)、[JA3 / JA3S](https://github.com/salesforce/ja3) 和 [JA4 技术说明](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md)。
- [ET Open](https://rules.emergingthreats.net/open/suricata-7.0/emerging.rules.tar.gz) 只用于外部规则统计。不同 SID 范围的许可证不同，包含 GPLv2、BSD 和 ET Pro 对应条款，使用时以原包 `rules/LICENSE` 为准。仓库不附带第三方规则文件、真实流量或第三方引擎源码。
