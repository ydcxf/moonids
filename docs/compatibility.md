# 规则与输入约定

MoonIDS 用 [Suricata 7.0.15 规则手册](https://docs.suricata.io/en/suricata-7.0.15/rules/index.html) 校对语义。这个页面列出能运行的组合和容易影响结果的差别。遇到新规则，先用 `check` 查看该文件的具体诊断。

## 规则如何生效

1. [rules](../rules/) 把规则头和选项读成语法树，保留行列位置。支持空行、注释、反斜杠续行、引号、转义和内嵌十六进制。IP 和端口变量分开解析，配置示例见 [vars.json](../examples/vars.json)。
2. [lint](../lint/) 检查重复 SID、变量、选项及其组合。默认有错误或未支持特性就不创建引擎。`--skip-unsupported` 只允许跳过整条含未支持特性的规则。重复 SID、语法错误和可识别规则的参数错误仍会阻止加载。
3. [matcher](../matcher/) 把条件按缓冲区分组。每条规则至多选一个肯定的 `content` 作预筛选，优先选显式 `fast_pattern`，否则选较长的字面量。[prefilter](../prefilter/) 对每个缓冲区分别建立字节级 Aho–Corasick 索引。没有可用字面量会产生警告，规则仍参与匹配。
4. 先判 `pass`，命中后当前报文不输出告警。其余候选按规则文件顺序检查，每条规则每个事件最多输出一次。`alert`、`drop`、`reject` 写入离线结果，动作保存在 `moonids.rule_action`。代码不会丢包、发复位包或改变网络。

## 规则头、选项与字节算子

| 类别 | 已实现的语法与约定 |
| --- | --- |
| 协议和方向 | `ip`、`tcp`、`tcp-pkt`、`udp`、`icmp`、`icmpv6`、`http`、`dns`、`tls`，支持 `->` 和 `<>` |
| 地址与端口 | IPv4 / IPv6、CIDR、`any`、端口区间、列表、排除项、`$VAR`。地址和端口按同一方向成对检查 |
| 元数据 | `sid`、`gid`、`rev`、`msg`、`priority`、`classtype`、`target:src_ip` / `target:dest_ip`。`metadata` 和 `reference` 作为附加说明。优先级默认 3 |
| 内容 | `content`、`content:!`、`\|00 FF\|`、ASCII `nocase`、`rawbytes`、`offset` / `depth`、`distance` / `within`、`startswith` / `endswith`。`fast_pattern` 可以省略参数，也接受 `only` 和 `offset,length`，最终仍校验完整内容 |
| 长度与包头 | `bsize` 取当前缓冲区长度，`dsize` 取负载长度，`urilen` 默认用原始 URI，可写 `raw` 或 `norm`。还有 `ttl`、`flags` / `tcp.flags`、`itype`、`icode`、`icmp_id`、`icmp_seq`。缺字段时不会把它当成 0 |
| 数值读取 | `byte_test`、`byte_jump`、`byte_extract`、`byte_math`、`isdataat`。二进制最多 8 字节，默认无符号大端，支持 `little` / `big`、`signed` / `unsigned`、`string` 与 `dec` / `hex` / `oct`、`relative` 和 `bitmask`。参数组合按算子分别检查 |
| 游标与计算 | `byte_jump` 支持 `multiplier`、`align`、`from_beginning`、`from_end`、`post_offset`。`byte_extract` 保存变量并推进游标。`byte_math` 支持 `+ - * / << >>`，保留原游标。读越界、除零或数值溢出会使这条匹配路径失败 |

`offset` 从缓冲区开头算，`distance` 从上一个匹配的结束位置算。前面的字面量出现多次时，后续条件失败会尝试下一处。切换缓冲区会重置游标。同一事件的连续 `http.*` 视图可共享前面成功提取的数值。规则之间和报文之间不会共享这些局部变量。

## 缓冲区

点号写法通常放在匹配条件前，例如 `http.uri; content:"/books";`。切换后一直生效，`pkt_data` 回到报文负载。缺失的缓冲区不能满足否定匹配。多份 DNS 问题或证书按实例检查，同一组条件必须在同一个实例上成立。

| 数据 | 可选缓冲区 |
| --- | --- |
| HTTP 请求 | `http.method`、`http.uri`、`http.uri.raw`、`http.host`、`http.host.raw`、`http.user_agent`、`http.request_line`、`http.request_body`、`http.referer`、`http.accept`、`http.accept_lang`、`http.accept_enc` |
| HTTP 响应 | `http.stat_code`、`http.stat_msg`、`http.response_line`、`http.response_body`、`http.location`、`http.server`、`file.data` |
| HTTP 通用 | `http.start`、`http.protocol`、`http.header`、`http.header.raw`、`http.header_names`、`http.cookie`、`http.content_type`、`http.content_len`、`http.connection` |
| DNS | `dns.query`，支持 UDP 和带二字节长度前缀的 TCP 查询。内置识别要求源端口或目标端口为 53 |
| TLS 握手 | `tls.sni`、`ja3.string`、`ja3.hash`、`ja3s.string`、`ja3s.hash`、`ja4.hash`。JA4 对应 TCP ClientHello |
| TLS 1.2 证书 | `tls.certs` 按线上顺序提供各份证书，`tls.cert_serial`、`tls.cert_subject`、`tls.cert_issuer`、`tls.cert_fingerprint` 来自叶证书。只提取常见 DER 字段，不执行证书校验，也不能读取加密的 TLS 1.3 证书 |
| 转换 | `dotprefix`、`to_lowercase`、`to_uppercase`、`strip_whitespace`、`compress_whitespace`、`header_lowercase`、`url_decode`、`to_md5`、`to_sha1`、`to_sha256`。一次选择最多串联 16 次转换，哈希转换产生原始字节 |

`http.uri` 会处理百分号转义和路径中的点段。`http.header` 单独分出 Cookie，`http.header.raw` 保留原始头部。内置 HTTP/1.x 解码器处理完整头部、Content-Length 和分块编码。`file.data` 在此处取单个未压缩 HTTP 响应体，不提取文件，不解压缩，也不拼接跨包数据。

有一处行为容易误判。`Host: BOOKS.test:80` 得到的 `http.host` 是 `BOOKS.test`。移除端口后大小写仍保留。请求行给出绝对 URI 时，使用其中的主机名并转为小写。两种情况都有[独立回放测试](../tools/differential.py)。

### 旧名称有两种行为

- `content:"/books"; http_uri;` 只改变上一项字面量的匹配位置。同类修饰符还有 `http_raw_uri`、`http_method`、`http_header`、`http_raw_header`、`http_host`、`http_raw_host`、`http_user_agent`、`http_cookie`、`http_client_body`、`http_server_body`、`http_stat_code`、`http_stat_msg`。
- `http_header_names; content:"Host";` 选择后面的匹配位置。`http_start`、`http_protocol`、`http_request_line`、`http_response_line`、`http_content_type`、`http_content_len`、`http_accept`、`http_accept_lang`、`http_accept_enc`、`http_connection`、`http_referer`、`dns_query`、`file_data`、`tls_sni` 等也属于这一类。完整映射见 [buffer.mbt](../matcher/buffer.mbt)。

## 正则、流状态和资源上限

[rx](../rx/) 以 MoonBit 实现，按字节返回匹配位置。规则层支持否定、`i s m x A E G O R B` 和 HTTP 选择标志 `U I H D M C P Q V W S Y`。表达式层覆盖前后向环视、捕获与反向引用、分组递归与条件、原子组、占有量词、回溯控制、POSIX 字符类、Unicode 属性和 UTF-8 字素簇。

[正则复核表](pcre2.md) 给出具体语法、用例与限制。单个表达式最多 16,384 字节、256 个捕获组，可变长度后顾单个分支最多 255 个匹配单位。`R` 从当前游标开始。`O` 可覆盖 `regex_limit`，仍受整条规则的预算约束。

`flow` 支持 `to_server` / `from_client`、`to_client` / `from_server`、`established`、`not_established`、`stateless`、`no_stream` 和 `no_frag`。完整 TCP 握手或调用方显式传入的状态可以确认连接已建立，中途开始的 TCP 记录可能缺少该信息。UDP 按双向往来判断。`flowbits` 提供 `set`、`unset`、`toggle`、`isset`、`isnotset` 和 `noalert`。只在所有条件通过后提交变更，所以静默规则可以为后续包设置状态。

`threshold` 支持 `limit`、`threshold` 和 `both`，另有 `detection_filter`。按 `by_src`、`by_dst`、`by_both` 或 `by_rule` 统计。窗口取报文时间的整秒，包含截止秒。时间倒退会重开该计数窗口，限频不撤销已提交的流标志。

- 同一份回放按顺序复用一个 `Engine`。独立样本之间调用 `clear_flows()` 清空连接和限频状态。连接表、限频表各自默认最多 65,536 项，满时先淘汰最早加入的项。
- 默认每条候选规则每个事件预算 350,000 步，正则递归深度上限 64。可通过 `matcher.Engine::from_rules` 设置 `flow_limit`、`match_limit` 和 `depth_limit`。计数方式取决于本实现，不能直接换算成 PCRE2 步数。
- 调用 `inspect_event` 后用 `limited_sids()` 检查本次被中止的规则。CLI 的 `run` 遇到超限会返回失败，避免把不完整的回放当作无告警。`explain` 会消费这个事件并更新状态，同一引擎不要对同一条事件再调用一次 `inspect_event`。

## 接入上游工具

把报文交给 `Packet::decode` 得到 `Event`，可补充 `to_server`、`established`、包头元数据或解码后的 `buffers` 和 `alternatives`。若有自己的解析器，例如将 `event.buffers["app.title"]` 设置为字节串，可在规则中写 `moonids.buffer:app.title;`。此语法是 MoonIDS 扩展。

`load(..., lookups=...)` 接受 `Lookups::empty()` 创建的具名查询表。`dataset:isset,titles` 与 `dataset:isnotset,titles` 回调返回 `Bool?`，`datarep:rank,>,40` 回调返回 `Int32?`。它们读取整个选中缓冲区，可加 `type string`。只有 `Some(false)` 能证明不在集合内，`None` 表示未知。未注册的表会产生未支持诊断。CLI 不加载外部数据库，不执行写入、脚本或规则指定的文件操作。可直接查看[可运行测试](../lookup_test.mbt)。

## 当前边界

- 命令行一次读入整个样本，适合离线复现。经典 PCAP 2.4 支持大小端、微秒和纳秒，识别 Ethernet/VLAN、raw IPv4、Linux SLL/SLL2 上的 IPv4 TCP、UDP 和 ICMP。文件结构损坏会报错，无法解码的帧按 `Capture.skipped` 计数。PCAPNG、IPv6 帧和 IP 分片重组暂未实现。已解码的 IPv6 报文可走 JSON 或库接口。
- 不从网卡收包，不在线阻断，不做完整 TCP 流重组、乱序去重、HTTP/2 解码或 TLS 解密。跨段请求要先由上游整理。`tcp-stream`、`stream_size`、`xbits`、`base64_decode`、`base64_data`、SMTP、FTP、SMB 等仍有未实现的语义。
- 多条规则同包命中时，除 `pass` 优先外按文件顺序返回。应用层解析、流调度、预设分类和资源限制与其他引擎可能不同。请用自己的无害正反样例验证准备采用的规则组合。
