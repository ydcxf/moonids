# 如何复核结果

以下数据对应 [6d96de5](https://github.com/ydcxf/moonids/tree/6d96de5) 和 [同一次 GitHub Actions 运行](https://github.com/ydcxf/moonids/actions/runs/52315180348)。规则覆盖、告警对照和吞吐量分别回答三个问题，使用的输入各不相同。

## 1. 公开规则能读入多少

从 [ET Open 的 Suricata 7.0 发行包](https://rules.emergingthreats.net/open/suricata-7.0/emerging.rules.tar.gz) 取得一份 `emerging.rules.tar.gz`，放在仓库外。这里用 [et-vars.json](../examples/et-vars.json) 绑定演示地址和端口。对每个文件独立检查，跨文件不合并 SID。

```sh
python3 tools/et_coverage.py ../emerging.rules.tar.gz
```

如持有同一份快照，可用校验值锁定输入。上游会更新同名文件，哈希不同时脚本会在读入规则之前退出。

```sh
python3 tools/et_coverage.py ../emerging.rules.tar.gz --sha256 bb51497916055ea6d02ef758ec2d13723f5ff648f280aae1db64209b6cdd94dd
```

[复测脚本](../tools/et_coverage.py) 使用 Python 标准库，仅把压缩包中符合预期的常规规则文件写入临时目录。它按注释和续行独立计算活跃规则数，调用 Wasm 版 `check --coverage`，再核对每个文件的解析数及分类总和。可用 `--target native` 切换后端。

| 2026-12-28 的本地快照 | 数量 |
| --- | ---: |
| `.rules` 文件 | 52 |
| 活跃规则 / 解析成功 | 53,268 / 53,268 |
| 语法解析错误 / 进程崩溃 | 0 / 0 |
| 在给定变量下成功编译 | 52,560（98.67%） |
| 含未实现的协议、关键字或选项 | 707 |
| 其他编译错误 | 1 |

各分类按整条规则计一次。脚本还统计特性出现次数，例如 `stream_size` 213 次、`xbits` 103 次、`base64_decode` 和 `base64_data` 各 57 次。单条规则可能贡献多项，不能直接相加。未覆盖协议包括 SMTP、FTP 和 SMB。

唯一一项编译错误是 `threshold` 的跟踪字段和后面的 `reference` 之间缺少分号。用自制等价输入复核时，Suricata 7.0.15 可以加载这一写法，MoonIDS 要求两个选项明确分隔，报告 `expected threshold key and value`。没有修改原始规则文件去消除错误。

这次测试只对外部规则做静态解析和编译，不执行规则、不下载流量。编译覆盖率无法推导实际检测率。GitHub Actions 使用[自制压缩包](../tools/test_et_coverage.py) 检查同一统计流程，避免上游规则更新改变 CI 预期。

## 2. 同一份 PCAP 会产生哪些告警

[对照脚本](../tools/differential.py) 用文档地址和 `.test` 域名构造报文，生成标准 PCAP 和独立预期清单。无需联网或抓包权限。仅生成数据可运行下列两条命令，输出目录必须是新目录。

```sh
python3 tools/differential.py --generate-only --out ../moonids-fixtures
moon run cmd/main -- run ../moonids-fixtures/cases.rules ../moonids-fixtures/all.pcap --summary
```

`all.pcap` 保留跨包顺序，`expected.json` 保存按顺序排列的 `[客户端端口, SID]`。还会输出每个场景的单独文件，便于定位。限频场景共用统计窗口，应回放合并文件来复核计数。

已有 Suricata 7 和可用的 `suricata.yaml` 时，在仓库根目录执行完整对照。默认配置路径为 `/etc/suricata/suricata.yaml`，可通过 `--suricata` 和 `--config` 指定本机路径。加 `--out` 可保留两边的 JSON Lines 和样本供排查。

```sh
python3 tools/differential.py --target wasm
python3 tools/differential.py --target native
```

脚本调用 `suricata -r` 和 MoonIDS 的 `run`，按客户端端口识别场景，逐项核对 SID 序列。两边必须同时符合独立预期。任何一边多报、漏报、重复或顺序改变都会使对照失败。只有规则命中的行为纳入比较，时间戳格式、引擎自有元数据和字节区间另行测试。

| 组别 | 输入 | 实测 |
| --- | --- | --- |
| 主对照 | 696 个场景、62 条规则、5,172 帧 | 423 条告警，61 个不同 SID，逐项一致 |
| Host 与显式端口 | 12 个 HTTP 请求及对应响应 | 24 条告警，逐项一致 |

主对照包含 HTTP 请求和响应、DNS、TCP / UDP 二进制数据、TLS 握手、流标志和按源地址计数的限频。存在只置位、无告警的规则。另行测试 Host 是为了固定大小写和绝对 URI 的差异。Windows 本地用 Suricata 7.0.15 对照 Wasm，Ubuntu 24.04 CI 用发行版 Suricata 7.0.3 分别对照 Native 和 Wasm。

## 3. 编译与扫描耗时

[基准程序](../cmd/bench/main.mbt) 在同一台 Ubuntu 24.04 x86-64 GitHub runner 上用 release 模式依次运行，CPU 为 AMD EPYC 9V74。工具链为 `moonc v1.0.0-rc3+59b6157b9`。所有时间取预热后 5 批的中位数。

```sh
moon run cmd/bench --target native --release
moon run cmd/bench --target wasm --release
moon build --target wasm --release
wc -c _build/wasm/release/build/cmd/main/main.wasm
```

| 后端 | 载入与编译 1,000 条规则 | 扫描吞吐量 | 5 批扫描原始耗时（毫秒） |
| --- | ---: | ---: | --- |
| Native | 8.9 ms | 230,414 包/秒 | 217, 216, 217, 218, 218 |
| Wasm | 24.2 ms | 106,157 包/秒 | 492, 469, 472, 471, 468 |

- 每批加载同一份规则文本 10 次，包含语法解析、规则编译和预筛选索引构建。原始批耗时分别为 `89,90,89,88,88` 和 `271,242,243,241,238` 毫秒。
- 每批扫描 50,000 个 128 字节 HTTP 请求，按 25% 命中率构造。检查每条命中的 SID 和总数 12,500。计时包含报文解码和匹配，排除样本构造、磁盘读写与 JSON 序列化。
- 未压缩的完整命令行 `main.wasm` 为 329,990 字节。这里测的是 1,000 条固定路由规则，不能把结果套用到 ET Open、真实线上流量或其他 CPU。CI 对结果正确性做断言，对执行时间只记录实测值。
