# 如何复核结果

当前告警对照由 [GitHub Actions](https://github.com/ydcxf/moonids/actions/workflows/ci.yml) 在每次提交后复测。第 3 节的历史性能数据来自 [e407187](https://github.com/ydcxf/moonids/tree/e407187) 的 [GitHub Actions 运行](https://github.com/ydcxf/moonids/actions/runs/52531283727/job/162525105244)。公开规则覆盖率另用下文标明的本地快照测量。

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
| 在给定变量下成功编译 | 52,561（98.67%） |
| 含未实现的协议、关键字或选项 | 706 |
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
| 正则与旧版 HTTP 修饰符 | 53 条规则、108 个场景 | 54 条告警，逐项一致 |
| 合计 | 816 个场景 | 501 条告警，逐项一致 |

主对照包含 HTTP 请求和响应、DNS、TCP / UDP 二进制数据、TLS 握手、流标志和按源地址计数的限频。存在只置位、无告警的规则。另行测试 Host 是为了固定大小写和绝对 URI 的差异。Ubuntu 24.04 CI 用系统 Suricata 7.0.3 分别对照 Native、Wasm、Wasm-GC 和 JavaScript，并用[校验过的 7.0.15 源码包](../tools/build_suricata.sh) 另行构建参照程序，对照 Native 和 Wasm。Windows 上也用 Suricata 7.0.15 实跑了 Wasm 版。

对照脚本接受 `--target wasm-gc` 和 `--target js`，后者需安装 Node.js。正则的字节区间另用 [PCRE2 直接核对](pcre2.md)，不会把相同告警数当作区间一致的证据。

## 3. 编译与扫描耗时

[基准程序](../cmd/bench/main.mbt) 在同一台 Ubuntu 24.04 x86-64 GitHub runner 上用 release 模式依次运行，CPU 为 AMD EPYC 7763。工具链为 `moonc v1.0.0-rc3+59b6157b9`。所有时间取预热后 5 批的中位数。

```sh
moon run cmd/bench --target native --release
moon run cmd/bench --target wasm --release
moon build --target wasm --release
wc -c _build/wasm/release/build/cmd/main/main.wasm
```

| 后端 | 载入与编译 1,000 条规则 | 扫描吞吐量 | 5 批扫描原始耗时（毫秒） |
| --- | ---: | ---: | --- |
| Native | 13.2 ms | 161,812 包/秒 | 315, 309, 316, 307, 309 |
| Wasm | 33.3 ms | 77,399 包/秒 | 688, 665, 643, 646, 640 |

- 每批加载同一份规则文本 10 次，包含语法解析、规则编译和预筛选索引构建。原始批耗时分别为 `127,125,174,171,132` 和 `367,336,333,318,321` 毫秒。
- 每批扫描 50,000 个 128 字节 HTTP 请求，按 25% 命中率构造。检查每条命中的 SID 和总数 12,500。计时包含报文解码和匹配，排除样本构造、磁盘读写与 JSON 序列化。
- 未压缩的完整命令行 `main.wasm` 为 573,397 字节。这里测的是 1,000 条固定路由规则，不能把结果套用到 ET Open、真实线上流量或其他 CPU。CI 对结果正确性做断言，对执行时间只记录实测值。

## 4. 浏览器本地复现

在仓库根目录准备 MoonBit、Python 3 和 Node.js 24，运行以下命令。

```sh
python3 tools/build_site.py
node tools/test_web.mjs
python3 -m http.server 8437 --bind 127.0.0.1 --directory _build/site
```

打开 [本地调试台](http://127.0.0.1:8437/) 或 [GitHub Pages](https://ydcxf.github.io/moonids/)。依次检查 HTTP 路径、UDP 跳转、中文正则和未命中排查。单次输入是一条规则和一份发往服务端的报文，限制为 4,096 和 8,192 字节。每次运行重新建引擎，多报文的流状态请通过命令行验证。

页面通过独立 Worker 调用 [MoonBit 导出函数](../cmd/web/bridge.mbt)。[自动化检查](../tools/test_web.mjs) 读取编译后的 Wasm，验证正反例、实际缓冲区、UTF-8 字节位置、二进制输入和错误处理。还会用 `^(?>Book(*ACCEPT))Z$` 检查 `Book` 命中 `[0,4)`、`List` 未命中，去掉 `(*ACCEPT)` 后 `Book` 也不命中。

[主线 CI](../.github/workflows/ci.yml) 在 Linux 和 Windows 上为四个后端各创建独立任务。每个任务都对同一组用例运行调试版和发布版测试。主分支上的 8 个组合、常规验证和固定版本对照全部通过后，才会部署本轮生成的网页。

[公开安装验证](../.github/workflows/installed.yml) 在两个系统上各用一个全新环境，不检出仓库。运行 `moon add ydcxf/moonids` 后核对自动解析的版本，再在四个后端上验证 HTTP 示例和原子组内的提前成功。
