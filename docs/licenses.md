# 代码、数据和外部工具的许可

MoonIDS 库、命令行、网页和自制样例使用 [Apache-2.0](../LICENSE)，可在 [OSI 名录](https://opensource.org/license/apache-2-0) 查阅。规则匹配和协议解码使用 MoonBit 编写。

## 随包提供的数据和依赖

| 来源 | 用途 | 许可与位置 |
| --- | --- | --- |
| [Unicode 16.0.0 UCD](https://www.unicode.org/Public/zipped/16.0.0/UCD.zip) | [生成器](../tools/unicode_tables.py) 将字符属性、大小写折叠、脚本和字素边界数据转换为 [MoonBit 常量](../rx/ucd_generated.mbt) | Unicode License v3。保留 [原始声明](../licenses/Unicode.txt)，独立分发内含数据表的 Wasm 时也应带上这份文件。 |
| [moonbitlang/x](https://github.com/moonbitlang/x) | CLI 使用文件系统包。在 [moon.mod](../moon.mod) 声明依赖 0.5.10，由 Moon 安装。 | [Apache-2.0](https://github.com/moonbitlang/x/blob/main/LICENSE) |
| [MoonBit core](https://github.com/moonbitlang/core) | 工具链提供的标准库 | 见[上游许可](https://github.com/moonbitlang/core/blob/main/LICENSE)。 |

复核 Unicode 表时，将未改动的 16.0.0 压缩包放在仓库上一级。脚本校验输入的 SHA-256，再对生成结果逐字节核对。

```sh
python3 tools/unicode_tables.py ../UCD.zip --check
```

## 公开规范与外部对照

| 参考 | 使用范围 | 上游许可 |
| --- | --- | --- |
| [Suricata 7.0.15](https://docs.suricata.io/en/suricata-7.0.15/rules/index.html) | 规则和 EVE 文档。测试时在独立进程中回放自制 PCAP。 | [GPL v2](https://github.com/OISF/suricata/blob/suricata-7.0.15/COPYING) |
| [PCRE2 10.45](https://github.com/PCRE2Project/pcre2/tree/pcre2-10.45/doc) | 参考模式语法。仅 Python 测试进程载入 libpcre2-8，核对匹配与捕获区间、标记、编译拒绝和显式回调。 | [BSD-3-Clause WITH PCRE2-exception](https://github.com/PCRE2Project/pcre2/blob/pcre2-10.45/LICENCE.md) |
| [JA3 和 JA3S](https://github.com/salesforce/ja3) | 按公开字段顺序构造 TLS 握手标识。 | [BSD-3-Clause](https://github.com/salesforce/ja3/blob/master/LICENSE.txt) |
| [JA4 TLS Client](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md) | 仅计算 TCP ClientHello 的 JA4 指纹。 | [JA4 使用 BSD-3-Clause](https://github.com/FoxIO-LLC/ja4#licensing)。[JA4+](https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE) 有单独条款，本项目不含 JA4+ 实现。 |
| [ET Open](https://rules.emergingthreats.net/open/suricata-7.0/) | 仅用本地快照统计规则解析与编译结果。 | 按下载包内 `rules/LICENSE` 对应的 SID 范围分别查阅条款。 |

仓库和 Mooncakes 包不分发上述外部引擎、规则或真实抓包。[静态站构建脚本](../tools/build_site.py) 只复制指定的应用文件、编译后的 Wasm、项目许可和 Unicode 声明。
