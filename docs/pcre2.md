# 正则匹配复核表

MoonIDS 的 `pcre` 包含两层语义。规则层决定分隔符、否定、缓冲区和相对起点。表达式层在选定的字节序列上运行，返回整个匹配的半开区间。复核时分开检查这两层，可以区分缓冲区选错和表达式匹配偏差。

## 读取捕获组与显式回调

先在一个 MoonBit 模块中运行 `moon add ydcxf/moonids`。在需要调用正则的包的 `moon.pkg` 中添加导入。

```moonbit
import {
  "ydcxf/moonids/rx",
} for "wbtest"
```

把以下内容保存为同一个包的 `capture_wbtest.mbt`，执行 `moon test` 即可复现。示例在读完书名之后调用一次宿主函数。此时书名已经确定，完整匹配还要继续读取编号。

```moonbit
///|
test "book number and title" {
  let p = @rx.compile("^(?<title>Book)(?C7)-(?<n>[0-9]+)(*MARK:ok)$")
  let seen = []
  let result = p.search_captures(b"Book-42", callout=fn(c) {
    seen.push((c.number, c.current_position))
    0
  })
  guard result is Some(hit) else { fail("expected a match") }
  assert_eq(seen, [(7, 4)])
  assert_eq(hit.get(0), Some((0, 7)))
  assert_eq(hit.get(1), Some((0, 4)))
  assert_eq(hit.named("n"), Some((5, 7)))
  assert_eq(hit.mark(), Some("ok"))
}
```

`get(0)` 是完整匹配，后续编号对应捕获组。未参与的分组返回 `None`，空捕获返回两个相等的端点。重名组按编号取第一个参与匹配的组。`to_array()` 返回独立副本并保留末尾未参与的组。

`(?C7)` 提供编号，`(?C'check')` 提供文字。回调可读取本次尝试的起点 `start_match`、报文内的 `current_position`、表达式中的 `pattern_position` 和已完成的捕获组 `captures`。位置均为以零开始的字节偏移。回溯时可能再次访问同一位置。

| 回调返回值 | 当前匹配如何继续 |
| --- | --- |
| 0 | 继续执行当前分支 |
| 正数 | 当前分支失败，允许尝试其他分支 |
| 负数 | 终止整次搜索，抛出带原始返回值的 `@rx.CalloutAborted` |

回调仅在调用方显式传入函数时执行。规则文件、CLI 和在线演示都不会自动注册外部函数。普通匹配通过 `search` 保持原有返回类型。参见 [PCRE2 的回调说明](https://www.pcre.org/current/doc/html/pcre2callout.html)。

### 从 0.2.2 升级

- 如果代码逐项捕获 `RegexError`，请处理新增的 `CalloutAborted(Int32)`。未注册回调的调用不会触发这个错误。
- 传给 `from` 的起点在输入范围之外或在 `(*UTF)` 模式下落在续字节上时会报 `Syntax`。要枚举可重叠的命中，可从上次命中的起点调用 `p.next_start(data, at)`，到末尾时返回 `None`。
- `\k<1>`、`(?&1)` 等误用命名语法的写法会被拒绝。按编号引用可写 `\g{1}`，按编号调用可写 `(?1)`。

## 规则层

[60 条自制规则](../tools/regex_cases.py) 各有应命中和不应命中的样本，条件分组有两对样本，共 122 个场景、61 条预期告警。脚本按顺序比较 MoonIDS、Suricata 和预期清单，任意两者不同都会失败。

| 检查项 | 示例与预期 |
| --- | --- |
| 分隔符和否定 | `pcre:!"/^Book7$/";` 接受 `List7`，排除 `Book7`。也接受引号内的前置 `!`。 |
| `i s m x A E G O` | 分别检查忽略大小写、点跨行、行锚点、扩展空白、起点锚定、严格末尾、反转贪婪和单次预算。 |
| `R B` | 在 `Book:7` 上先命中 `Book:`，再用 `/^[0-9]+$/R` 读取剩余部分。`B` 用原始负载样例验证。 |
| HTTP 请求 | `U I H D M C P V W` 分别读取规范化路径、原始路径、规范化头、原始头、方法、Cookie、请求体、User-Agent 和 Host。用百分号编码区分两种路径。 |
| HTTP 响应 | `Q S Y` 分别检查响应体、状态码和状态文本。 |
| 扩展匹配 | 环视的四种方向和极性、编号与命名引用、递归、条件、原子组、占有量词、POSIX 字符类、Unicode 类、分支重置、相对引用、换行和子程序。 |

### 原子组中的提前成功

`/^(?>Book(*ACCEPT))Z$/` 遇到 `Book` 时立即成功，返回 `[0,4)`，无需再匹配 `Z`。把输入换成 `List`，或去掉 `(*ACCEPT)` 后仍输入 `Book`，都应当不命中。规则层用 SID `930030` 回放这组正反例。

[回溯控制测试](../rx/control_test.mbt) 还检查嵌套原子组、占有量词、捕获及 `\K`。子程序或断言中的 `(*ACCEPT)` 在相应边界结束，调用方仍需匹配后续内容。详见 [PCRE2 控制动词说明](https://www.pcre.org/current/doc/html/pcre2pattern.html)。

### 子程序调用和回溯

用下列规则测试子程序返回后能否继续尝试外层分支。

```text
alert udp any any -> any 9001 (pcre:"/^(?(DEFINE)(?<word>B(*COMMIT)X))(?:(?&word)|Book)$/"; sid:930035;)
```

输入 `Book` 时，子程序读到 `B` 后无法匹配 `X`。此时 `(*COMMIT)` 使本次调用失败，外层仍能走到 `Book` 分支，命中 `[0,4)`。输入 `List` 时两个分支都失败。对照还检查 `(*PRUNE)`、`(*SKIP)` 和 `(*THEN)`，以及原子组与环视内的 `(?(R))` 和 `(?(R&word))` 条件。

### 重设起点后的空匹配

`/(*NOTEMPTY)^Book\K[0-9]*$/` 匹配 `Book7` 时只报告数字所在的 `[4,5)`。输入 `Book` 时虽然读过四个字节，重设后的匹配区间为空，`(*NOTEMPTY)` 会拒绝它。规则层用 SID `930041` 检查这组样例。

### 后顾断言与后文定义

`(?<=(?&tag))7(?(DEFINE)(?<tag>Book))` 在 `Book7` 中只匹配 `[4,5)`。解析完全部分组后再计算后顾长度，前向调用和有界条件分支因此可以使用。若调用无界、形成循环，或后顾中的反向引用因分支重置或重名而不能确定长度，编译会失败。UTF-8 后顾回看时沿字符边界向前移动，遍历过程也计入匹配预算。

## 表达式层

[直接对照脚本](../tools/pcre2_compare.py) 使用 libpcre2-8 的普通回溯匹配接口取得完整匹配和每个捕获组的预期区间，并核对成功路径上的标记。每个表达式都有针对性输入，还会交叉使用空串、其他标签、换行、混合文字和近似值。临时目录只复制当前 rx 包源码，生成独立 MoonBit 测试后运行。如果应当有效的表达式编译失败，或出现误报、漏报、端点不符，测试会报错并标明输入。另有 46 个应被拒绝的非法表达式，分别检查两端能否拒绝，涵盖多分支 `DEFINE`、非原子断言条件、无效引用、错误版本号和无界后顾等。

```sh
python3 tools/pcre2_compare.py --target wasm
python3 tools/pcre2_compare.py --target native
```

可用 `--library` 指定本机的 libpcre2-8 文件，需要 PCRE2 10.42 或更新版本。不同版本的语法集不同，脚本会按实际版本选择用例。下表按单个后端计数，同一个表达式会分别检查多种输入。正常匹配和不命中都算一次区间比较。捕获组随匹配一起核对，不重复计数。回调用例还要比较触发顺序、编号或文字、起点、当前偏移、模式位置和最终结果。

| 参照版本 | CI 后端 | 有效表达式 | 区间比较 | 编译拒绝 | 回调轨迹 |
| --- | --- | ---: | ---: | ---: | ---: |
| 10.42 | Native、Wasm | 310 | 5,988 | 46 | 30 |
| 10.45 | Native、Wasm、Wasm-GC、JavaScript | 334 | 6,462 | 46 | 30 |

有三次探测单列，不计入表中。`(*UTF)^\C[\s\S]` 在 `书架`、`书架42` 和 `한漢` 上先读一个字节，下一次匹配从字符中间开始。[PCRE2 手册](https://www.pcre.org/current/doc/html/pcre2pattern.html#_matching_a_single_code_unit)说明这种情况下结果未定义。实测 10.42 返回 `[0,2)`，10.45 和 MoonIDS 返回 `[0,3)`。脚本分别检查两个参考版本的结果，[单元测试](../rx/syntax_test.mbt)固定 MoonIDS 的选择。表内另用带 ASCII 前缀的相同文本核对字符边界处的结果，均为 `[0,4)`。

扩展模式的 `#` 注释按 `(*CR)`、`(*CRLF)`、`(*ANYCRLF)`、`(*ANY)`、`(*NUL)` 或默认 LF 结束。对照中包含字面量等号、转义的 `#`、Unicode 分隔符及不会被忽略的空白。

| 能力 | 回归测试 |
| --- | --- |
| 常规字符类、转义、量词、分支、锚点、边界、捕获、回溯和资源中止 | [基础测试](../rx/regex_test.mbt)、[引擎预算](../matcher/explain_test.mbt) |
| 相对、前向、重名与分支重置捕获，子程序、断言条件、递归条件与 DEFINE | [捕获与条件](../rx/binding_test.mbt) |
| 有界可变长度后顾、非原子断言、换行约定、字素簇与重设起点 | [断言与特殊匹配](../rx/syntax_test.mbt) |
| Perl 字符集合运算、十六进制、八进制、控制字符、引用和扩展空白 | [字符集合](../rx/extended_test.mbt) |
| 命名标记、跳过、剪枝、提交、提前成功和失败 | [回溯控制](../rx/control_test.mbt) |
| Unicode 书写系统、捕获子串扫描 | [附加约束](../rx/constraints_test.mbt) |
| 捕获区间、标记和显式回调 | [捕获组](../rx/captures_test.mbt)、[回调](../rx/callout_test.mbt) |

## 行为边界

- 默认按原始字节匹配。用 `(*UTF)` 打开 UTF-8，`(*UCP)` 切换字符分类。即使一段文本由多个 Unicode 码点组成，返回值仍是字节偏移。无效 UTF-8 会中止涉及的规则，不能用否定条件把中止变成命中。
- 断言内直接写 `\K` 会被拒绝。如果前瞻调用了含 `\K` 的子程序，PCRE2 返回的起点有时会在终点之后。`rx.Pattern::search` 保留原始偏移对。报文层保留终点作为后续相对匹配的起点，显示为终点处的空区间，`explain` 同时列出原始偏移对。可查阅[规则层测试](../matcher/explain_test.mbt)。
- 模式长度上限为 16,384 字节，捕获组上限 256，模式嵌套上限 64。可变长度后顾每个分支的最大宽度为 255 个匹配单位，不接受无法确定上限的后顾。固定长度分支单独计算。
- 调用方可传入 `Engine::from_rules(..., regex_limit=...)` 限制单次正则执行。`O` 只跳过这层可选限制。整条规则的步数、深度和模式内部更严格的上限始终生效。用 `limited_sids()` 判断是否有规则未能完成。
- 接口面向 Suricata 离线匹配。显式回调支持上述字段和返回值。自动插入回调、完整 C 回调结构、JIT、DFA、16/32 位接口、外部区域设置表和编译器专用的可选扩展没有对应运行模式。测试覆盖列出的语法和组合，不能据此推断所有嵌套控制动词、错误编号或资源计数都与上游相同。
