# 在另一个 MoonBit 项目里调用 MoonIDS

这个例子用一条规则检查请求 `GET /%62ooks`。引擎把路径规范化为 `/books`，程序打印命中的规则号 `7`。

## 准备示例

新建一个空的 `sample` 目录，按下面的内容保存三个文件。已有项目可以直接运行 `moon add ydcxf/moonids`，再把下面的导入项合并到调用方的 `moon.pkg`。

### `sample/moon.mod`

```text
name = "sample/consumer"

version = "0.1.0"
```

### `sample/moon.pkg`

```text
import {
  "ydcxf/moonids",
}

pkgtype(kind: "executable")
```

### `sample/main.mbt`

```moonbit
///|
fn main {
  let loaded = @moonids.load(
    "alert tcp any any -> any 80 (http.uri; content:\"/books\"; sid:7;)",
    @moonids.Variables::empty(),
  )
  guard loaded.engine is Some(engine) else { abort("rule loading failed") }
  let p : @moonids.Packet = {
    timestamp: "2026-01-01T00:00:00Z",
    protocol: Tcp,
    src_ip: "192.0.2.10",
    src_port: Some(50001),
    dest_ip: "198.51.100.20",
    dest_port: Some(80),
    payload: b"GET /%62ooks HTTP/1.1\r\nHost: books.test\r\n\r\n",
  }
  let results = engine.inspect_event(p.decode()) catch { _ => abort("bad packet") }
  for finding in results {
    println(finding.alert.sid)
  }
}
```

## 从 Mooncakes 安装并运行

在 `sample` 目录中运行以下命令。

```sh
moon add ydcxf/moonids
moon check --deny-warn
moon run .
```

`moon add` 自动把版本依赖写入 `moon.mod`。最后一条命令输出 `7`。还可以用 `moon run . --target wasm --release` 验证 Wasm 目标。

## 用本地源码调试

如果要在修改 MoonIDS 的同时调试调用方，可以用 [MoonBit 工作区](https://docs.moonbitlang.com/en/latest/toolchain/moon/workspace.html) 把两个项目放在一起构建。若跳过了上面的 `moon add`，请在 `sample/moon.mod` 末尾添加依赖。

```text
import {
  "ydcxf/moonids@0.2.0",
}
```

回到 `sample` 的上级目录。如果同级已有 `moonids` 源码目录，跳过第一条命令。若已有 `moon.work`，将第二条命令换成 `moon work use moonids sample`。

```sh
git clone https://github.com/ydcxf/moonids.git moonids
moon work init moonids sample
moon update
moon check --deny-warn
moon run sample
```

此时依赖解析到本地源码，运行结果仍是 `7`。
