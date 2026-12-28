# 在另一个 MoonBit 项目中使用本地源码

这里用 [MoonBit 工作区](https://docs.moonbitlang.com/en/latest/toolchain/moon/workspace.html) 把调用方和 MoonIDS 一起构建。`ydcxf/moonids@0.1.0` 对应源码树里 `moon.mod` 的模块名和版本，解析到工作区成员。整个过程无需发布或登录包仓库。

在一个新的空目录里运行下面两条命令。如果本地已有这份仓库，可以在它的上级目录直接创建同级的 `sample` 目录。

```sh
git clone https://github.com/ydcxf/moonids.git moonids
mkdir sample
```

将这三个文件保存在 `sample` 中。

### `sample/moon.mod`

```text
name = "local/sample"

version = "0.1.0"

import {
  "ydcxf/moonids@0.1.0",
}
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

## 运行

回到同时包含 `sample` 和 `moonids` 的目录。

```sh
moon work init moonids sample
moon update
moon check --deny-warn
moon run sample
```

示例应输出一行 `7`。若已有 `moon.work`，用 `moon work use moonids sample` 把模块加入已有工作区即可。移植到自己的包时，将这里的 `import` 项合入现有 `moon.mod` 和 `moon.pkg`，保留原来的模块名。
