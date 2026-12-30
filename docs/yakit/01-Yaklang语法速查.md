# Yaklang 语法速查（基于官方文档整理）

来源：https://yaklang.com/docs/yak-basic/cap3-stats-vars-and-exprs 、
https://yaklang.com/docs/builtin-global-functions 、https://yaklang.io/en/docs/intro/
（2026-12-30 查阅；Yaklang 仍在迭代，运行时以 `desc(...)` 为准）

## 1. 文件与语句

- 脚本扩展名 `.yak`，无需 `main()`，顶层语句直接执行；语句用换行或 `;` 分隔。
- 注释：`#`、`//`、`/* ... */`。
- 变量：`var a = 1`（声明）、`a := 1`（强制新建）、`a = 1`（存在则赋值，否则新建）。
- 代码块 `{ ... }` 会新建作用域；`defer` + `recover()` 做异常兜底。

## 2. 数据类型

| Yak | Python | Golang |
| --- | --- | --- |
| `string` | str | string |
| `[]byte` / b-string | bytes | []byte |
| `int` (64位) / `float` | int / float | 各宽度整数、float |
| `bool` | bool | bool |
| `nil` / `undefined` | None | nil |
| `list` | list | slice |
| `map` | dict | map |
| `channel` | 无 | chan |
| `var` | object | interface{} |

复合字面量：`[1,2,3]`、`{"key": "value"}`、`func() { ... }`。
多行字符串：反引号 `` `...` ``（不处理转义）或 heredoc `<<<EOF ... EOF`。

## 3. 字符串与格式化

```yak
println("Hello %v" % "World")                 // % 格式化，多值用 []
println("Hello %v + %05d" % ["World", 4])
greet = sprintf("hello %s, version %d", "yak", 3)
result = f`Hello ${a}, Hello ${name}`          // f-string，${} 内插表达式
```

x-string（fuzztag 扩展语法）用于模糊测试，见官方 fuzztag 章节。

## 4. 控制流

```yak
if a > 1 { println("big") } elif a == 1 { println("one") } else { println("small") }
switch a { case 1,2,3: println("low") }
for a in [1,2,3] { println(a) }              // Python 风格
for _, a = range [1,2,3] { println(a) }      // Go 风格
for i = 1; i < 10; i++ { println(i) }        // C 风格
for { println("无限循环") }
```

## 5. 错误处理（写扫描脚本的关键）

```yak
rsp, req = poc.Get(url, poc.timeout(5))~      // 波浪号：出错直接抛
rsp, req, err = poc.Get(url, poc.timeout(5))  // 显式 err
ch, err = servicescan.Scan(target, ports)
die(err)                                     // 异常中断，日常更推荐上面的返回值式
try { ... } catch err { yakit.Error("failed: %v", err) }
```

`~` 是 Yaklang 特有的错误传播语法，官方文档明确推荐「日常用波浪号或显式 err，而非 die」。

## 6. 常用全局函数

| 组 | 代表函数 |
| --- | --- |
| 打印 | `print` `println` `printf` `sprintf` `sprint` `dump` `sdump` |
| 断言 | `assert` `assertf` `isEmpty` `assertEmpty` |
| 控制 | `die` `panic` `recover` `sleep` `wait` |
| 随机 | `randn` `randstr` `uuid` |
| 时间 | `timestamp` `now` `date` `datetime` |
| 类型 | `typeof` `callable` `desc` |
| 转换 | `int` `float` `byte` `string` `[]byte` `parseInt` `atoi` `parseFloat` |
| 字符串 | `.HasPrefix` `.Contains` 等成员方法；`chr` `ord` |
| 切片 | `append` `len` `cap` `make` `copy` |
| 映射 | `make` `get` `set` `delete` `len` |
| 通道 | `make(chan)` `close` `range` |

## 7. 并发

```yak
swg = sync.NewSizedWaitGroup(20)
go func() { /* 并发任务 */ }()
```

## 8. 与 Python 写法的差异（本项目踩过的注意点）

1. 顶层即入口，不需要 `if __name__ == "__main__"`。
2. 字符串插值用 `%` 或 f-string，不是 Python 的 `.format()` / f"..."。
3. 错误用 `~` 或 `err`，没有 `try/except` 的 Python 语义（但有 `try/catch`）。
4. `for ... in` 遍历 list/channel；`range` 取下标与值，和 Go 更接近。
5. 日志内容按官方规范统一用英文（`yakit.Info` 格式串），中文用在 `risk.title` / 表单中文名。
6. `yakit.AutoInitYakit()` 必须调用，否则 GUI 实时进度/日志/表格可能不生效；命令行下降级为控制台日志。
