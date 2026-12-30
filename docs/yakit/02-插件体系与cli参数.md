# Yakit 插件体系与 cli 参数（官方文档整理）

来源：https://yaklang.com/products/chapter-5/5-3 （5.3 插件编写指南）、
https://yaklang.com/docs/api/cli 、
https://yaklang.io/products/legacy/Plugin-repository/plugins/plugin_create 、
https://github.com/yaklang/yak-skills/blob/main/skills/yakit-native-plugin/SKILL.md

## 1. 五种核心插件类型

| 类型 | 技术定义 | 典型场景 |
| --- | --- | --- |
| **Yak 原生插件** | 用 Yak 语言写，图灵完备，可访问全套标准库，独立执行 | 定制化安全小工具、完整自动化任务；Yakit 自身部分扫描器也是用它封装 |
| Yak-MITM 插件 | 被动监听流经 MITM 的流量，注册 hook | 被动扫描、敏感信息检出、产出 risk |
| 数据包编辑器插件 | `handleHTTPPacket`，作用于 WebFuzzer 重放 / MITM 编辑区 | 私有协议加解密、报文美化与变形 |
| 右键 / codec 插件 | 在右键菜单对选中内容做编解码/提取 | 快速解码、字段提取 |
| 编排器插件 | `hook.NewMixPluginCaller` + `cli.YakitPlugin()` 加载并调度其他插件 | 多插件流水线 |

> 关键区分：**原生插件**（保存为 YakScript，有独立执行页与参数表单）vs **热加载**（MITM/Fuzzer Tab 里的内联代码，无独立表单）。mitm 原生插件与热加载共用同一套 hook（`hijackHTTPRequest` / `mirror*` / `hijackSaveHTTPFlow`）。

## 2. cli：一次定义、双端运行

`cli` 是脚本的「输入层」，`yakit` 是「输出层」。Yakit 前端会静态分析 `cli.*` 声明，自动生成对应的图形化表单；运行时把用户填写的值注入脚本上下文。因此同一份脚本在命令行 `yak x.yak --target ...` 与 Yakit GUI 里都能跑。

```yak
cli.SetCliName("scan-tool")
target = cli.String("target", cli.setRequired(true), cli.setDefault("yaklang.com"),
                    cli.setVerboseName("目标域名"), cli.setHelp("已获授权的根域"))
port = cli.Int("port", cli.setDefault(443))
verbose = cli.Bool("verbose")
cli.check()                 // 收尾必须调用：必填校验，缺失打印 Usage 并退出
```

### 参数类型 → GUI 控件

| cli 函数 | 返回 | Yakit 控件 |
| --- | --- | --- |
| `cli.String` / `cli.Text` | string | 单行 / 多行文本 |
| `cli.Int` / `cli.Float` / `cli.Bool` | int / float / bool | 数字 / 开关 |
| `cli.Urls` / `cli.Url` | []string | URL 列表（自动补 http(s)://） |
| `cli.Ports` | []int | 端口，支持 `80,443,8000-8010` |
| `cli.Host` / `cli.Hosts` / `cli.Net` | []string | 网络目标，支持 CIDR 展开 |
| `cli.StringSlice` | []string | 下拉/多选，配 `setSelectOption` |
| `cli.File` / `cli.FileOrContent` / `cli.FileNames` | []byte / []string | 文件选择 |
| `cli.LineDict` | []string | 按行切分的字典 |
| `cli.Json` | map | 复杂表单，配 `setJsonSchema` |
| `cli.YakitPlugin` | []string | 插件选择（读 `yakit-plugin-file`，按 `\|` 切分） |
| `cli.YakCode` | string | 内嵌代码编辑器 |

### 选项函数

`cli.setRequired(true)`、`cli.setDefault(v)`、`cli.setVerboseName("中文名")`、`cli.setHelp("...")`、`cli.setCliGroup("分组")`、
`cli.setShortName`、`cli.setSelectOption(显示名, 值)`、`cli.setMultipleSelect`、`cli.setJsonSchema` / `cli.setUISchema` / `cli.uiGroups` / `cli.uiField`、`cli.UI` 联动显隐。

注意：文件类参数与 `cli.StringSlice` 不支持默认值；非必填参数建议归类到参数组并给默认值。

## 3. yakit 输出层

```yak
yakit.AutoInitYakit()                 // 必须，接收 --yakit-webhook 初始化
yakit.Info("scanning %s", target)     // 官方规范：日志内容用英文
yakit.Error / Warn / Success / Debug
yakit.SetProgress(0.4)                // 主进度条 0.0~1.0
yakit.SetProgressEx("port-scan", 0.6) // 多进度条按 id 区分
table = yakit.NewTable("Host", "Port", "Service")
table.Append("1.1.1.1", "80", "http")
yakit.Output(table)                   // 结构化输出统一入口
pie = yakit.NewPieGraph("severity"); pie.Add("high", 3); yakit.Output(pie)
yakit.EnableTable("Task", ["target", "status"])
yakit.TableData("Task", {"uuid": "r1", "target": "x", "status": "done"})
```

`yakit.Output` 可识别 `NewTable`、四类图表、风险对象、HTTPFlow、`fp.MatchResult`、状态卡片、`TableData`。
**命令行下这些输出安全降级为控制台日志或空操作，不中断脚本**——这是脚本能脱离 GUI 被平台/CI 触发的前提。

## 4. 注册与调试流程

1. Yakit → 插件 → 插件仓库 → 新建插件；模块类型选「Yak 原生模块」。
2. 填名称、作者、Tags，源码里写 `cli.*` 声明（新版会自动从代码生成参数表单）。
3. 「参数预览」确认表单，「调试」立即执行，控制台看 stdout/stderr。
4. 保存后可添加到菜单、导出插件分发。
5. 命令行等价：`yak script.yak --target example.com --ports 80,443`。

> 版本提示：Yakit v1.3.0 / yaklang v1.3.0-sp4 之后参数改为写在源码里，旧插件会出现「参数数据迁移」提示，按弹窗「复制代码」把 `cli.String(...)` 合并进源码。
