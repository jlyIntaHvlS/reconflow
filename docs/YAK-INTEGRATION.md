# 与 Yakit / Yaklang 工具链的对照与集成说明

ReconFlow 是**黑盒、零依赖**的资产侦察与 HW 自查平台；Yakit / Yaklang 生态（`yak` CLI、Yakit 桌面端、语法流 SSA、插件库）覆盖的是同一套方法论的不同环节。本文说明两者如何互补，以及 ReconFlow 已吸收的部分。

## 1. 扫描器选择指南与阶段映射

| 侦察任务 | 常见 Yakit / yak 选择 | ReconFlow 对应阶段 | 说明 |
| --- | --- | --- | --- |
| 子域 / 证书 / 被动资产发现 | subfinder、证书透明日志、被动测绘 | 阶段 1–2 | 平台内置多源汇聚 + DNS 字典 + 泛解析检测 |
| 存活与 Web 指纹 | httpx、favicon hash、WAF/CDN 识别 | 阶段 3 | 平台已内置双协议探测、指纹与 **Shodan 兼容 favicon hash** |
| 端口与服务识别 | `yak` 端口探测脚本、nmap、naabu | 阶段 4 | 外部工具优先，内置 TCP connect 兜底 |
| 目录 / 敏感路径 | ffuf、目录字典 | 阶段 5 | ffuf 优先；失败或零命中自动回退内置并发探测 |
| 漏洞模板扫描 | nuclei（或 yakit 插件） | 阶段 6 | 内置 40+ HW 规则；nuclei 可选并排除危险标签 |
| 源码审计 / SSA / 语法流 | `yak code-scan`、SyntaxFlow、SSA 编译 | 不在黑盒默认流程内 | 拿到源码后作为独立环节运行，结论可回填报告 |
| 反连 / OOB 验证 | `yak bridge` | 不内置 | 需人工确认的回连验证由测试人员单独执行 |
| AI 规则 / 知识库问答 | `yak ai`、`yak rag-server` | 不内置 | 可用于离线查询工具用法与漏洞知识 |

参考口径来自本机 Yakit 配套的《扫描器/工具选择指南》：目标发现 → 端口与服务识别 → Web 指纹与 WAF → 爬虫与参数发现 → 注入类重点 → 模板化漏洞扫描 → 反序列化/Jar 包 → 代码审计 → 弱口令与认证。

## 2. 已在 ReconFlow 落地的 Yakit 思路

- **Shodan 兼容 favicon hash**：`engine/fingerprint.py` 的 `favicon_hash()` 输出与 `murmur3_32_signed(base64(icon))` 完全一致，阶段 3 抓取 `/favicon.ico` 后写入 `alive.json`，并以 `favicon:<hash>` 指纹项展示，便于按同一套系统/SaaS 归并资产，也可与公开测绘结果比对。
- **工具降级链**：外部工具（subfinder / httpx / ffuf / nmap / naabu / nuclei）只作增强，失败或缺失时回退纯 Python 实现，避免单个工具故障造成阶段空跑（阶段 5 的 ffuf 零命中回退是典型修复）。
- **范围与授权前置**：授权勾选由服务端显式校验，根域/子域范围锁定，拒绝私网与回环地址；不做利用、爆破与 DoS。

## 3. yak CLI 可远程配合的能力（按需手动）

```bash
# 白盒源码审计（与黑盒平台解耦，单独执行）
yak code-scan --help

# 启动配合 Yakit 的本地 gRPC 服务
yak grpc

# 反连（OOB）验证服务
yak bridge --help

# 本地知识库检索
yak rag-server --help
```

> 上述能力依赖本机 Yaklang 环境与授权范围，ReconFlow 不会自动调用它们；如需纳入，建议单独挂一个「白盒审计 / 人工复核」阶段，避免把黑盒侦察平台扩大为 exploitation 工具。

## 4. 后续可选项

- 在阶段 3 用公开 favicon hash 映射表（如常见管理面板、OA 图标）给出弱提示（需人工确认）。
- 扩展指纹库覆盖 Yakit `scanner-selection-guide` 中的国产 OA / 中间件条目。
- 报告侧导出 `assets.csv`，便于与测绘平台或 Yakit 数据对照。
