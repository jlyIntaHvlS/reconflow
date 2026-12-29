# reconflow · 网络安全资产侦察流水线

个人渗透测试前置资产梳理流水线：**子域名枚举 → 存活与端口 → 敏感资产 → 结果汇总**。
仓库为 **Private**，内含扫描策略与凭据引用，请勿公开。

## 目录

```
.
├─ run.sh                 # 主入口：传域名一把梭
├─ config.example.sh      # 配置样例（复制为 config.sh 再改，config.sh 不入库）
├─ scripts/
│  ├─ 01_subdomain.sh     # 子域名枚举（subfinder / amass）
│  ├─ 02_alive_ports.sh   # 存活探测 + 端口扫描（httpx / nmap）
│  ├─ 03_sensitive_assets.sh  # 目录爆破 + JS 接口提取 + 敏感路径检查（ffuf）
│  └─ 04_merge_report.sh  # 合并去重，生成 report.md（三栏：子域名 / 接口 / 端口）
├─ wordlists/             # 字典（pathdict.txt 等，可按需自行补充）
└─ output/                # 扫描输出（不入库）
```

## 依赖（macOS）

已在本机装好（`~/.local/bin`）：subfinder v2.17.0、httpx v1.13.1、ffuf v2.3.0、amass v5.1.3、jq。
`nmap` 没装也能跑：脚本会自动退回内置的 `scripts/portscan.py`（TCP 连接扫描兜底）。
换机器时装法：`brew install subfinder amass nmap ffuf jq` + `go install github.com/projectdiscovery/httpx/cmd/httpx@latest`。

## 本地控制台（Web UI）

```bash
./start.sh            # 起在 http://127.0.0.1:8899 （PORT=xxxx 可改端口）
```

浏览器打开填域名点「开始扫描」，页面看进度/日志，完成后点「查看 report.md」。

## 用法

```bash
cp config.example.sh config.sh     # 改域名、输出目录、端口、并发
./run.sh -d 你的域名.com            # 跑完整流水线
./run.sh -d 你的域名.com --skip-assets   # 只做枚举 + 存活端口
./run.sh -h                        # 参数说明

环境变量：`MAX_SUBS=300`（httpx 最多探多少个域名，默认 1500）、`PATHDICT=wordlists/pathdict.txt`（目录爆破字典）。
```

输出：`output/<domain>/` 下 `subdomains.json`、`alive.json`、`ports.json`、`assets.json`、`report.md`。

## 安全声明

**仅用于你拥有或已获书面授权的目标。** 本工具不内置任何绕过、隐匿或攻击载荷，
只做被动/主动信息收集；使用前请确认授权范围。凭据一律走环境变量（`GITHUB_TOKEN` 等），
不得写入仓库或日志。
