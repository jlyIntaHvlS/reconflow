# 自动化扫描系统（shandalun-scanner）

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

```bash
brew install subfinder amass nmap ffuf jq
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
```

装好后 `./run.sh -d example.com` 即可；缺哪个工具脚本会明确提示并跳过该步。

## 用法

```bash
cp config.example.sh config.sh     # 改域名、输出目录、端口、并发
./run.sh -d example.com            # 跑完整流水线
./run.sh -d example.com --skip-assets   # 只做枚举 + 存活端口
./run.sh -h                        # 参数说明
```

输出：`output/<domain>/` 下 `subdomains.json`、`alive.json`、`ports.json`、`assets.json`、`report.md`。

## 安全声明

**仅用于你拥有或已获书面授权的目标。** 本工具不内置任何绕过、隐匿或攻击载荷，
只做被动/主动信息收集；使用前请确认授权范围。凭据一律走环境变量（`GITHUB_TOKEN` 等），
不得写入仓库或日志。
