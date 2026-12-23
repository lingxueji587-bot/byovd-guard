# byovd-guard（中文说明）

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

针对 **BYOVD**（自带易受攻击驱动）滥用的**只读主机排查与策略生成**工具，内置 **SilverFox / ValleyRAT + TrueSight.sys** 案例画像。

- **采集**：一个 PowerShell 脚本（兼容 Windows PowerShell 5.1+）生成只读快照：内核驱动、可疑文件、设备打开、事件日志记录。
- **扫描**：Python 扫描器按严重度给出 finding（驱动从 Temp/Public 或非驱动扩展名加载、落盘路径、驱动哈希、`\\.\TrueSight` 打开、Sysmon 6 / 7045 事件）。
- **生成策略**：输出 Windows Defender Application Control（WDAC）基础策略（`SiPolicy` XML），带基于签名的拒绝文件规则，建议先在审计模式下测试。

本工具不安装、不加载、不驱动任何驱动；采集器与扫描器只读，WDAC 输出由你自行部署。

## 安装

```bash
pip install -e .            # 仅扫描器；无第三方运行依赖
```

采集器无需安装。

## 快速开始

```powershell
# 1) 快照（只读，标准用户即可）
powershell -NoProfile -ExecutionPolicy Bypass -File .\collectors\collect-byovd.ps1 `
  -OutFile byovd-snapshot.json -Hash -Events

# 2) 扫描
python -m byovdguard scan byovd-snapshot.json
python -m byovdguard scan byovd-snapshot.json --json --out findings.json
python -m byovdguard catalog --json > catalog.json

# 3) WDAC 基础策略（拒绝 ranchserv.jpg，可追加自己的条目）
python -m byovdguard wdac --deny-name ranchserv.jpg --out wdac-byovd.xml --audit
```

`scan` 在 finding 达到 `--fail-on` 阈值（默认 `high`）时退出码 `1`，否则 `0`（`--fail-on never` 永不失败），输入不可读时 `2`。

## 检测覆盖

| ID | 严重度 | 匹配条件 |
|---|---|---|
| `BYOVD-SVC-001` | high | 内核驱动镜像使用非驱动扩展名（`.jpg`、`.png`、`.tmp` 等） |
| `BYOVD-SVC-002` | high | 驱动镜像位于 `\Windows\Temp`、`\Users\Public`、`\AppData\Local\Temp` |
| `BYOVD-SVC-003` | medium | 驱动服务名 `TCLService`（活动别名） |
| `BYOVD-FILE-001` | medium | 文件哈希等于已知签名驱动 SHA-256（上下文指标，**不是**封禁规则） |
| `BYOVD-FILE-002` | high | 已知落盘路径（`C:\Windows\Temp\ranchserv.jpg`、`ranchserv.b64`） |
| `BYOVD-DEV-001` | high | 进程打开 `\\.\TrueSight` / `\Device\TrueSight` |
| `BYOVD-EVT-001` | high | Sysmon 6 `ImageLoaded` 来自可疑路径/扩展名 |
| `BYOVD-EVT-002` | high | 7045 服务安装 `ServiceFileName` 可疑 |

`TrueSight.sys` 是 Adlice 的合法签名组件——按哈希封禁是最后手段，会误伤正常安装。详见 [docs/silverfox-truesight.md](docs/silverfox-truesight.md)。

## 快照格式

`byovdguard.snapshot/1` —— `drivers` 与 `files` 必填；`device_opens`、`events` 可选。完整字段语义见 [docs/snapshot.md](docs/snapshot.md)。

## 仓库结构

| 路径 | 说明 |
|---|---|
| `byovdguard/` | Python 包：catalog、scanner、WDAC 生成器、CLI |
| `byovdguard/data/av_processes.txt` | 活动中 215 条杀软名单（212 个唯一名） |
| `collectors/collect-byovd.ps1` | 只读 PowerShell 快照采集器 |
| `rules/sigma/` | Sigma 规则（驱动加载、服务安装、已知哈希加载） |
| `tests/` | 36 个单元测试 + hit/clean 快照 |
| `docs/` | 威胁画像、快照格式 |

## 范围与注意

- 防御性工具，适用于授权管理与应急响应。
- WDAC 策略配置错误可能导致无法启动：务必先 `--audit`，在实验机验证，并保留恢复手段。
- 检测结果是给人工研判的指标，而非自动判定；`TrueSight.sys` 也出现在合法的 Adlice RogueKiller 安装中。

## 许可证

Apache-2.0 —— 见 [LICENSE](LICENSE)。
