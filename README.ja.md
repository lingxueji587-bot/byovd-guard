# byovd-guard（日本語）

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

**BYOVD**（脆弱な正規ドライバの悪用）対策のための**読み取り専用ホスト調査とポリシー生成**ツールです。**SilverFox / ValleyRAT + TrueSight.sys** の事例をリファレンスプロファイルとして同梱しています。

- **収集** — PowerShell スクリプト 1 本（Windows PowerShell 5.1 以降対応）で読み取り専用スナップショットを作成：カーネルドライバ、疑わしいファイル、デバイスのオープン、イベントログ。
- **スキャン** — Python スキャナーがスナップショットを重大度付きのファインディングに変換（Temp/Public や非ドライバ拡張子からのドライバ読み込み、ステージングパス、ドライバハッシュ、`\\.\TrueSight` のオープン、Sysmon 6 / 7045）。
- **ポリシー生成** — 署名ベースの拒否ファイルルールを含む WDAC（Windows Defender Application Control）ベースポリシー（`SiPolicy` XML）を出力。まず監査モードで検証してください。

ドライバのインストール・ロード・操作は一切行いません。コレクターとスキャナーは読み取り専用で、WDAC 出力はテキストです。

## インストール

```bash
pip install -e .            # スキャナーのみ。実行時サードパーティ依存なし
```

コレクターはインストール不要です。

## クイックスタート

```powershell
# 1) スナップショット（読み取り専用、標準ユーザーで実行可）
powershell -NoProfile -ExecutionPolicy Bypass -File .\collectors\collect-byovd.ps1 `
  -OutFile byovd-snapshot.json -Hash -Events

# 2) スキャン
python -m byovdguard scan byovd-snapshot.json
python -m byovdguard scan byovd-snapshot.json --json --out findings.json
python -m byovdguard catalog --json > catalog.json

# 3) WDAC ベースポリシー（ranchserv.jpg を拒否、追加可）
python -m byovdguard wdac --deny-name ranchserv.jpg --out wdac-byovd.xml --audit
```

`scan` は `--fail-on` 閾値（既定 `high`）以上のファインディングがあれば終了コード `1`、なければ `0`（`--fail-on never` は常に成功）、入力が読めない場合は `2`。

## 検出カバレッジ

| ID | 重大度 | 内容 |
|---|---|---|
| `BYOVD-SVC-001` | high | ドライバ以外の拡張子（`.jpg` `.png` `.tmp` 等）のカーネルドライバ |
| `BYOVD-SVC-002` | high | イメージが `\Windows\Temp`、`\Users\Public`、`\AppData\Local\Temp` 配下 |
| `BYOVD-SVC-003` | medium | サービス名 `TCLService`（キャンペーンの別名） |
| `BYOVD-FILE-001` | medium | 既知の署名ドライバ SHA-256 と一致（文脈指標であり禁止ルールではありません） |
| `BYOVD-FILE-002` | high | 既知のステージングパス（`C:\Windows\Temp\ranchserv.jpg`、`ranchserv.b64`） |
| `BYOVD-DEV-001` | high | `\\.\TrueSight` / `\Device\TrueSight` をオープン |
| `BYOVD-EVT-001` | high | Sysmon 6 `ImageLoaded` が疑わしいパス/拡張子 |
| `BYOVD-EVT-002` | high | 7045 サービスインストールの `ServiceFileName` が疑わしい |

`TrueSight.sys` は Adlice の正規署名コンポーネントです。ハッシュでの禁止は最後の手段で、正常なインストールを壊します。詳細は [docs/silverfox-truesight.md](docs/silverfox-truesight.md)。

## スナップショット形式

`byovdguard.snapshot/1` —— `drivers` と `files` が必須、`device_opens` と `events` は任意。詳細は [docs/snapshot.md](docs/snapshot.md)。

## リポジトリ構成

| パス | 説明 |
|---|---|
| `byovdguard/` | Python パッケージ：catalog、scanner、WDAC 生成、CLI |
| `byovdguard/data/av_processes.txt` | キャンペーンの AV/EDR 対象 215 件（一意 212 件） |
| `collectors/collect-byovd.ps1` | 読み取り専用 PowerShell コレクター |
| `rules/sigma/` | Sigma ルール（ドライバロード、サービスインストール、既知ハッシュ） |
| `tests/` | 単体テスト 36 件＋hit/clean スナップショット |
| `docs/` | 脅威プロファイル、スナップショット形式 |

## スコープと注意

- 授权済みの管理・インシデント対応向けの防御ツール。
- WDAC ポリシーの設定ミスは起動不能を招きます。必ず `--audit` で開始し、実験機で検証し、復旧手段を用意してください。
- 検出結果は人の判断のための指標であり自動判定ではありません。`TrueSight.sys` は正規の Adlice RogueKiller にも存在します。

## ライセンス

Apache-2.0 — [LICENSE](LICENSE)。
