# cargo audit 例外清单（LANChat-Next 0.2.0-beta.4）

> 复核日期：2026-12-11（基于 Tauri 2.13.0 / wry 0.58.2 的当前 `Cargo.lock`）。
> 方法：本地 `cargo audit` 全量扫描 + `cargo tree -i <crate>` 按目标
> （Windows x64-msvc / Windows ARM64-msvc / Android aarch64 / Web feature）核对可达性。
> `cargo-audit` 无法凭空升级传递依赖；下表之外的漏洞 MUST 通过兼容升级消除。

## 本轮已消除（不再例外）

| 公告 | Crate | 处置 |
|---|---|---|
| RUSTSEC-2026-0185/0338/0339/0340/0342/0523/0524 | quinn-proto 0.11.14 → **0.11.19** | `cargo update -p quinn-proto` 兼容补丁升级（8 条 QUIC 公告一次消除）。本项目 reqwest 未启用 HTTP/3，原本亦不可达，现锁文件层面一并消除。 |
| RUSTSEC-2026-0538 | quinn-udp 0.5.14 → **0.5.16** | 同上。 |
| RUSTSEC-2026-0381 | webpki-roots 1.0.7 → **1.0.12** | `cargo update -p webpki-roots` 兼容升级；TLS 另有 SPKI pinning，不依赖 webpki 根链。 |
| RUSTSEC-2026-0486（warning 类） | rustix 1.1.3 → **1.1.6** | `cargo update -p rustix` 兼容升级，allowed warnings 10 → 9。 |
| RUSTSEC-2024-0436（paste） | — | `paste` 已不在当前 `Cargo.lock` 中，删除失效 `--ignore`（beta.3 前为 stale 保留项）。 |

工作流（`build.yml` / `release.yml`）的 `--ignore` 列表与下表 6 条一一对应，
审计失败仍会阻断构建与发布。

## 仍保留的例外（6 条公告、14 处 finding）

| ID | Crate | 版本 | 各目标可达性与理由 |
|---|---|---|---|
| RUSTSEC-2026-0620 | curve25519-dalek | 4.1.3 | 四目标均经 ed25519-dalek 2.2 可达，但使用默认 u64 后端；AVX-512 后端是 5.x 新特性、本项目从未启用。修复需 ed25519-dalek 3.x 大版本升级，留待其正式版周期。 |
| RUSTSEC-2026-0459 | libsqlite3-sys | 0.30.1 | 四目标均经 sqlx 可达。仅参数化访问本机 SQLite，不接受外部 DB 文件；上游 C SQLite CVE 利用需先持有本地写权限。修复需 sqlx 升级 libsqlite3-sys ≥0.39（大版本），本轮不做破坏性升级。 |
| RUSTSEC-2026-0195 | quick-xml | 0.37.5 / 0.38.4 / 0.39.2 | 0.37.5 仅 Windows 经 tauri-winrt-notification 触达：运行时只**构造**本机通知 toast XML，漏洞所在的 NsReader（不可信 XML 命名空间解析）不在运行时路径。0.38.4/0.39.2 为构建期代码生成（plist / wayland-scanner），不进 Windows/Android/Web 出货二进制。修复需 ≥0.41（对下游大版本）。 |
| RUSTSEC-2026-0194 | quick-xml | 同上 | 同上。 |
| RUSTSEC-2026-0235 | rkyv | 0.7.46 | `cargo tree -i rkyv` 在 desktop / web 两种 feature 与全部目标下均不可达（仅存在于锁文件统一解析中，从未编入任何出货二进制）；Tauri IPC 的 rkyv 处理也只面对本机可信 UI。 |
| RUSTSEC-2023-0071 | rsa | 0.9.10 | 同上不可达（updater 未启用任何目标）。 |

## 剩余 allowed warnings（9 项，不阻断审计）

- unmaintained：chrono 0.4.43（RUSTSEC-2026-0543）、pin-utils 0.1.1（0441）、
  zbus_names 4.3.1 / zvariant 5.9.2 / zvariant_derive 5.9.2（0370–0372，
  Linux D-Bus 链，不在 Windows/Android/Web 出货图内）。
- yanked：async-executor 1.14.0、clipboard-win 5.4.1、pin-project-lite 0.2.16、spin 0.9.8
  （锁文件锁定版本仍可用；待上游依赖自然迁移时随 `cargo update` 消除）。

## 复查触发条件

出现任一情况必须移除对应 `--ignore` 并重新评估：

- 启用 HTTP/3（quinn）、Tauri updater（rsa）或 webpki 根证书校验；
- sqlx / ed25519-dalek / quick-xml 升级到含修复的版本；
- 任何被忽略 crate 新进入 Windows x64 / ARM64、Android ARM64 或 Web
  任一出货构建图（`cargo tree -i <crate> --target <t> --features <f>` 为空即不可达）；
- 新增直接依赖引入新的漏洞类公告。
