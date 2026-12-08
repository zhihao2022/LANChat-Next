# LANChat

> ⚠️ **安全状态：正在安全加固中，尚不可用于日常使用。**
> 当前版本存在多个已记录的严重安全缺陷（P0-1 ~ P0-7），包括接口无认证、路径穿越、文件传输明文、存储型 XSS 等。
> **请勿在真实局域网中运行，也不要对外分发。** 修复进度见 [docs/PROGRESS.md](docs/PROGRESS.md)，完整评审见 [docs/P0_REVIEW.md](docs/P0_REVIEW.md)。

局域网内的即时通信与文件传输工具。**无注册、无中心服务器**：同一网段的设备通过 UDP 广播自动发现彼此，直连收发消息与文件，数据只在设备之间流动。

## 特性

- 自动发现同网段设备，无需手动配置地址
- 点对点文字消息、文件传输、剪贴板共享
- 支持主题定制与多语言
- 数据保存在本地 SQLite，无云端依赖

## 支持平台

| 平台 | 形态 | 状态 |
| --- | --- | --- |
| Linux | 桌面应用（Tauri v2） | 构建脚本已就绪，**未验证** |
| Windows x64 | 桌面应用 + NSIS/MSI 安装包 | 构建脚本已就绪，**未验证** |
| Windows ARM64 | 桌面应用 + NSIS/MSI 安装包 | **本机实测通过**（NSIS + MSI） |
| Android | Tauri v2 移动端 | 构建流程未验证，暂不支持发布 |
| 服务器 | 独立 Web 服务端（`lanchat-web`，Axum） | 可构建，接口尚未加固 |

## 从源码构建

前置依赖与全部命令见 **[docs/BUILD.md](docs/BUILD.md)**。最快路径：

```bash
# 桌面端
cd src-tauri && cargo build --release --bin lanchat --features desktop

# Web 服务端
cd src-tauri && cargo build --release --bin lanchat-web --features web --no-default-features

# Windows ARM64 安装包（NSIS）
cd src-tauri && cargo tauri build --target aarch64-pc-windows-msvc --bundles nsis
```

前端无构建步骤：`src/` 目录本身就是产物（`tauri.conf.json` 中 `frontendDist: "../src"`），不需要 Node.js。

CI 配置见 [.github/workflows/build.yml](.github/workflows/build.yml)（构建）与 [.github/workflows/release.yml](.github/workflows/release.yml)（tag 触发发布）。

## 项目文档

| 文档 | 内容 |
| --- | --- |
| [AGENTS.md](AGENTS.md) | 仓库导航、代码规范、安全不变量，**贡献前必读** |
| [docs/PROGRESS.md](docs/PROGRESS.md) | 当前阶段与 P0 修复进度 |
| [docs/P0_REVIEW.md](docs/P0_REVIEW.md) | 安全评审报告与全部待修问题 |
| [docs/BUILD.md](docs/BUILD.md) | 构建、打包与验证说明 |
| [docs/DEVELOPMENT_PLAN.md](docs/DEVELOPMENT_PLAN.md) | 分阶段开发计划与开放决策 |
| [docs/DEVICE_AUTH_DESIGN.md](docs/DEVICE_AUTH_DESIGN.md) | 设备身份与认证模型设计 |

## 许可证与版权

**本仓库目前尚未包含 `LICENSE` 文件，版权归属待确认。**

上游项目声明为 MIT，但本仓库的版权人与许可证文本尚未最终确认，因此暂不填写具体版权人，也不提供 `LICENSE` 文件。在其明确之前，本仓库不应被视为可按 MIT 条款使用。详见 [docs/LICENSE_STATUS.md](docs/LICENSE_STATUS.md)。

## 来源与致谢

本项目基于 **cap153** 的开源项目 [LANChat](https://github.com/cap153/LANChat) 二次开发：

- 原作者：**cap153**，原仓库：<https://github.com/cap153/LANChat>
- 本仓库是**独立的二次开发发布版本**，保留上游的原始提交历史，但**不向上游提交 PR**；上游的改动、发布、支持均与本仓库无关。

感谢原作者构建了这个项目的基础。
