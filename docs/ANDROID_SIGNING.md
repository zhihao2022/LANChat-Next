# Android 签名密钥：轮换记录、备份与恢复

> 最后更新：2026-12-11。本文只记录流程与公开证书指纹，**不含任何私钥或口令**。
> 签名材料本体只存在于两个位置：GitHub Actions Secrets 与维护者离线备份。

## 1. 当前发布密钥（2026-12-11 起）

- 生成方式：维护者本机离线生成（OpenSSL 生成 RSA-2048 自签证书后导出 PKCS12，
  别名 `lanchat`，有效期 10000 天）。私钥从未经过网络中转、Actions Artifact 或日志。
- 证书 DN：`CN=LANChat-Next, OU=LANChat-Next, O=LANChat-Next, L=Unknown, ST=Unknown, C=CN`
- **证书 SHA-256 指纹：`0473ad75d28ce10ec0272d4cbd3ef9e1119f4de4e5912d7b1436b668dd54a4ba`**
- Secrets 更新时间以 `gh secret list` 为准（2026-12-11 已写入四个
  `ANDROID_KEYSTORE_B64` / `ANDROID_STOREPASS` / `ANDROID_KEYPASS` / `ANDROID_KEY_ALIAS`）。
  PKCS12 口令语义与 `android.yml` 现有映射一致（store 与 key 同口令）。
- 离线备份：维护者本机仓库外目录（`%USERPROFILE%\LANChat-signing-backup\`，
  ACL 仅当前用户），含 `lanchat-next-release.jks`、`signing-passwords.txt` 与
  `BACKUP_INSTRUCTIONS.txt`。备份须另行复制到加密离线介质（BitLocker USB 或
  AES-256 加密归档），口令存密码管理器，不得只依赖 GitHub Secrets 单点保存。

每次发布后用产物中的 `APKSIGNER_VERIFY.txt` 核对
`Signer #1 certificate SHA-256 digest` 应为上值；不一致即为签名异常，阻断分发。

## 2. 旧密钥作废记录（2026-12-09 生成，2026-12-11 退役）

- 旧证书 SHA-256：`e50d52e03d996eface4a5e5d97c942d64f15b47f5e0424ec7e52c72b20d4bb9d`
  （beta.2 / beta.3 的 `APKSIGNER_VERIFY.txt` 可复核，两版同证同钥）。
- 生成经过：一次性工作流 `generate-android-key.yml` 在 **公开仓库** Actions 中生成
  keystore 与口令，明文写入名为 `android-signing-material` 的 Artifact
  （保留 1 天），维护者下载后转存 GitHub Secrets。该流程共运行两次
  （run `48350242521`、`48358465624`，2026-12-09）；Secrets 于
  2026-12-09T17:14:53Z 写入，与第二次运行时间线吻合。
- 风险判定：日志侧有 `add-mask`，未见口令回显；但公开仓库的 Artifact 在保留
  窗口内可被任意已登录 GitHub 用户下载，**无法排除私钥曾被第三方获取**。
  Artifact 已于 2026-12-11 核查确认过期/删除（按 run 查询返回为空），
  本地工作区与 Git 历史中也无 keystore/signing 文件残留（`.gitignore` 已覆盖）。
  两次运行生成的密钥均按已泄露处置。
- 处置（2026-12-11）：离线生成新密钥并覆盖 Secrets；删除
  `generate-android-key.yml`，禁止再以 CI Artifact 中转任何签名材料。
  旧证书不得再用于签名任何产物；若发现用旧证书签名的分发包，应按不可信处理。

## 3. 对现有 Android 用户的影响

Android 要求覆盖安装与在装版本同签名：**beta.4 起换新签名后，beta.1–beta.3
的安装无法原地升级**，用户须先卸载旧版再安装 beta.4，本地设备身份与聊天
记录会随卸载丢失（beta 阶段用户量小且数据为本地测试数据，安全权衡可接受）。
此限制已写入 beta.4 Release 说明，请勿以 sideload 旧证包绕过。

## 4. 恢复（GitHub Secrets 丢失时）

使用离线备份目录中的 keystore 与口令重置 Secrets（命令细节见备份目录的
`BACKUP_INSTRUCTIONS.txt`，此处不重复敏感操作步骤）：base64 编码 keystore
写入 `ANDROID_KEYSTORE_B64`，口令写入 `ANDROID_STOREPASS` / `ANDROID_KEYPASS`，
别名 `lanchat`。重置后用 `gh secret list` 核对时间戳，并手动触发一次
`Android Build` 工作流验证签名链路（`apksigner verify` 指纹应为第 1 节值）。

## 5. 未来轮换纪律

- 只在本机离线生成（`keytool` 或 OpenSSL 均可，PKCS12 格式、别名 `lanchat`）。
- 通过 `gh secret set --env-file`（临时文件用后删除）或 stdin 写入 Secrets，
  口令不进命令行回显、不进日志、不进 Artifact、不进 Git。
- 生成当日完成第 1 节的加密离线备份双写，并更新本文指纹与日期。
- 任何“经网络/CI 中转过的私钥”一律视为已泄露，立即按第 2 节流程退役。
