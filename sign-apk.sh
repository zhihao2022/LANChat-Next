#!/bin/bash

# export RANLIB=$ANDROID_HOME/ndk/26.1.10909125/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-ranlib && cargo tauri android build --target aarch64 2>&1 | tail -30
#
# APK 签名脚本

KEYSTORE="${LANCHAT_KEYSTORE:-lanchat-release.keystore}"
KEYSTORE_ALIAS="${LANCHAT_KEYSTORE_ALIAS:-lanchat}"
APK_UNSIGNED="src-tauri/gen/android/app/build/outputs/apk/universal/release/app-universal-release-unsigned.apk"
APK_SIGNED="lanchat-aarch64.apk"

# S9：签名口令只从环境变量读取（CI 走 secret），禁止硬编码。
# 本地开发可用 `export LANCHAT_STOREPASS=... LANCHAT_KEYPASS=...` 后运行。
STOREPASS="${LANCHAT_STOREPASS:-}"
KEYPASS="${LANCHAT_KEYPASS:-}"

echo "=== LANChat APK 签名工具 ==="
echo ""

if [ -z "$STOREPASS" ] || [ -z "$KEYPASS" ]; then
    echo "❌ 缺少签名口令环境变量 LANCHAT_STOREPASS / LANCHAT_KEYPASS"
    echo "   本地: export LANCHAT_STOREPASS=... LANCHAT_KEYPASS=..."
    echo "   CI:   通过 GitHub secret 注入（如 ANDROID_STOREPASS / ANDROID_KEYPASS）"
    exit 1
fi

# 检查是否存在密钥库
if [ ! -f "$KEYSTORE" ]; then
    echo "密钥库不存在，正在创建..."
    echo ""
    keytool -genkey -v \
        -keystore "$KEYSTORE" \
        -alias "$KEYSTORE_ALIAS" \
        -keyalg RSA \
        -keysize 2048 \
        -validity 10000 \
        -storepass "$STOREPASS" \
        -keypass "$KEYPASS" \
        -dname "CN=LANChat-Next, OU=Dev, O=LANChat-Next, L=City, S=State, C=CN"

    if [ $? -ne 0 ]; then
        echo "❌ 密钥库创建失败"
        exit 1
    fi

    echo "✓ 密钥库创建成功: $KEYSTORE"
    echo ""
fi

# 检查 unsigned APK 是否存在
if [ ! -f "$APK_UNSIGNED" ]; then
    echo "❌ 找不到未签名的 APK: $APK_UNSIGNED"
    echo "请先运行: cargo tauri android build"
    exit 1
fi

echo "正在签名 APK..."
echo "输入文件: $APK_UNSIGNED"
echo "输出文件: $APK_SIGNED"
echo ""

# 使用 apksigner 签名（Android SDK 自带）
APKSIGNER="$ANDROID_HOME/build-tools/$(ls $ANDROID_HOME/build-tools | tail -1)/apksigner"

if [ ! -f "$APKSIGNER" ]; then
    echo "❌ 找不到 apksigner 工具"
    echo "请确保已安装 Android SDK build-tools"
    exit 1
fi

# 签名 APK
$APKSIGNER sign \
    --ks "$KEYSTORE" \
    --ks-key-alias "$KEYSTORE_ALIAS" \
    --ks-pass "pass:$STOREPASS" \
    --key-pass "pass:$KEYPASS" \
    --out "$APK_SIGNED" \
    "$APK_UNSIGNED"

if [ $? -ne 0 ]; then
    echo "❌ APK 签名失败"
    exit 1
fi

echo ""
echo "✓ APK 签名成功！"
echo ""
echo "签名后的 APK: $APK_SIGNED"
echo "文件大小: $(du -h $APK_SIGNED | cut -f1)"
echo ""
echo "现在可以安装到设备："
echo "  adb install $APK_SIGNED"
echo ""
echo "或者直接推送到设备："
echo "  adb push $APK_SIGNED /sdcard/Download/"
