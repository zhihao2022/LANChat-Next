#!/usr/bin/env bash
# LANChat-Next —— 模拟器运行时冒烟门禁
#
# 由 .github/workflows/android-emulator.yml 的 reactivecircus/android-emulator-runner
# 在已启动的 x86_64 / API 34 模拟器内调用。此脚本 *不* 负责构建或签名 APK，
# 只负责：安装 → 启动 → 进程存活 → UI 渲染 → 重启 → 设置面板 → logcat 致命扫描。
#
# 任何断言失败都会打印 "SMOKE FAIL: ..." 并以非 0 退出，从而阻断发布。
# 不使用 `|| true`，不静默跳过检查。
#
# 输入（环境变量，均有默认值）：
#   TEST_APK        待安装的（已签名 debug）x86_64 APK 绝对路径
#   TEST_PACKAGE    应用包名，默认 com.lanchat.next
#   SMOKE_ARTIFACTS 诊断产物输出目录
#   ALIVE_SECONDS   进程存活观察窗口秒数，默认 45

set -euo pipefail

PKG="${TEST_PACKAGE:-com.lanchat.next}"
APK="${TEST_APK:?ERROR: TEST_APK must point to the signed x86_64 test APK}"
ART="${SMOKE_ARTIFACTS:-android-smoke-artifacts}"
ALIVE_SECONDS="${ALIVE_SECONDS:-45}"
# 模拟器环境噪声兜底：GMS 被 lmkd 强杀时，Android 会连带杀死依赖其
# FontsProvider 的应用（WebView 的 downloadable fonts）。允许在 *精确匹配*
# 该 logcat 签名时重启；命中真实崩溃仍一律失败（见 assert_alive_for /
# ensure_foreground）。该连带 kill 可能在冒烟序列的任意时刻发生（曾发生在
# 存活窗口刚结束、UI dump 之前），因此除存活窗口外，每个依赖前台的断言前
# 都要调用 ensure_foreground。
GMS_KILL_RETRIES=2

mkdir -p "$ART"

# ---------------------------------------------------------------------------
# 致命日志模式清单（大小写不敏感匹配）。只用高置信度崩溃标记：
#  - Java/Kotlin 致命异常：FATAL EXCEPTION / E AndroidRuntime:
#  - JNI 加载失败：UnsatisfiedLinkError
#  - Rust panic：panicked at / thread 'main' panicked / Rust panic
#  - native crash：F DEBUG（tombstone 头）/ libc: Fatal signal / SIGSEGV / SIGABRT
# 刻意移除宽泛的 java\.lang\. / AndroidRuntime / kotlin\. / PANIC：它们会匹配
# system_server、GMS、StrictMode 以及我们主动调用的 monkey/uiautomator 正常启动
# 日志，曾在本门禁造成 727 条误报。若将来出现良性日志触发，请精确化清单，
# 不要删除整类检查。
# ---------------------------------------------------------------------------
FATAL_PATTERN='FATAL EXCEPTION|E AndroidRuntime:|UnsatisfiedLinkError|panicked at|thread .main. panicked|Rust panic|F DEBUG|libc: Fatal signal|SIGSEGV|SIGABRT|abort\(\)'
# 本应用自身 ANR 同视为致命：进程存活但主线程不响应是真实缺陷，必须失败。
# 启动器/System UI 的 ANR 不在此列，由 dismiss_system_anr 做环境性处置。
FATAL_PATTERN="${FATAL_PATTERN}|ANR in ${PKG//./\\.}"

info() { echo "[smoke] $*"; }
pass() { echo "SMOKE PASS: $*"; }
manual() { echo "SMOKE MANUAL: $*"; }

# 失败收尾：无论成功失败都落盘 logcat；失败时额外抓截图与 UI dump。
finalize() {
  local code="$1"
  set +e
  adb logcat -d > "$ART/logcat-final.txt" 2>&1
  if [ "$code" -ne 0 ]; then
    adb shell screencap -p /sdcard/lanchat-smoke-fail.png >/dev/null 2>&1
    adb pull /sdcard/lanchat-smoke-fail.png "$ART/screenshot-fail.png" >/dev/null 2>&1
    adb shell uiautomator dump /sdcard/lanchat-smoke-fail.xml >/dev/null 2>&1
    adb pull /sdcard/lanchat-smoke-fail.xml "$ART/uiautomator-fail.xml" >/dev/null 2>&1
    echo "Diagnostics written to $ART" >&2
  fi
  exit "$code"
}

fail() {
  echo "SMOKE FAIL: $*" >&2
  finalize 1
}

# 返回当前进程 pid（取 pidof 第一个）；没有进程则输出空串，且始终返回 0。
get_pid() {
  local out
  if out="$(adb shell pidof "$PKG" 2>/dev/null | tr -d '\r\n' | awk 'NR==1 {print $1}')"; then
    echo "$out"
  else
    echo ""
  fi
}

# 等待进程出现，最多 timeout 秒；出现则回显 pid 并成功返回。
wait_for_pid() {
  local timeout="$1"
  local deadline=$((SECONDS + timeout))
  local pid
  while [ "$SECONDS" -lt "$deadline" ]; do
    pid="$(get_pid)"
    if [ -n "$pid" ]; then
      echo "$pid"
      return 0
    fi
    sleep 1
  done
  return 1
}

# 精确匹配 GMS 连带 kill 签名：模拟器 logcat 洪泛可达 ~1200 行/秒（2026-12-11
# 实测：重启后进程被连带 kill，1.3s 后判定重试时原 -t 300 尾窗已冲过签名行，
# 门禁误判失败）。改为全量 dump 到临时文件（同时避免 grep -q 提前关闭管道时
# adb/logcat 的 SIGPIPE 与 pipefail 干扰判定），并按已消失进程的 pid 精确匹配
# "Killing <pid>:<pkg> ... FontsProvider in dying proc"。pid 维度保证不会误吞
# 其他进程或早先阶段无关的 kill 行；pid 未知时退回通用签名匹配。
gms_fonts_kill_found() {
  local dead_pid="${1:-}"
  local tmp="$ART/logcat-check.txt"
  adb logcat -d > "$tmp" 2>/dev/null || return 1
  if [ -n "$dead_pid" ]; then
    grep -q "Killing ${dead_pid}:.*depends on provider com.google.android.gms/.fonts.provider.FontsProvider in dying proc" "$tmp"
  else
    grep -q 'depends on provider com.google.android.gms/.fonts.provider.FontsProvider in dying proc' "$tmp"
  fi
}

# 在 secs 秒内持续确认进程存活；一旦消失立即失败。
assert_alive_for() {
  local secs="$1"
  local deadline=$((SECONDS + secs))
  local current_pid="" last_pid=""
  while [ "$SECONDS" -lt "$deadline" ]; do
    current_pid="$(get_pid)"
    if [ -n "$current_pid" ]; then
      last_pid="$current_pid"
    fi
    if [ -z "$current_pid" ]; then
      # 环境噪声兜底：仅当 logcat 明确出现该 pid 的 FontsProvider 连带 kill 行
      # （GMS 被系统杀死，WebView 依赖其字体提供器被连带 kill）且尚未用掉
      # 重试次数时，才重启一次；任何真实崩溃仍然 fail。
      if [ "$GMS_KILL_RETRIES" -gt 0 ] && gms_fonts_kill_found "$last_pid"; then
        GMS_KILL_RETRIES=$((GMS_KILL_RETRIES - 1))
        info "ENVIRONMENTAL KILL: $PKG was killed as a GMS FontsProvider dependency (emulator artifact, not an app crash); relaunching (retries left: $GMS_KILL_RETRIES)"
        launch_app
        if ! wait_for_pid 30 >/dev/null; then
          fail "$PKG did not come back after relaunch following GMS environmental kill"
        fi
        deadline=$((SECONDS + secs))
        continue
      fi
      fail "process $PKG disappeared during the ${secs}s stability window"
    fi
    sleep 2
  done
}

# 把当前 UI hierarchy dump 到 out；uiautomator 偶发 "could not get idle state"，重试 3 次。
dump_ui() {
  local out="$1" i
  for i in 1 2 3; do
    if adb shell uiautomator dump /sdcard/lanchat-window.xml >/dev/null 2>&1; then
      if adb pull /sdcard/lanchat-window.xml "$out" >/dev/null 2>&1 && [ -s "$out" ]; then
        return 0
      fi
    fi
    sleep 2
  done
  return 1
}

# 系统 ANR 对话框（Pixel Launcher / System UI）环境性干扰处置。
# 实测（Release run 48706525490）：应用启动抢焦点瞬间，launcher 因输入分发
# 超时 ANR（logcat: "ANR in com.google.android.apps.nexuslauncher ... Application
# does not have a focused window"），系统模态对话框使 uiautomator 只返回顶层
# 窗口层级（package=android），掩盖已渲染的应用 UI——截图证实对话框之后应用
# 界面完好且 logcat 无本应用崩溃。仅当 "isn't responding" 文案指向非本应用时
# 点 "Wait" 关闭（不杀任何进程）；文案指向 LANChat 时保持原样，真实应用 ANR
# 必须由后续断言失败。关闭只是恢复被遮挡的观察条件，不跳过、不放宽任何断言。
ANR_DISMISS_BUDGET=3
dismiss_system_anr() {
  local attempts=0 line="" bounds="" responding=""
  local x1="" y1="" x2="" y2="" cx=0 cy=0
  while [ "$ANR_DISMISS_BUDGET" -gt 0 ] && [ "$attempts" -lt 3 ]; do
    attempts=$((attempts + 1))
    if ! dump_ui "$ART/uiautomator-anr-check.xml"; then
      return 0
    fi
    responding=""
    if responding="$(grep -oE 'text="[^"]*(isn.t responding|not responding)[^"]*"' "$ART/uiautomator-anr-check.xml" | sed -n '1p')"; then :; fi
    if [ -z "$responding" ]; then
      return 0
    fi
    if printf '%s' "$responding" | grep -qi 'lanchat'; then
      info "ANR dialog names this app ($responding); NOT dismissing - leaving it to fail assertions"
      return 0
    fi
    line=""
    if line="$(grep -oE '<node[^>]*text="(Wait|等待)"[^>]*>' "$ART/uiautomator-anr-check.xml" | sed -n '1p')"; then :; fi
    if [ -z "$line" ]; then
      return 0
    fi
    bounds=""
    if bounds="$(printf '%s\n' "$line" | grep -oE 'bounds="\[[0-9]+,[0-9]+\]\[[0-9]+,[0-9]+\]"' | sed -n '1p')"; then :; fi
    if [ -z "$bounds" ]; then
      return 0
    fi
    x1="$(printf '%s\n' "$bounds" | sed -E 's/.*\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\].*/\1/')"
    y1="$(printf '%s\n' "$bounds" | sed -E 's/.*\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\].*/\2/')"
    x2="$(printf '%s\n' "$bounds" | sed -E 's/.*\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\].*/\3/')"
    y2="$(printf '%s\n' "$bounds" | sed -E 's/.*\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\].*/\4/')"
    cx=$(( (x1 + x2) / 2 )); cy=$(( (y1 + y2) / 2 ))
    ANR_DISMISS_BUDGET=$((ANR_DISMISS_BUDGET - 1))
    info "ENVIRONMENTAL: system ANR dialog covering UI ($responding); tapping Wait at ($cx,$cy) (dismissals left: $ANR_DISMISS_BUDGET)"
    adb shell input tap "$cx" "$cy"
    sleep 2
  done
  return 0
}

launch_app() {
  # monkey 会拉起 LAUNCHER Activity，不依赖具体 Activity 类名。
  adb shell monkey -p "$PKG" -c android.intent.category.LAUNCHER 1 > "$ART/monkey-launch.txt" 2>&1
}

# 应用当前是否处于前台：进程存活且 resumed activity / 窗口焦点属于本包。
# 两种 dumpsys 来源任一命中即可，兼容不同 Android 版本与 ROM 输出差异。
app_in_foreground() {
  local pid lines
  pid="$(get_pid)"
  [ -n "$pid" ] || return 1
  lines="$(adb shell dumpsys activity activities 2>/dev/null \
    | grep -iE 'mResumedActivity|topResumedActivity|ResumedActivity' || true)"
  if [ -z "$lines" ]; then
    lines="$(adb shell dumpsys window 2>/dev/null \
      | grep -iE 'mCurrentFocus|mFocusedApp' || true)"
  fi
  printf '%s\n' "$lines" | grep -q "$PKG"
}

# 等待应用进入前台，最多 timeout 秒。
wait_for_foreground() {
  local timeout="$1"
  local deadline=$((SECONDS + timeout))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if app_in_foreground; then
      return 0
    fi
    sleep 1
  done
  return 1
}

# 在每个依赖前台的断言前调用：若应用因 GMS FontsProvider 连带 kill 掉出前台，
# 则重启并等待前台恢复。仅精确匹配该 logcat 签名且尚有预算时才重启；真实
# 崩溃不在此吞掉——后续 UI 断言仍会失败并阻断发布。
ensure_foreground() {
  local purpose="$1"
  if wait_for_foreground 6; then
    return 0
  fi
  if [ "$GMS_KILL_RETRIES" -gt 0 ] && gms_fonts_kill_found "${PID2:-${PID:-}}"; then
    GMS_KILL_RETRIES=$((GMS_KILL_RETRIES - 1))
    info "ENVIRONMENTAL KILL before $purpose: $PKG was killed as a GMS FontsProvider dependency (emulator artifact, not an app crash); relaunching (retries left: $GMS_KILL_RETRIES)"
    launch_app
    if ! wait_for_pid 30 >/dev/null; then
      fail "$PKG did not come back after relaunch (before $purpose) following GMS environmental kill"
    fi
    if ! wait_for_foreground 20; then
      fail "$PKG did not return to foreground after relaunch (before $purpose)"
    fi
    return 0
  fi
  # 无 GMS 签名：可能只是前台尚未就绪，再给一次自然等待；若仍不在前台，
  # 由调用方随后的 UI 断言负责失败，不在这里静默跳过。
  wait_for_foreground 12 || true
  return 0
}

info "Waiting for emulator device"
adb wait-for-device

info "Clearing logcat to establish a launch-time window"
if ! adb logcat -c >/dev/null 2>&1; then
  info "logcat clear unavailable (continuing)"
fi

# Android 13+ 通知权限弹窗会挡住 UI 点击，安装后预先授予（best effort，明确提示）。
grant_post_notifications() {
  if adb shell pm grant "$PKG" android.permission.POST_NOTIFICATIONS >/dev/null 2>&1; then
    info "POST_NOTIFICATIONS granted"
  else
    info "POST_NOTIFICATIONS not granted (permission may not be declared; continuing)"
  fi
}

# ---------------------------------------------------------------------------
# 1. 安装
# ---------------------------------------------------------------------------
test -s "$APK" || fail "test APK not found or empty: $APK"
info "Installing $APK"
if ! adb install -r "$APK" > "$ART/adb-install.txt" 2>&1; then
  cat "$ART/adb-install.txt" >&2
  fail "adb install -r failed"
fi
pass "adb install -r succeeded"
grant_post_notifications

# ---------------------------------------------------------------------------
# 2. 启动 + 进程存活
# ---------------------------------------------------------------------------
info "Launching $PKG via monkey"
if ! launch_app; then
  cat "$ART/monkey-launch.txt" >&2
  fail "app launch (monkey) failed"
fi

if ! PID="$(wait_for_pid 30)"; then
  adb logcat -d > "$ART/logcat-launch.txt" 2>&1
  fail "process $PKG never appeared within 30s after launch"
fi
info "Process appeared with pid $PID"
echo "$PID" > "$ART/pid-first.txt"

# 窗口化 logcat：启动后立刻抓取一次，作为启动阶段证据。
adb logcat -d > "$ART/logcat-launch.txt" 2>&1

assert_alive_for "$ALIVE_SECONDS"
pass "process stayed alive for ${ALIVE_SECONDS}s after launch"

# 主界面 dump + GMS 连带 kill 环境恢复：dump 落到 launcher（或 dump 本身失败）
# 且 logcat 精确命中 FontsProvider 连带 kill 签名时，重启应用并重 dump 一次。
# 恢复只解决观察条件（应用被系统误杀后回到前台），断言仍由调用方执行；
# 无签名时直接返回失败，不吞真实故障。kill 可能在 ensure_foreground 成功后、
# dump 完成前落下（beta.7 发布 run 48756155723 实测），故恢复点放在 dump 之后。
dump_main_ui_with_recovery() {
  local purpose="$1"
  ensure_foreground "$purpose"
  dismiss_system_anr
  if dump_ui "$ART/uiautomator-main.xml" && grep -q "$PKG" "$ART/uiautomator-main.xml"; then
    return 0
  fi
  if [ "$GMS_KILL_RETRIES" -gt 0 ] && gms_fonts_kill_found "${PID2:-${PID:-}}"; then
    GMS_KILL_RETRIES=$((GMS_KILL_RETRIES - 1))
    info "ENVIRONMENTAL KILL before $purpose: $PKG was killed as a GMS FontsProvider dependency (emulator artifact, not an app crash); relaunching (retries left: $GMS_KILL_RETRIES)"
    launch_app
    if ! PID="$(wait_for_pid 30)"; then
      return 1
    fi
    ensure_foreground "$purpose (after GMS relaunch)"
    dismiss_system_anr
    dump_ui "$ART/uiautomator-main.xml"
    return $?
  fi
  return 1
}

# ---------------------------------------------------------------------------
# 3. UI 渲染断言（结构 + 已验证的稳定字符串，兼容中/英两种语言）
#    来源：src/index.html 顶部按钮与 src/js/ui.js 的 i18n 字典：
#      zh: 设置 / 添加 / 主题      en: Settings / Add / Theme
# ---------------------------------------------------------------------------
# 存活窗口刚结束时 GMS 连带 kill 可能已把应用打回后台（曾致 UI dump 抓到
# launcher）；launcher 自身 ANR 的系统模态对话框也会遮挡 UI 层级（run
# 48706525490 实测）。dump 前依次确保前台、关闭非本应用的系统对话框；
# 真实崩溃仍由下述断言失败阻断。
if ! dump_main_ui_with_recovery "main UI dump"; then
  fail "uiautomator dump failed or app window not present after GMS recovery check"
fi
grep -q "$PKG" "$ART/uiautomator-main.xml" || fail "app window ($PKG) not present in UI hierarchy"
NODE_COUNT=""
if NODE_COUNT="$(grep -o '<node' "$ART/uiautomator-main.xml" | wc -l)"; then :; fi
[ "$NODE_COUNT" -ge 3 ] || fail "UI hierarchy too small ($NODE_COUNT nodes); main UI did not render"
grep -qiE 'WebView|设置|Settings|添加|Add|主题|Theme' "$ART/uiautomator-main.xml" \
  || fail "no WebView node and no known main-UI text (设置/Settings, 添加/Add, 主题/Theme) in UI dump"
pass "main UI rendered (nodes=$NODE_COUNT, package + WebView/known text present)"

# ---------------------------------------------------------------------------
# 4. 退出/重启断言
# ---------------------------------------------------------------------------
info "Force-stopping and relaunching $PKG"
adb shell am force-stop "$PKG"
sleep 2
if [ -n "$(get_pid)" ]; then
  fail "process $PKG still alive after am force-stop"
fi
if ! launch_app; then
  cat "$ART/monkey-launch.txt" >&2
  fail "relaunch (monkey) failed after force-stop"
fi
if ! PID2="$(wait_for_pid 30)"; then
  adb logcat -d > "$ART/logcat-relaunch.txt" 2>&1
  fail "process $PKG did not come back within 30s after force-stop"
fi
echo "$PID2" > "$ART/pid-second.txt"
assert_alive_for 20
pass "force-stop + relaunch succeeded (pid $PID2 alive)"

# ---------------------------------------------------------------------------
# 5. 基本设置操作：顶部"设置/Settings"按钮是稳定控件（index.html #settings-btn，
#    ui.js initSettings() 点击后显示 #settings-panel）。用 uiautomator bounds 定位
#    并点击，再断言设置面板出现。若辅助功能未暴露该控件，按需求记为 MANUAL。
# ---------------------------------------------------------------------------
# 退出/重启之后再次确保前台，并清掉可能遮挡 dump 的系统 ANR 对话框，
# 避免 GMS 连带 kill / 启动器 ANR 在重启窗口内把应用打回后台或遮挡 UI。
# 重新 dump 主界面（带 GMS 误杀恢复），确保定位设置按钮的 bounds 来自当前前台状态。
if ! dump_main_ui_with_recovery "settings panel"; then
  fail "uiautomator dump failed before settings interaction"
fi
SETTINGS_LINE=""
if SETTINGS_LINE="$(grep -oE '<node[^>]*text="(设置|Settings)"[^>]*>' "$ART/uiautomator-main.xml" | sed -n '1p')"; then :; fi
if [ -n "$SETTINGS_LINE" ]; then
  BOUNDS=""
  if BOUNDS="$(printf '%s\n' "$SETTINGS_LINE" | grep -oE 'bounds="\[[0-9]+,[0-9]+\]\[[0-9]+,[0-9]+\]"' | sed -n '1p')"; then :; fi
  if [ -z "$BOUNDS" ]; then
    manual "settings control found but no bounds in uiautomator dump; settings interaction left to real-device verification"
  else
    X1="$(printf '%s\n' "$BOUNDS" | sed -E 's/.*\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\].*/\1/')"
    Y1="$(printf '%s\n' "$BOUNDS" | sed -E 's/.*\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\].*/\2/')"
    X2="$(printf '%s\n' "$BOUNDS" | sed -E 's/.*\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\].*/\3/')"
    Y2="$(printf '%s\n' "$BOUNDS" | sed -E 's/.*\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\].*/\4/')"
    CX=$(( (X1 + X2) / 2 )); CY=$(( (Y1 + Y2) / 2 ))
    info "Tapping settings control at ($CX,$CY)"
    adb shell input tap "$CX" "$CY"
    # WebView 的无障碍节点在点击后可能短暂为空（dump 中 WebView 为 NAF 且无子节点，
    # 但截图显示设置面板确已打开）。重新 dump 若干次直到面板文字出现，避免瞬时
    # accessibility flakiness 造成误报；断言本身不放宽，仍要求 Save + 设置字段可见。
    SETTINGS_OK=0
    for attempt in 1 2 3 4 5; do
      sleep 2
      if dump_ui "$ART/uiautomator-settings.xml" \
         && grep -qiE '保存|Save' "$ART/uiautomator-settings.xml" \
         && grep -qiE '端口|Port|下载路径|Download|自动下载|Auto' "$ART/uiautomator-settings.xml"; then
        SETTINGS_OK=1
        break
      fi
    done
    if [ "$SETTINGS_OK" -eq 1 ]; then
      pass "settings panel opened via UI tap (save button + settings fields visible)"
    else
      fail "settings panel did not appear after tapping the settings control"
    fi
  fi
else
  manual "settings control text not exposed by uiautomator; settings interaction left to real-device verification"
fi

# ---------------------------------------------------------------------------
# 6. logcat 致命模式扫描
# ---------------------------------------------------------------------------
adb logcat -d > "$ART/logcat-final.txt" 2>&1
# 只扫描本应用进程的日志行（pid 校验 + 包名兜底）：uiautomator 自身进程
# (UiAutomation) 的 accessibility 崩溃（Bad file descriptor，beta.5 发布
# run 48728118752 实测）是测试工具故障而非应用缺陷，全量扫描会误报。
# 本应用的 Java 致命异常、Rust panic、native crash 首行都带应用 pid，
# 按 pid 过滤不放松任何本应用断言。
APP_PID_RE=""
for p in "${PID:-}" "${PID2:-}"; do
  if [ -n "$p" ]; then
    APP_PID_RE="${APP_PID_RE:+$APP_PID_RE|}$p"
  fi
done
if [ -n "$APP_PID_RE" ]; then
  grep -E "(^|[[:space:]])(${APP_PID_RE})[[:space:]]|${PKG}" "$ART/logcat-final.txt" > "$ART/logcat-app.txt" || true
else
  grep -E "${PKG}" "$ART/logcat-final.txt" > "$ART/logcat-app.txt" || true
fi
if grep -iEq "$FATAL_PATTERN" "$ART/logcat-app.txt"; then
  grep -iEn "$FATAL_PATTERN" "$ART/logcat-app.txt" > "$ART/fatal-matches.txt" 2>&1
  echo "---- fatal logcat matches ----" >&2
  cat "$ART/fatal-matches.txt" >&2
  fail "fatal pattern found in logcat (see fatal-matches.txt)"
fi
pass "no fatal crash pattern in logcat"

info "All automated runtime checks completed"
finalize 0
