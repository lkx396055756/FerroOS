#!/usr/bin/env bash
# =============================================================================
# F7005MV3 FerroOS 自动构建（默认每 3 天一次）
#
# 直接以本仓库 main 源码编译（已内置 F7005MV3 板型能力、防火墙页面修复与
# OTA 自签公钥），编译 sysupgrade 与 initramfs 固件，逐项门禁校验后发布 release。
#
# 设计要点：
#   - 只跟随本仓库 main 最新 commit；源码与构建配置均无变化时自动跳过（省配额）
#   - 构建间隔闸门：距上次「成功」构建未满 MIN_INTERVAL_DAYS 天即跳过；
#     cron 每天触发以保证失败后次日重试，闸门负责把实际编译压在 3 天一次
#   - 产物多重门禁：fwtool 板型元数据、manifest 关键包、rootfs 权限、私钥泄漏
#   - 固件 Web 页一键 OTA：自签 usign 公钥编入固件，CI 用 OTA_SIGNING_KEY
#     签发 ota/latest.json + .sig 并发布到 main，光猫「检查更新」直接指向
#     最新 release 的 F7005MV3-FerroOS-sysupgrade.bin
#   - dl / ccache / toolchain 缓存经 release asset 往复（首次可回退旧构建仓库）
#   - 源码或构建配置有变化才发布新 release，tag 含源码版本与 commit
#
# 用法（GitHub Actions）：bash tools/f7005mv3/build.sh
#                         （见 .github/workflows/f7005mv3-build.yml）
# 用法（本地）：         INSTALL_DEPS=0 FORCE_BUILD=1 bash tools/f7005mv3/build.sh
# 环境变量：
#   MIN_INTERVAL_DAYS=3   构建间隔天数（默认 3）
#   FORCE_BUILD=1         突破间隔与增量闸门，强制编译
#   OTA_SIGNING_KEY       usign 私钥内容（GitHub Actions Secret；用于签发 OTA 清单）
# =============================================================================
set -euo pipefail
umask 022
export PYTHONDONTWRITEBYTECODE=1
export DEBIAN_FRONTEND=noninteractive

BUILD_DIR="$PWD"
SRC_DIR="$BUILD_DIR"
DEFCONFIG_FILE="$BUILD_DIR/tools/f7005mv3/ferroos-f7005mv3.defconfig"
STATE_RELEASE="build-state"
CACHE_RELEASE="build-cache"
CACHE_FALLBACK_REPO="lkx396055756/F7005MV3-ferroOS"
FORCE_BUILD="${FORCE_BUILD:-0}"
INSTALL_DEPS="${INSTALL_DEPS:-1}"
# 构建间隔闸门：距上次「成功」构建未满 N 天就跳过（cron 仍每天触发，闸门保证精确间隔）
MIN_INTERVAL_DAYS="${MIN_INTERVAL_DAYS:-3}"
LOG="$BUILD_DIR/build-full.log"

exec > >(tee -a "$LOG") 2>&1

on_exit() {
  rc=$?
  if [ "$rc" -ne 0 ]; then
    sleep 2
    {
      echo "exit code: $rc"
      df -h; free -h
      echo "--- 本仓库源码状态 ---"
      git -C "$SRC_DIR" log -1 --format='%H %s' || true
      echo "--- 日志尾部 ---"
      tail -n 400 "$LOG"
    } > "$BUILD_DIR/failure.log" || true
    echo "::error::F7005MV3 daily build failed (exit $rc)，详见 failure.log"
    if [ -n "${GH_TOKEN:-}" ] && [ -n "${GITHUB_REPOSITORY:-}" ]; then
      gh release create "failure-${GITHUB_RUN_NUMBER:-0}-${GITHUB_RUN_ATTEMPT:-1}" \
        "$BUILD_DIR/failure.log" --repo "$GITHUB_REPOSITORY" \
        --title "F7005MV3 build failure ${GITHUB_RUN_NUMBER:-0}" \
        --notes "Build failed; see failure.log（含本仓库 commit 与日志尾部）" || true
    fi
  fi
}
trap on_exit EXIT

step() { echo; echo "===== $1 ====="; }

# ---------------------------------------------------------------------------
step "1/11 构建间隔闸门（每 ${MIN_INTERVAL_DAYS} 天）"
# cron 每天触发，但真正编译每 MIN_INTERVAL_DAYS 天最多一次。
# 判据是「上次成功构建」的时间戳（存 build-state release 的 last-build-epoch.txt），
# 因此：失败不会重置计时（次日自动重试）、手动 force 可随时突破闸门。
SKIP_INTERVAL=0
if [ "$FORCE_BUILD" = "1" ]; then
  echo "FORCE_BUILD=1，跳过间隔闸门"
elif [ -z "${GH_TOKEN:-}" ] || [ -z "${GITHUB_REPOSITORY:-}" ]; then
  echo "本地模式（无 GH_TOKEN/GITHUB_REPOSITORY），跳过间隔闸门"
else
  TMPEPOCH="$(mktemp -d)"
  if gh release download "$STATE_RELEASE" --repo "$GITHUB_REPOSITORY" \
       --pattern 'last-build-epoch.txt' --dir "$TMPEPOCH" 2>/dev/null \
     && [ -s "$TMPEPOCH/last-build-epoch.txt" ]; then
    LAST_EPOCH="$(tr -d '[:space:]' < "$TMPEPOCH/last-build-epoch.txt")"
    if printf '%s' "$LAST_EPOCH" | grep -Eq '^[0-9]+$'; then
      NOW_EPOCH="$(date -u +%s)"
      ELAPSED=$(( NOW_EPOCH - LAST_EPOCH ))
      NEED=$(( MIN_INTERVAL_DAYS * 86400 ))
      if [ "$ELAPSED" -ge 0 ] && [ "$ELAPSED" -lt "$NEED" ]; then
        LEFT_H=$(( (NEED - ELAPSED + 3599) / 3600 ))
        echo "距上次成功构建 $(( ELAPSED / 86400 )) 天 $(( (ELAPSED % 86400) / 3600 )) 小时，"
        echo "未满 ${MIN_INTERVAL_DAYS} 天（约 ${LEFT_H} 小时后可构建），跳过本次构建。"
        SKIP_INTERVAL=1
      else
        echo "距上次成功构建 $(( ELAPSED / 86400 )) 天，已满足 ${MIN_INTERVAL_DAYS} 天间隔，继续构建。"
      fi
    else
      echo "last-build-epoch.txt 内容非法（'$LAST_EPOCH'），忽略闸门继续构建。"
    fi
  else
    echo "无 build-state 时间戳（首次运行或状态缺失），继续构建。"
  fi
  rm -rf "$TMPEPOCH"
fi
if [ "$SKIP_INTERVAL" = "1" ]; then
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    echo "距上次成功构建未满 ${MIN_INTERVAL_DAYS} 天，本次跳过（不编译、不发布）。" \
      >> "$GITHUB_STEP_SUMMARY"
  fi
  trap - EXIT
  exit 0
fi

# ---------------------------------------------------------------------------
step "2/11 环境依赖（INSTALL_DEPS=${INSTALL_DEPS}）"
if [ "$INSTALL_DEPS" = "1" ]; then
  sudo rm -rf /usr/share/dotnet /opt/ghc /usr/local/lib/android /opt/hostedtoolcache/CodeQL || true
  sudo apt-get clean || true
  sudo apt-get update
  sudo apt-get install -y --no-install-recommends \
    ack antlr3 asciidoc autoconf automake autopoint binutils bison build-essential \
    bzip2 ccache clang cmake cpio curl device-tree-compiler file flex gawk gettext \
    git gnutls-dev gperf haveged help2man intltool kmod libelf-dev libglib2.0-dev \
    libgmp3-dev libltdl-dev libmpc-dev libmpfr-dev libncurses-dev libpython3-dev \
    libreadline-dev libssl-dev libtool libyaml-dev libz-dev lld llvm mkisofs \
    ninja-build openssl p7zip p7zip-full patch pkgconf python3 python3-nacl \
    libjson-c-dev python3-pip python3-ply python3-docutils python3-pyelftools \
    qemu-utils re2c rsync scons squashfs-tools subversion swig texinfo uglifyjs \
    upx-ucl unzip wget xmlto xxd xz-utils zlib1g-dev zstd
  curl -fsSL -o /tmp/go.tgz https://go.dev/dl/go1.24.6.linux-amd64.tar.gz
  sudo tar -C /usr/local -xzf /tmp/go.tgz
  export PATH="/usr/local/go/bin:$HOME/.cargo/bin:$PATH"
  go version
  if ! command -v rustup >/dev/null 2>&1; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
    export PATH="$HOME/.cargo/bin:$PATH"
  fi
  rustup target add aarch64-unknown-linux-musl
  # 6.6.0+ 内置 #![no_std] 内核 Rust 引擎（ferro-kcore），需 no_std 目标
  rustup target add aarch64-unknown-none-softfloat
else
  export PATH="/usr/local/go/bin:$HOME/.cargo/bin:$PATH"
  echo "跳过依赖安装（本地/已预装环境）"
fi

# ---------------------------------------------------------------------------
step "3/11 读取本仓库 main 源码版本"
UPSTREAM_COMMIT="$(git -C "$SRC_DIR" rev-parse HEAD)"
UPSTREAM_SHORT="$(git -C "$SRC_DIR" rev-parse --short HEAD)"
UPSTREAM_VER="$(git -C "$SRC_DIR" describe --tags --abbrev=7 HEAD 2>/dev/null || echo "main-$UPSTREAM_SHORT")"
PATCH_HASH="$(sha256sum "$DEFCONFIG_FILE" "$BUILD_DIR/tools/f7005mv3/build.sh" | sha256sum | awk '{print $1}')"
echo "源码 commit:  $UPSTREAM_COMMIT"
echo "源码版本:     $UPSTREAM_VER"
echo "构建配置指纹: $PATCH_HASH"

# OTA 版本/序号：前两段跟随本仓库源码 tag 的 major.minor，
# 第三段与 release_sequence 均取 main 分支当前 ota/latest.json 的值 +1，
# 保证每次成功构建严格高于线上版本，避免 GITHUB_RUN_NUMBER 跳号或重跑导致同号撞车，
# 满足 zte-ota 的 SemVer 与 /rom/etc/zwrt_sequence 防回滚门禁。
OTA_RUN="${GITHUB_RUN_NUMBER:-1}"
RELEASE_TAG="daily-$(date -u +%Y%m%d)-$UPSTREAM_SHORT-r${OTA_RUN}"
UPSTREAM_MAJOR_MINOR="$(printf '%s\n' "$UPSTREAM_VER" | sed -nE 's/^v?([0-9]+\.[0-9]+)([.-]|$).*/\1/p' | head -n 1)"
if [ -z "$UPSTREAM_MAJOR_MINOR" ]; then
  echo "::warning::无法从源码版本 '$UPSTREAM_VER' 解析 major.minor，回退使用 6.6"
  UPSTREAM_MAJOR_MINOR="6.6"
fi

OTA_NEXT="$(python3 - "${GITHUB_REPOSITORY:-}" "$UPSTREAM_MAJOR_MINOR" "$OTA_RUN" <<'PY'
import base64, json, subprocess, sys, urllib.request
repo, major_minor, run_no = sys.argv[1:4]

def sem_tuple(raw):
    parts = [int(x) for x in str(raw).strip().lstrip("vV").split(".")]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])

raw = ""
if repo:
    try:
        b64 = subprocess.check_output(
            ["gh", "api", f"repos/{repo}/contents/ota/latest.json", "--jq", ".content"],
            stderr=subprocess.DEVNULL, text=True, timeout=20).strip()
        raw = base64.b64decode(b64).decode("utf-8")
    except Exception:
        try:
            with urllib.request.urlopen(
                f"https://raw.githubusercontent.com/{repo}/main/ota/latest.json", timeout=20) as r:
                raw = r.read().decode("utf-8")
        except Exception:
            raw = ""
try:
    stable = json.loads(raw)["channels"]["stable"]
    seq = int(stable["release_sequence"])
    last = sem_tuple(stable["version"])
    mm = tuple(int(x) for x in major_minor.split("."))
    nxt = (mm[0], mm[1], last[2] + 1)
    if nxt <= last:
        nxt = (last[0], last[1], last[2] + 1)
except Exception:
    seq, nxt = 100000, (tuple(int(x) for x in major_minor.split("."))[0],
                        tuple(int(x) for x in major_minor.split("."))[1], 1)
print(f"{seq + 1} {'.'.join(map(str, nxt))}")
PY
)" || {
  echo "::warning::读取线上 ota/latest.json 失败，回退按运行号生成版本"
  OTA_NEXT="$((100000 + OTA_RUN)) ${UPSTREAM_MAJOR_MINOR}.${OTA_RUN}"
}
OTA_SEQ="$(printf '%s\n' "$OTA_NEXT" | awk '{print $1}')"
OTA_VER="$(printf '%s\n' "$OTA_NEXT" | awk '{print $2}')"
echo "OTA 版本:     $OTA_VER (sequence=$OTA_SEQ，上游段=$UPSTREAM_MAJOR_MINOR)"
echo "发布 tag:     $RELEASE_TAG"

# ---------------------------------------------------------------------------
step "4/11 增量检查（源码与构建配置均无变化则跳过）"
LAST_COMMIT=""
LAST_PATCH=""
TMPSTATE="$(mktemp -d)"
if [ -n "${GH_TOKEN:-}" ] && [ -n "${GITHUB_REPOSITORY:-}" ]; then
  if gh release download "$STATE_RELEASE" --repo "$GITHUB_REPOSITORY" \
       --pattern 'last-commit.txt' --dir "$TMPSTATE" 2>/dev/null; then
    LAST_COMMIT="$(tr -d '[:space:]' < "$TMPSTATE/last-commit.txt")"
  fi
  gh release download "$STATE_RELEASE" --repo "$GITHUB_REPOSITORY" \
       --pattern 'patch-hash.txt' --dir "$TMPSTATE" 2>/dev/null && \
    LAST_PATCH="$(tr -d '[:space:]' < "$TMPSTATE/patch-hash.txt")" || true
fi
if [ "$FORCE_BUILD" != "1" ] && [ "$LAST_COMMIT" = "$UPSTREAM_COMMIT" ] \
     && [ -n "$LAST_PATCH" ] && [ "$LAST_PATCH" = "$PATCH_HASH" ]; then
  echo "源码 ($UPSTREAM_SHORT) 与构建配置均无变化，跳过本次构建。"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    echo "本仓库 main 仍在 \`$UPSTREAM_SHORT\`（$UPSTREAM_VER），构建配置未变，今日无新构建。" \
      >> "$GITHUB_STEP_SUMMARY"
  fi
  trap - EXIT
  exit 0
fi

# ---------------------------------------------------------------------------
step "5/11 配置并安装 defconfig"
cd "$SRC_DIR"
# 全新 checkout 必须先初始化 feeds，否则 feeds 包元数据缺失，
# make defconfig 会静默丢弃相关包配置（如 zte-pon-runtime）
./scripts/feeds update -a
./scripts/feeds install -a
# 将递增的 OTA 版本/序号写入镜像 /rom/etc/，供设备端 zte-ota 比对；
# /rom/etc/zwrt_build 由 zte-core 自动写入源码 commit SHA，不在此重复创建。
BASE_ETC="$SRC_DIR/target/linux/zte/zx279133/base-files/etc"
printf '%s\n' "$OTA_VER" > "$BASE_ETC/zwrt_version"
printf '%s\n' "$OTA_SEQ" > "$BASE_ETC/zwrt_sequence"

cp "$DEFCONFIG_FILE" .config
# 版本号跟随上游（defconfig 中的静态值仅作兜底）
sed -i '/^CONFIG_VERSION_CODE=/d' .config
printf 'CONFIG_VERSION_CODE="FerroOS-%s-f7005mv3"\n' "$UPSTREAM_VER" >> .config
if command -v go >/dev/null 2>&1; then
  printf 'CONFIG_GOLANG_EXTERNAL_BOOTSTRAP_ROOT="%s"\n' "$(go env GOROOT)" >> .config
fi
echo 'CONFIG_CCACHE=y' >> .config
make defconfig

fail_cfg() { echo "::error::配置门禁失败: $1"; exit 1; }
for k in \
  CONFIG_TARGET_zte=y \
  CONFIG_TARGET_zte_zx279133=y \
  CONFIG_TARGET_zte_zx279133_DEVICE_zte_f7005mv3=y \
  CONFIG_PACKAGE_zte-core=y \
  CONFIG_PACKAGE_ferro-web=y \
  CONFIG_PACKAGE_zte-pon-runtime=y \
  CONFIG_PACKAGE_zte-pon-tools=y \
  CONFIG_PACKAGE_kmod-zte-direct-ge=y \
  CONFIG_PACKAGE_kmod-usb-storage=y \
  CONFIG_PACKAGE_kmod-i2c-gpio=y \
  CONFIG_PACKAGE_i2c-tools=y \
  CONFIG_PACKAGE_shadow-chpasswd=y \
  CONFIG_PACKAGE_shadow-passwd=y \
  CONFIG_PACKAGE_kmod-nft-bridge=y \
  CONFIG_PACKAGE_kmod-fs-vfat=y \
  CONFIG_PACKAGE_kmod-fs-exfat=y \
  CONFIG_PACKAGE_tc-tiny=y \
  CONFIG_PACKAGE_kmod-sched-core=y; do
  grep -Fxq "$k" .config || fail_cfg "缺少 $k"
done
# 重型/无关套件不得被拉回（F7005MV3 无 Wi-Fi/FTTR/Mini-OLT）
if grep -Eq '^CONFIG_PACKAGE_(kmod-zte-zx279201|zte-miniolt|zte-fttrd|kmod-mt7996e|zte-wifi7-runtime)=[ym]$' .config; then
  fail_cfg "排除项被依赖拉回"
fi
echo "配置门禁通过"

# ---------------------------------------------------------------------------
step "6/11 恢复构建缓存（dl / ccache / toolchain）"
export CCACHE_DIR="$BUILD_DIR/.ccache"
mkdir -p dl "$CCACHE_DIR"
if [ -n "${GH_TOKEN:-}" ] && [ -n "${GITHUB_REPOSITORY:-}" ]; then
  # 优先本仓库缓存；首次迁移时回退到旧构建仓库，避免重新下载全部源码包
  restore_cache() {
    local pat="$1" dir="$2" label="$3" src=""
    for src in "$GITHUB_REPOSITORY" "$CACHE_FALLBACK_REPO"; do
      if gh release download "$CACHE_RELEASE" --repo "$src" \
           --pattern "$pat" --dir "$dir" 2>/dev/null; then
        echo "$label: 来自 $src"
        return 0
      fi
    done
    echo "无 $label 缓存"
    return 1
  }
  T_DL="$(mktemp -d)"; T_CC="$(mktemp -d)"; T_ST="$(mktemp -d)"
  restore_cache 'dl-cache.tar' "$T_DL" 'dl' && \
    tar -xf "$T_DL/dl-cache.tar" -C dl && echo "dl 大小: $(du -sh dl | cut -f1)" || true
  restore_cache 'ccache.tar.zst' "$T_CC" 'ccache' && \
    tar --zstd -xf "$T_CC/ccache.tar.zst" -C "$CCACHE_DIR" && \
    echo "ccache 大小: $(du -sh "$CCACHE_DIR" | cut -f1)" || true
  restore_cache 'staging-cache.tar.zst' "$T_ST" 'toolchain' && \
    tar --zstd -xf "$T_ST/staging-cache.tar.zst" -C . && \
    echo "toolchain 缓存已恢复" || true
  rm -rf "$T_DL" "$T_CC" "$T_ST"
else
  echo "本地构建：跳过缓存恢复"
fi
ccache -M 5G || true

# ---------------------------------------------------------------------------
step "7/11 下载源码包"
make -j4 download

# ---------------------------------------------------------------------------
step "8/11 编译固件"
df -h .; free -h
jobs="$(nproc)"
make -j"$jobs" || make -j1 V=s

# ---------------------------------------------------------------------------
step "9/11 产物门禁校验"
cd "$BUILD_DIR"
bin="$SRC_DIR/bin/targets/zte/zx279133"
ls -l "$bin"
OUT="out-f7005mv3"
rm -rf "$OUT"; mkdir -p "$OUT"
cp "$bin"/*f7005mv3*squashfs-sysupgrade.bin "$OUT/F7005MV3-FerroOS-sysupgrade.bin"
cp "$bin"/*f7005mv3*initramfs*.itb "$OUT/F7005MV3-FerroOS-initramfs.itb"
cp "$bin"/*f7005mv3*.manifest "$OUT/F7005MV3-FerroOS.manifest"

fail_gate() { echo "::error::产物门禁失败: $1"; exit 1; }

# 8.1 fwtool 元数据必须指向 F7005MV3
"$SRC_DIR/staging_dir/host/bin/fwtool" -i /tmp/fw.meta "$OUT/F7005MV3-FerroOS-sysupgrade.bin"
grep -Eq 'zte,(zxhn-)?f7005mv3' /tmp/fw.meta || fail_gate "fwtool 元数据缺少 F7005MV3 板型"
cat /tmp/fw.meta

# 8.2 manifest 关键包：PON 光信息链路 + LAN2-4 直连 GE + USB 存储 + 首次配置/防火墙/U 盘支持
for p in ferro-web zte-core zte-pon-runtime zte-pon-tools kmod-zte-direct-ge kmod-usb-storage kmod-i2c-gpio \
	shadow-chpasswd shadow-passwd kmod-nft-bridge kmod-fs-vfat kmod-fs-exfat tc-tiny kmod-sched-core; do
  grep -q "^$p " "$OUT/F7005MV3-FerroOS.manifest" || fail_gate "manifest 缺少 $p"
done
# 8.3 rootfs 权限门禁（setgid / 770 目录曾导致无法启动）
if find "$SRC_DIR"/build_dir/target-*/root-* -perm -2000 | grep -q .; then
  fail_gate "rootfs 存在 setgid 条目"
fi
if find "$SRC_DIR"/build_dir/target-*/root-* -type d -perm 770 | grep -q .; then
  fail_gate "rootfs 存在 770 权限目录"
fi
# 8.4 私钥泄漏检查
if grep -rqa 'PRIVATE KEY' "$OUT"; then fail_gate "产物泄漏私钥"; fi
# 8.5 哈希清单
( cd "$OUT" && sha256sum F7005MV3-FerroOS-* > SHA256SUMS.txt && cat SHA256SUMS.txt )
echo "产物门禁全部通过"

# ---------------------------------------------------------------------------
step "10/11 生成并验签 OTA 清单（固件 Web 页一键更新）"
OTA_DIR="$BUILD_DIR/out-ota"
rm -rf "$OTA_DIR"; mkdir -p "$OTA_DIR"
FW_BIN="$OUT/F7005MV3-FerroOS-sysupgrade.bin"
FW_SHA="$(sha256sum "$FW_BIN" | awk '{print $1}')"
FW_SIZE="$(wc -c < "$FW_BIN" | tr -d ' ')"
FW_URL="https://github.com/${GITHUB_REPOSITORY:-lkx396055756/FerroOS}/releases/download/${RELEASE_TAG}/F7005MV3-FerroOS-sysupgrade.bin"
OTA_EXPIRES=$(( $(date -u +%s) + 31536000 ))
OTA_NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

python3 - "$OTA_DIR/latest.json" "$OTA_VER" "$OTA_SEQ" "$UPSTREAM_COMMIT" \
    "$OTA_EXPIRES" "$OTA_NOW" "$FW_URL" "$FW_SHA" "$FW_SIZE" <<'PY'
import json, sys
path, ver, seq, build_id, expires, now, url, sha, size = sys.argv[1:]
manifest = {
    "schema": "zwrt-ota-manifest/v1",
    "generated_at": now,
    "channels": {
        "stable": {
            "release_sequence": int(seq),
            "expires_at": int(expires),
            "build_id": build_id,
            "version": ver,
            "published_at": now,
            "notes": "F7005MV3 self-hosted FerroOS build; signed by repository OTA key.",
            "min_version": "1.0.0",
            "boards": {
                "zte,f7005mv3": {
                    "filename": "F7005MV3-FerroOS-sysupgrade.bin",
                    "size": int(size),
                    "sha256": sha,
                    "compat_version": "1.0",
                    "url": url,
                }
            },
        },
        "beta": None,
    },
}
with open(path, "w", encoding="utf-8") as f:
    json.dump(manifest, f, ensure_ascii=False, indent=2)
    f.write("\n")
PY

OTA_READY=0
if [ -n "${OTA_SIGNING_KEY:-}" ]; then
  OTA_SEC="$(mktemp)"; chmod 600 "$OTA_SEC"
  printf '%s\n' "$OTA_SIGNING_KEY" > "$OTA_SEC"
  "$SRC_DIR/staging_dir/host/bin/usign" -S \
      -m "$OTA_DIR/latest.json" -s "$OTA_SEC" \
      -x "$OTA_DIR/latest.json.sig" -c "F7005MV3 OTA signature"
  rm -f "$OTA_SEC"
  "$SRC_DIR/staging_dir/host/bin/usign" -V \
      -p "$SRC_DIR/package/zte/zte-core/files/usr/share/zte-ota/keys/release-current.pub" \
      -m "$OTA_DIR/latest.json" -x "$OTA_DIR/latest.json.sig" \
    || fail_gate "OTA 签名与固件内置公钥不匹配（检查 OTA_SIGNING_KEY）"
  echo "OTA 清单已签名，且与固件内置公钥验签通过"
  OTA_READY=1
else
  echo "::warning::未配置 OTA_SIGNING_KEY，跳过签名清单发布；Web 页「检查更新」暂不可用"
fi

# ---------------------------------------------------------------------------
step "11/11 保存缓存并发布 release"
if [ -n "${GH_TOKEN:-}" ] && [ -n "${GITHUB_REPOSITORY:-}" ]; then
  ccache -s || true
  tar -cf /tmp/dl-cache.tar -C "$SRC_DIR/dl" . && echo "dl 缓存: $(du -h /tmp/dl-cache.tar | cut -f1)"
  tar --zstd -cf /tmp/ccache.tar.zst -C "$CCACHE_DIR" . && echo "ccache: $(du -h /tmp/ccache.tar.zst | cut -f1)"
  gh release create "$CACHE_RELEASE" --repo "$GITHUB_REPOSITORY" \
    --title 'Build cache (dl + ccache + toolchain)' \
    --notes 'Auto-updated by tools/f7005mv3/build.sh; not firmware.' 2>/dev/null || true
  tar --zstd -cf /tmp/staging-cache.tar.zst -C "$SRC_DIR/staging_dir" host hostpkg \
    toolchain-aarch64_cortex-a53_gcc-14.3.0_musl 2>/dev/null || true
  gh release upload "$CACHE_RELEASE" /tmp/dl-cache.tar /tmp/ccache.tar.zst \
    /tmp/staging-cache.tar.zst --repo "$GITHUB_REPOSITORY" --clobber \
    || echo '缓存上传失败（非致命）'

  # 状态与固件发布
  echo "$UPSTREAM_COMMIT" > "$BUILD_DIR/last-commit.txt"
  echo "$PATCH_HASH"     > "$BUILD_DIR/patch-hash.txt"
  # 仅成功构建才写时间戳：失败不重置间隔，次日自动重试
  date -u +%s           > "$BUILD_DIR/last-build-epoch.txt"
  gh release create "$STATE_RELEASE" --repo "$GITHUB_REPOSITORY" \
    --title 'Build state' --notes 'Last-built source commit & build hash.' 2>/dev/null || true
  gh release upload "$STATE_RELEASE" "$BUILD_DIR/last-commit.txt" "$BUILD_DIR/patch-hash.txt" \
    "$BUILD_DIR/last-build-epoch.txt" \
    --repo "$GITHUB_REPOSITORY" --clobber || echo '状态上传失败（非致命）'

  tag="$RELEASE_TAG"
  gh release create "$tag" "$OUT"/F7005MV3-FerroOS-sysupgrade.bin \
      "$OUT"/F7005MV3-FerroOS-initramfs.itb "$OUT"/F7005MV3-FerroOS.manifest \
      "$OUT"/SHA256SUMS.txt \
    --repo "$GITHUB_REPOSITORY" \
    --title "F7005MV3 FerroOS $UPSTREAM_VER ($UPSTREAM_SHORT)" \
    --notes "ZTE ZXHN F7005MV3（ZX279133）自动构建（每 ${MIN_INTERVAL_DAYS} 天）。
- 源码: lkx396055756/FerroOS main @ $UPSTREAM_COMMIT（$UPSTREAM_VER）
- 源码已内置：F7005MV3 板型能力（PON 光信息链路 I2C DDM → API → Web、OTA 分区布局硬校验 16 MiB kernel @ 0x00700000 + 233 MiB UBI @ 0x01700000）、6.5/6.6 防火墙页面修复（规则 id 用 option name、清空防火墙页 SSE 订阅、LAN Guard 懒加载）
- 产物门禁: fwtool 板型元数据 / manifest 关键包 / rootfs 权限 / 私钥泄漏 检查全部通过
- 构建配置指纹: $PATCH_HASH
- ⚠️ 未做真机测试。刷机前务必先全片备份并复制到电脑；F7005MV3 无 rescue 分区，中途断电会变砖。"
  echo "已发布 release: $tag"

  if [ "${OTA_READY:-0}" = "1" ]; then
    publish_ota_file() {
      local remote="$1" local_file="$2" msg="$3" b64 existing sha=""
      b64="$(base64 -w0 "$local_file")"
      existing="$(gh api "repos/$GITHUB_REPOSITORY/contents/$remote" \
                    --jq '.sha' 2>/dev/null || true)"
      if printf '%s' "$existing" | grep -Eq '^[0-9a-f]{40}$'; then sha="$existing"; fi
      if [ -n "$sha" ]; then
        gh api -X PUT "repos/$GITHUB_REPOSITORY/contents/$remote" \
          -f message="$msg" -f content="$b64" -f sha="$sha" -f branch=main >/dev/null
      else
        gh api -X PUT "repos/$GITHUB_REPOSITORY/contents/$remote" \
          -f message="$msg" -f content="$b64" -f branch=main >/dev/null
      fi
    }
    # 先推签名再推清单，确保客户端取到新清单时签名已就位
    publish_ota_file "ota/latest.json.sig" "$OTA_DIR/latest.json.sig" \
      "OTA: signature for $RELEASE_TAG"
    publish_ota_file "ota/latest.json" "$OTA_DIR/latest.json" \
      "OTA: manifest for $RELEASE_TAG ($OTA_VER)"
    echo "已发布签名 OTA 清单: ota/latest.json（指向 $FW_URL）"
  fi
else
  echo "本地构建完成，产物在: $BUILD_DIR/$OUT"
  ls -l "$OUT"
fi
trap - EXIT
echo "ALL DONE"
