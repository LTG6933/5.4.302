#!/bin/bash
# apply_stable.sh —— 在 kernel 源码树上应用 Linux stable 增量补丁，升到目标版本。
#
# 为什么按文件拆：odin 树是小米定制的高通内核，与 mainline 同版本差异很大。
# 直接 `patch -p1 < patchfile` 会整包失败（一个 hunk 冲突导致全部回滚），
# 按文件拆开后，能干净应用的文件照打，冲突的文件整份跳过——不会留下
# "改了一半"的不一致状态（那会直接编译不过）。
#
# 用法: apply_stable.sh <目标版本> [起始版本]
#   apply_stable.sh 302        自动从 Makefile 读起始 SUBLEVEL
#   apply_stable.sh 302 298    显式指定
# 退出码: 始终 0（能升多少升多少），除非环境异常
set -uo pipefail

TARGET="${1:-302}"
START="${2:-}"

if [ ! -f Makefile ]; then
    echo "ERROR: 当前目录没有 Makefile，需在 kernel 源码根目录运行"
    exit 1
fi

if [ -z "$START" ]; then
    START=$(awk '/^SUBLEVEL = /{print $3; exit}' Makefile)
fi
START="${START:-0}"

echo "=== stable 升级: 5.4.${START} → 5.4.${TARGET} ==="

if [ "$TARGET" -le "$START" ] 2>/dev/null; then
    echo "目标不高于当前版本，跳过"
    exit 0
fi

WORK=$(mktemp -d) || exit 1
trap 'rm -rf "$WORK"' EXIT

total_ok=0
total_skip=0
# 不依赖 patchutils：用 awk 按 "diff --git" 把整包补丁拆成单文件补丁
split_by_file() {
    awk -v out="$2" '
        /^diff --git / {
            if (f) close(f)
            n++
            f = sprintf("%s/%04d.patch", out, n)
            print > f
            next
        }
        f { print > f }
    ' "$1"
    return 0
}

for v in $(seq $((START + 1)) "$TARGET"); do
    prev=$((v - 1))
    url="https://cdn.kernel.org/pub/linux/kernel/v5.x/incr/patch-5.4.${prev}-${v}.xz"
    if ! curl -fsSL --max-time 90 -o "$WORK/p.xz" "$url"; then
        echo "!! 下载失败: $url —— 跳过该版本"
        continue
    fi
    xz -d -c "$WORK/p.xz" > "$WORK/patch-$v.patch"
    nfiles=$(grep -c '^--- ' "$WORK/patch-$v.patch" 2>/dev/null || echo 0)
    echo "--- 5.4.${prev} → 5.4.${v}  (${nfiles} 个文件) ---"

    rm -rf "$WORK/s$v"
    mkdir -p "$WORK/s$v"
    split_by_file "$WORK/patch-$v.patch" "$WORK/s$v" 2>/dev/null || true
    nsplit=$(ls "$WORK/s$v" 2>/dev/null | wc -l)

    if [ "$nsplit" -gt 0 ]; then
        ok=0
        skip=0
        skipped_names=""
        for f in "$WORK/s$v"/*.patch; do
            [ -f "$f" ] || continue
            tgt=$(head -1 "$f" | sed -E 's|^diff --git a/([^ ]+) .*|\1|')
            case "$tgt" in
                *Kconfig*|Kconfig*)
                    skip=$((skip + 1))
                    skipped_names="$skipped_names $tgt"
                    continue
                    ;;
            esac
            applied=0
            for fz in 0 1; do
                if patch -p1 --forward --fuzz=$fz --dry-run -s < "$f" >/dev/null 2>&1; then
                    if patch -p1 --forward --fuzz=$fz -s --no-backup-if-mismatch < "$f" >/dev/null 2>&1; then
                        applied=1
                    fi
                    break
                fi
            done
            if [ "$applied" -eq 1 ]; then
                ok=$((ok + 1))
            else
                skip=$((skip + 1))
                skipped_names="$skipped_names $tgt"
            fi
        done
        echo "  拆分 $nsplit 个，应用 $ok 个，跳过 $skip 个"
        if [ -n "${skipped_names:-}" ]; then
            echo "  跳过的文件:$skipped_names" | tr ' ' '\n' | head -22 | tr '\n' ' '
            echo ""
        fi
        total_ok=$((total_ok + ok))
        total_skip=$((total_skip + skip))
    else
        if patch -p1 --forward --fuzz=1 --dry-run -s < "$WORK/patch-$v.patch" >/dev/null 2>&1; then
            patch -p1 --forward --fuzz=1 -s --no-backup-if-mismatch < "$WORK/patch-$v.patch" >/dev/null 2>&1
            echo "  整体应用成功"
            total_ok=$((total_ok + 1))
        else
            echo "  整体应用冲突，跳过该版本"
            total_skip=$((total_skip + 1))
        fi
    fi
done

echo "=== 补丁后一致性修复 ==="
# sched.h 的声明与 fair.c 的定义可能一个改了、一个跳过，导致 implicit declaration
if [ -f kernel/sched/fair.c ]; then
    if grep -q "newidle_balance" kernel/sched/fair.c 2>/dev/null && \
       ! grep -q "sched_balance_newidle" kernel/sched/fair.c 2>/dev/null && \
       ! grep -q "extern int newidle_balance" kernel/sched/fair.c 2>/dev/null; then
        awk 'BEGIN{d=0}
             (!d && /^#include "sched\.h"/) {
                 print;
                 print "";
                 print "extern int newidle_balance(struct rq *this_rq, struct rq_flags *rf);";
                 d=1; next
             }
             {print}' kernel/sched/fair.c > kernel/sched/fair.c.new \
            && mv kernel/sched/fair.c.new kernel/sched/fair.c \
            && echo "  fair.c: 补回 newidle_balance 前置声明"
    fi
fi

echo "=== 修正 Makefile 版本号 ==="
if grep -q '^SUBLEVEL = ' Makefile; then
    sed -i "s/^SUBLEVEL = .*/SUBLEVEL = ${TARGET}/" Makefile
    echo "  SUBLEVEL 已设为 ${TARGET}"
else
    echo "  WARN: 未找到 SUBLEVEL 行"
fi

echo "=== 当前 Makefile 头四行 ==="
grep -E '^VERSION =|^PATCHLEVEL =|^SUBLEVEL =|^EXTRAVERSION =' Makefile | head -4
echo "=== 汇总: 应用 ${total_ok}，跳过 ${total_skip} ==="
exit 0