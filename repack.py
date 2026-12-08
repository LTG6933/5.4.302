#!/usr/bin/env python3
"""用 unpack_bootimg.py 的输出重建 boot.img（只替换内核）。

用法:
  python3 repack.py --boot-out boot_out --kernel Image --output new-boot.img
"""
import argparse
import json
import os
import subprocess

MKBOOTIMG = os.environ.get("MKBOOTIMG", "mkbootimg/mkbootimg.py")


def pick(j, *names, default=None):
    for n in names:
        v = j.get(n)
        if v not in (None, "", "0x00000000"):
            return v
    return default


def build_args(boot_out, kernel, output, header_default=0):
    jf = os.path.join(boot_out, "bootimg.json")
    j = {}
    if os.path.exists(jf):
        with open(jf, encoding="utf-8") as f:
            j = json.load(f)

    hv = int(str(pick(j, "header_version", default=header_default)) or 0)
    args = ["--kernel", kernel]

    ramdisk = os.path.join(boot_out, "ramdisk")
    if os.path.exists(ramdisk) and os.path.getsize(ramdisk) > 0:
        args += ["--ramdisk", ramdisk]

    for key, flag in (("second", "--second"),
                      ("dtb", "--dtb"),
                      ("recovery_dtbo", "--recovery_dtbo")):
        p = os.path.join(boot_out, key)
        if os.path.exists(p) and os.path.getsize(p) > 0:
            args += [flag, p]

    args += ["--header_version", str(hv)]

    osv = pick(j, "os_version")
    if osv:
        args += ["--os_version", str(osv)]
    spl = pick(j, "os_patch_level", "os_patchlevel")
    if spl:
        args += ["--os_patch_level", str(spl)]

    cmdline = pick(j, "cmdline")
    if cmdline:
        args += ["--cmdline", str(cmdline)]

    if hv < 3:
        seen = set()
        for key, flag in (("pagesize", "--pagesize"),
                          ("page_size", "--pagesize"),
                          ("base", "--base"),
                          ("kernel_offset", "--kernel_offset"),
                          ("ramdisk_offset", "--ramdisk_offset"),
                          ("second_offset", "--second_offset"),
                          ("tags_offset", "--tags_offset"),
                          ("dtb_offset", "--dtb_offset"),
                          ("board", "--board")):
            if flag in seen:
                continue
            v = pick(j, key)
            if v:
                args += [flag, str(v)]
                seen.add(flag)

    args += ["--output", output]
    return args


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--boot-out", required=True)
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--dry-run", action="store_true", help="只打印参数，不执行 mkbootimg")
    a = ap.parse_args()

    if not os.path.exists(a.kernel):
        raise SystemExit("kernel 不存在: %s" % a.kernel)

    args = build_args(a.boot_out, a.kernel, a.output)
    cmd = ["python3", MKBOOTIMG] + args
    print("mkbootimg:", " ".join(cmd))
    if a.dry_run:
        return
    subprocess.run(cmd, check=True)
    print("done: %s (%d bytes)" % (a.output, os.path.getsize(a.output)))


if __name__ == "__main__":
    main()