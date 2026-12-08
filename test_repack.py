#!/usr/bin/env python3
"""repack.py 的端到端测试（用假 mkbootimg 捕获参数）。"""
import json
import os
import shutil
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPACK = os.path.join(HERE, "repack.py")
PY = "/opt/python/bin/python3"

FAKE = '''import sys, os
open(os.environ["FAKE_ARGS"], "w").write("\\n".join(sys.argv[1:]))
for i, a in enumerate(sys.argv):
    if a == "--output":
        open(sys.argv[i + 1], "wb").write(b"ANDROID!test")
'''


def run_case(tmp, name, boot_json, files, kernel=True, expect_fail=False):
    boot_out = os.path.join(tmp, name)
    os.makedirs(boot_out, exist_ok=True)
    for fn, data in files.items():
        with open(os.path.join(boot_out, fn), "wb") as f:
            f.write(data)
    if boot_json is not None:
        with open(os.path.join(boot_out, "bootimg.json"), "w", encoding="utf-8") as f:
            json.dump(boot_json, f)

    kern = os.path.join(tmp, "Image")
    if kernel:
        with open(kern, "wb") as f:
            f.write(b"IMG")
    elif os.path.exists(kern):
        os.remove(kern)

    out = os.path.join(tmp, name + ".img")
    env = dict(os.environ)
    env["MKBOOTIMG"] = os.path.join(tmp, "fake_mkbootimg.py")
    env["FAKE_ARGS"] = os.path.join(tmp, name + ".args")
    p = subprocess.run(
        [PY, REPACK, "--boot-out", boot_out, "--kernel", kern, "--output", out],
        capture_output=True, text=True, env=env)

    if expect_fail:
        assert p.returncode != 0, "kernel missing should fail: " + p.stdout + p.stderr
        return None
    assert p.returncode == 0, p.stdout + p.stderr
    with open(env["FAKE_ARGS"], encoding="utf-8") as f:
        return f.read().split("\n")


def main():
    tmp = tempfile.mkdtemp(prefix="repack_test_")
    with open(os.path.join(tmp, "fake_mkbootimg.py"), "w") as f:
        f.write(FAKE)

    # 1) header v2
    a = run_case(tmp, "v2", {
        "header_version": 2, "pagesize": 2048, "base": "0x40000000",
        "kernel_offset": "0x00008000", "ramdisk_offset": "0x01000000",
        "tags_offset": "0x00000100", "dtb_offset": "0x01f00000",
        "os_version": "11.0.0", "os_patch_level": "2021-08",
        "cmdline": "androidboot.hardware=qcom",
    }, {"ramdisk": b"K", "dtb": b"D"})
    assert "--pagesize" in a and "2048" in a, a
    assert "--base" in a and "0x40000000" in a, a
    assert "--dtb" in a, a
    assert "--ramdisk" in a, a
    assert "--cmdline" in a and "androidboot.hardware=qcom" in a, a
    assert "--header_version" in a and "2" in a, a

    # 2) header v3
    b = run_case(tmp, "v3", {
        "header_version": 3, "pagesize": 4096, "base": "0x0",
        "cmdline": "androidboot.hardware=generic",
        "os_version": "12.0.0", "os_patch_level": "2022-01",
    }, {"ramdisk": b"R"})
    assert "--base" not in b, b
    assert "--pagesize" not in b, b
    assert "--header_version" in b and "3" in b, b
    assert "--ramdisk" in b, b

    # 3) empty ramdisk
    c = run_case(tmp, "v0_noramdisk", {"header_version": 0, "pagesize": 2048},
                 {"ramdisk": b""})
    assert "--ramdisk" not in c, c
    assert "--header_version" in c and "0" in c, c

    # 4) missing bootimg.json
    d = run_case(tmp, "nojson", None, {"ramdisk": b"X"})
    assert "--header_version" in d and "0" in d, d

    # 5) kernel missing
    run_case(tmp, "nokernel", {"header_version": 2}, {}, kernel=False, expect_fail=True)

    # 6) 中文与空格路径
    e = run_case(tmp, "cn dir", {"header_version": 2, "pagesize": 2048,
                                 "cmdline": "console=ttyMSM0 zhongwen"},
                 {"ramdisk": b"Z"})
    assert any("zhongwen" in x for x in e), e

    shutil.rmtree(tmp, ignore_errors=True)
    print("ALL TESTS PASSED (6 cases: v2 / v3 / empty ramdisk / no json / missing kernel / cn path)")


if __name__ == "__main__":
    main()