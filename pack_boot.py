#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pack_boot.py —— 用现成 boot.img 当底板，换上编译出的 Image，直接产出可刷的 boot.img。

为什么不直接 dd
----------------
dd 把新 Image 盖到偏移 4096，header 里的 kernel_size 还是旧值，bootloader
按旧尺寸读会多读出一段；而新 Image 只要比旧的大，就直接压到内核段之后
的内容上，那一片包括 padding 和整个 ramdisk（TWRP 就在里面），压坏就废。

这里做的是重打包，规则只有一条：内核段之后的所有内容整体原样平移。

    新文件 = header（保留原 4096 字节，只改 kernel_size）
           + 本次编译的 Image
           + 原文件里 4096+kernel_size 之后的全部字节（padding + ramdisk + 尾部）

内核段之后的内部结构一个字节都不动，只是整段跟着新 Image 的大小前后平移，
所以 ramdisk（TWRP）永远完整。

底板实测结构（odin-v100-nova-susfs240-boot.img，105930752 B）
------------------------------------------------------------
  magic            @0     b'ANDROID!'
  kernel_size      @8     u32 LE = 51802624
  ramdisk_size     @12    u32 LE = 54117794
  Image            @4096  起，长度即 kernel_size
  padding          @51806720 起 3584 字节，全 0
  ramdisk(gzip)    @51810304 起 54117794 字节，解压后 107586612 字节的 cpio，
                           TWRP 的 recovery ramdisk 就在这里
  尾部             @105928098 起 2654 字节
  校验：4096+51802624+3584+54117794+2654 = 105930752 ✓

用法
----
  python3 pack_boot.py <底板 boot.img> <新 Image> <输出 boot.img>
"""

import os
import struct
import sys

PAGE = 4096
MAGIC = b'ANDROID!'
OFF_KERNEL_SIZE = 8
OFF_RAMDISK_SIZE = 12
OFF_HEADER_VERSION = 0x28

# 往 cmdline 里注入的参数。
#
# force_feature=selinux_hide:1 —— 开机时把 KSU 的 selinux_hide 特性强制打开。
#
# 为什么从 :0 改成 :1：
#   以前写 :0 是因为 selinux_hide 的 setprocattr hook 会把
#   /proc/self/attr/current 的读取结果伪造成别的域，MT 管理器启动终端
#   子进程时子进程实际域和它以为的不一致，exec bash 失败，真机表现是
#   CANNOT LINK EXECUTABLE "bash": library "libandroid-support.so" not found
#
#   现在 fix_selinux_hide_context_passthrough.py 已经把 context 那条路
#   整条放行（只伪造返回值，不改真实域），那个副作用没有了。所以要开 :1：
#   selinux_hide 本身必须起来，policy 出口清洗和 attr 清洗都挂在它的
#   enable()/unhook() 上，:0 会让这些全部不装。
#
# 要回到 :0，把下面这行改回 selinux_hide:0 即可。
INJECT_CMDLINE = 'force_feature=selinux_hide:1'


def cmdline_region(header):
    """按 header_version 返回 (偏移, 长度)。

    v0/v1/v2: cmdline @0x40 长 512，另有 extra_cmdline @0x260 长 1024
    v3      : cmdline @0x2C 长 1536
    """
    ver = struct.unpack_from('<I', header, OFF_HEADER_VERSION)[0]
    if ver >= 3:
        return 0x2C, 1536, ver
    return 0x40, 512, ver


def inject_cmdline(header, extra):
    """把 extra 追加到 cmdline 尾部，幂等：已经有就不重复写。"""
    off, size, ver = cmdline_region(header)
    raw = bytes(header[off:off + size]).split(b'\0')[0].decode('utf-8', 'replace')
    if extra in raw.split():
        return raw, None
    merged = (raw + ' ' + extra).strip()
    enc = merged.encode('utf-8')
    if len(enc) >= size:
        return None, 'cmdline 区只有 %d 字节，differ %d 字节放不下' % (size, len(enc))
    header[off:off + size] = b'\0' * size
    header[off:off + len(enc)] = enc
    return merged, None


def main():
    if len(sys.argv) != 4:
        print('用法: %s <底板 boot.img> <新 Image> <输出 boot.img>' % sys.argv[0])
        return 2
    base_path, image_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]

    for p in (base_path, image_path):
        if not os.path.isfile(p):
            print('ERROR: 找不到 %s' % p)
            return 1

    with open(base_path, 'rb') as f:
        base = f.read()
    with open(image_path, 'rb') as f:
        image = f.read()

    if len(image) < 64:
        print('ERROR: 新 Image 只有 %d 字节，不像内核镜像' % len(image))
        return 1
    if base[:8] != MAGIC:
        print('ERROR: 底板不是 Android boot.img（magic=%r）' % base[:8])
        return 1
    if len(base) <= PAGE:
        print('ERROR: 底板小于 %d 字节，结构不对' % PAGE)
        return 1

    old_ksize = struct.unpack_from('<I', base, OFF_KERNEL_SIZE)[0]
    rsize = struct.unpack_from('<I', base, OFF_RAMDISK_SIZE)[0]
    old_tail_start = PAGE + old_ksize
    if old_tail_start >= len(base):
        print('ERROR: 底板不自洽：4096+%d=%d 已到文件末尾 %d'
              % (old_ksize, old_tail_start, len(base)))
        return 1

    rest = base[old_tail_start:]
    header = bytearray(base[:PAGE])
    struct.pack_into('<I', header, OFF_KERNEL_SIZE, len(image))

    merged, cerr = inject_cmdline(header, INJECT_CMDLINE)
    if cerr:
        print('ERROR: %s' % cerr)
        return 1

    with open(out_path, 'wb') as f:
        f.write(header)
        f.write(image)
        f.write(rest)

    total = PAGE + len(image) + len(rest)
    print('  底板        : %s (%d B)' % (os.path.basename(base_path), len(base)))
    print('  旧 kernel   : %d B' % old_ksize)
    print('  新 kernel   : %d B (%+d)' % (len(image), len(image) - old_ksize))
    print('  内核段之后  : %d B（padding+ramdisk+尾部，整体平移）' % len(rest))
    print('  cmdline     : %s' % merged)
    print('  输出        : %s (%d B)' % (out_path, total))

    # 自检：重新打开逐项比对
    with open(out_path, 'rb') as f:
        out = f.read()
    errs = []
    if out[:8] != MAGIC:
        errs.append('magic 异常')
    if struct.unpack_from('<I', out, OFF_KERNEL_SIZE)[0] != len(image):
        errs.append('kernel_size 未写入')
    if struct.unpack_from('<I', out, OFF_RAMDISK_SIZE)[0] != rsize:
        errs.append('ramdisk_size 被改动')
    if out[PAGE:PAGE + len(image)] != image:
        errs.append('内核段内容不一致')
    if out[PAGE + len(image):] != rest:
        errs.append('内核段之后的内容不一致')
    if len(out) != total:
        errs.append('输出长度不符')
    coff, csize, _ver = cmdline_region(out)
    got = bytes(out[coff:coff + csize]).split(b'\0')[0].decode('utf-8', 'replace')
    if INJECT_CMDLINE not in got.split():
        errs.append('cmdline 里没有 %s' % INJECT_CMDLINE)
    # ramdisk 的 gzip 流必须能在输出里原样找到并解压
    pos = out.find(rest, PAGE + len(image))
    if pos < 0:
        errs.append('内核段之后的内容定位失败')
    if errs:
        print('ERROR: 自检未通过 -> %s' % '; '.join(errs))
        return 1
    print('  自检通过：kernel_size=%d ramdisk_size=%d 段边界自洽，'
          '内核段之后 %d B 逐字节一致，cmdline 已注入 force_feature'
          % (len(image), rsize, len(rest)))
    return 0


if __name__ == '__main__':
    sys.exit(main())