#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_anykernel.py —— 修正 AnyKernel3 的 anykernel.sh 分区配置。

问题：树内 anykernel.sh 里 `BLOCK=auto;`，ak3-core.sh 的自动检测在 odin
（小米 MIX 4，单槽 A-only）上找不到分区，于是：
    Unable to determine auto partition.
    Aborting...

做法：把 BLOCK 改成"两个候选路径都试，都拿不到再退回 auto"，
并确保 IS_SLOT_DEVICE / do.modules / do.devicecheck / device.name1 正确。

用法: python3 fix_anykernel.py <anykernel.sh>
退出码: 0 成功, 1 失败, 2 参数错误
"""

import io
import re
import sys

BLOCK_BLOCK = (
    'BLOCK=auto;\n'
    '[ -e /dev/block/bootdevice/by-name/boot ] && BLOCK=/dev/block/bootdevice/by-name/boot;\n'
    '[ -e /dev/block/by-name/boot ] && BLOCK=/dev/block/by-name/boot;'
)

WANT = [
    ('IS_SLOT_DEVICE', '0;'),
    ('do.modules', '1;'),
    ('do.devicecheck', '1;'),
    ('device.name1', 'odin'),
]


def set_prop(s, key, val):
    pat = re.compile(r'^%s=.*$' % re.escape(key), flags=re.M)
    if pat.search(s):
        return pat.sub('%s=%s' % (key, val), s, count=1), 'replaced'
    return s, 'missing'


def main():
    if len(sys.argv) != 2:
        print('用法: fix_anykernel.py <anykernel.sh>')
        return 2

    path = sys.argv[1]
    try:
        s = io.open(path, encoding='utf-8', errors='surrogateescape').read()
    except OSError as e:
        print('ERROR: 读不到文件 %s: %s' % (path, e))
        return 1

    pat = re.compile(r'^BLOCK=.*$', flags=re.M)
    if pat.search(s):
        s, _ = pat.subn(BLOCK_BLOCK, s, count=1)
        print('BLOCK 已改为候选路径链')
    else:
        anchor = '# boot shell variables'
        if anchor in s:
            s = s.replace(anchor, anchor + '\n' + BLOCK_BLOCK, 1)
            print('BLOCK 已插入')
        else:
            print('ERROR: 找不到 BLOCK 行也找不到插入锚点')
            return 1

    changed, missing = [], []
    for key, val in WANT:
        s, st = set_prop(s, key, val)
        (changed if st == 'replaced' else missing).append('%s=%s' % (key, val))
    if changed:
        print('已设置: ' + ', '.join(changed))
    if missing:
        print('未找到（需在 properties 段手工补）: ' + ', '.join(missing))

    if 'BLOCK=auto;' not in s:
        print('ERROR: BLOCK 兜底 auto 丢了')
        return 1

    io.open(path, 'w', encoding='utf-8', errors='surrogateescape').write(s)
    print('写入完成: %s' % path)
    return 0


if __name__ == '__main__':
    sys.exit(main())