#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 给 5.4 的 block2mtd 补上 panic 写入路径。
#
# 背景（odin /dev/block/sda15 -> mtd0 的 oops 分区链路）：
#   mtdoops 在 panic 时调 mtd_panic_write()，而 mtd_panic_write() 第一关就是
#       if (!mtd->_panic_write) return -EOPNOTSUPP;
#   block2mtd 的 add_device() 只设了 _write = block2mtd_write，从没设
#   _panic_write，于是 panic 那一刻一条日志都写不进 mtd0。
#
#   正常写路径 block2mtd_write 只是 set_page_dirty()，靠 writeback 线程落盘；
#   panic 时调度器已停，writeback 不会再跑，所以就算走到 mtd_write 也落不了盘。
#
#   这里给 block2mtd 加一个 _panic_write 实现：直接用 submit_bio_wait()
#   同步提交 bio，绕开 writeback/调度器，panic 上下文可用。
#
# 幂等：已插入过 'block2mtd_panic_write' 就直接跳过。
import io
import sys


def fix(path):
    try:
        s = io.open(path, encoding='utf-8', errors='surrogateescape').read()
    except OSError as e:
        print('ERROR: 读不到 %s: %s' % (path, e))
        return 1

    if 'block2mtd_panic_write' in s:
        print('已打过: %s 里已有 block2mtd_panic_write' % path)
        return 0

    PANIC_FN = r'''
/* odin oops 分区链路修复：
 * mtdoops 在 panic 时走 mtd_panic_write()，而 mtd_panic_write() 开头检查
 *   if (!mtd->_panic_write) return -EOPNOTSUPP;
 * block2mtd 原本不实现 _panic_write，panic 日志永远写不进 /dev/block/sda15。
 *
 * 也不能退回正常写路径：
 *   block2mtd_write -> _block2mtd_write 里用了 page_read()、lock_page()、
 *   balance_dirty_pages_ratelimited()，panic 上下文会睡死；
 *   而且它只 set_page_dirty()，靠 writeback 落盘，panic 后 writeback 已停。
 *
 * 这里的实现逐页 alloc_page + 手组 bio + submit_bio，用带超时的
 * wait_for_completion_io_timeout 等完成：panic 时 kblockd 可能已停、
 * bio 有可能永远完不成，绝不能无超时地等，否则会黑屏卡死不重启。
 * 超时的那一页不释放（bio 可能仍在驱动里，完成后会回访问栈上的
 * completion），panic 场景下这点泄漏可以接受。 */
static void block2mtd_panic_end_io(struct bio *bio)
{
	complete((struct completion *)bio->bi_private);
}

static int block2mtd_panic_write(struct mtd_info *mtd, loff_t to, size_t len,
				 size_t *retlen, const u_char *buf)
{
	struct block2mtd_dev *dev = mtd->priv;
	size_t done = 0;

	while (done < len) {
		struct completion *wait;
		struct page *page;
		struct bio *bio;
		sector_t sector = (to + done) >> 9;
		size_t chunk = min_t(size_t, PAGE_SIZE, len - done);

		/* completion 必须放堆上：超时后 bio 可能仍在驱动里，
		 * 完成时会回调 complete()，若指向栈上变量就是 use-after-return。 */
		wait = kmalloc(sizeof(*wait), GFP_ATOMIC);
		if (!wait)
			break;
		init_completion(wait);

		page = alloc_page(GFP_ATOMIC);
		if (!page) {
			kfree(wait);
			break;
		}
		memcpy(page_address(page), buf + done, chunk);
		if (chunk < PAGE_SIZE)
			memset(page_address(page) + chunk, 0xff,
			       PAGE_SIZE - chunk);

		bio = bio_alloc(GFP_ATOMIC, 1);
		if (!bio) {
			__free_page(page);
			kfree(wait);
			break;
		}
		bio_set_dev(bio, dev->blkdev);
		bio->bi_iter.bi_sector = sector;
		/* 这里刻意不带 REQ_FUA。
		 * UFS 报 fua=1，REQ_FUA 本该随 DATA 直接下发，但实测 panic
		 * 之后分区里一条新记录都没有，而代码层级全是成功的
		 * （submit_bio 无返回值，bio 带错误完成也照样唤醒 wait）。
		 * 先退到普通写，用来区分是「FUA 位被固件拒绝」还是
		 * 「submit_bio 在 panic 上下文根本没提交」。 */
		bio->bi_opf = REQ_OP_WRITE;
		bio->bi_end_io = block2mtd_panic_end_io;
		bio->bi_private = wait;
		if (bio_add_page(bio, page, PAGE_SIZE, 0) != PAGE_SIZE) {
			bio_put(bio);
			__free_page(page);
			kfree(wait);
			break;
		}
		submit_bio(bio);
		if (!wait_for_completion_io_timeout(wait,
						   msecs_to_jiffies(2000))) {
			/* 超时：bio 可能仍挂在驱动里，完成后还会 complete(wait)
			 * 并用到 page。这里 bio/page/wait 全部不释放，宁漏不漏
			 * 一次栈外访问；panic 之后设备本来就会重启。 */
			break;
		}
		kfree(wait);
		bio_put(bio);
		__free_page(page);
		done += chunk;
	}
	*retlen = done;
	return done ? 0 : -EIO;
}

'''
    # 插在 block2mtd_sync 定义之前（sync 一定存在，且顺序无关）
    MARK = 'static void block2mtd_sync'
    if s.count(MARK) != 1:
        print('ERROR: %s 里 block2mtd_sync 计数 %d' % (path, s.count(MARK)))
        return 1
    s = s.replace(MARK, PANIC_FN + MARK, 1)

    # 补 include：msecs_to_jiffies / wait_for_completion_io_timeout 的来源
    INC_ANCHOR = '#include <linux/blkdev.h>\n'
    NEEDED = ['#include <linux/jiffies.h>\n', '#include <linux/completion.h>\n']
    if INC_ANCHOR in s:
        add = ''
        for inc in NEEDED:
            if inc not in s:
                add += inc
        if add:
            s = s.replace(INC_ANCHOR, INC_ANCHOR + add, 1)

    # 在 add_device() 里注册 _panic_write
    REG = '\tdev->mtd._write = block2mtd_write;\n'
    if s.count(REG) != 1:
        print('ERROR: %s 里 _write 注册行计数 %d' % (path, s.count(REG)))
        return 1
    s = s.replace(REG, REG + '\tdev->mtd._panic_write = block2mtd_panic_write;\n', 1)

    io.open(path, 'w', encoding='utf-8', errors='surrogateescape').write(s)
    print('已加 block2mtd_panic_write（panic 路径同步写）: %s' % path)
    return 0


if __name__ == '__main__':
    sys.exit(fix(sys.argv[1] if len(sys.argv) > 1 else 'drivers/mtd/devices/block2mtd.c'))
