# GitHub Actions 云端编译 5.4.302 + SukiSU Nova v3 + SUSFS 2.4.0

## 一、仓库结构（照这个摆放）

```
你的内核构建仓库/
├── .github/workflows/build_kernel.yml   # 本包里的 build_kernel.yml
├── susfs_2.4.0_5.4.302_port.patch       # 本包补丁，必须在仓库根
├── repack.py                            # boot.img 重打包脚本
├── test_repack.py                       # 本地自测（可选）
└── boot/boot.img                        # 可选，放了就自动出 new-boot.img
```

## 二、三步跑起来

1. 新建仓库（公共仓库 Actions 不扣额度），把上面文件按结构放好。
2. `Actions → Build Kernel 5.4.302 → Run workflow`，参数：
   - `kernel_repo`：你的 5.4.302 内核源码地址（**用自己的 fork**，AOSP `android11-5.4` 缺你机器驱动）
   - `kernel_branch`：如 `main` / `android11-5.4`
   - `defconfig`：`arch/arm64/configs/` 下文件名
   - `build_target`：多为 `Image.gz-dtb`，纯 GKI 用 `Image`
3. 结束后在 Artifacts 下载 `kernel-<defconfig>-<run号>`，内含 `Image` / `Image.gz-dtb` / `new-boot.img` / `build.log`。

## 三、workflow 的 14 步

| 步骤 | 作用 |
|---|---|
| Free disk space | 清 runner 上的 dotnet/ndk，腾约 10GB |
| Fetch AOSP clang (sparse) | 只检出 `clang-r383902`，省 1GB+ 与数分钟 |
| Fetch kernel source | `--depth 1 --single-branch` |
| Apply SUSFS port + Nova | 先 `git apply --check`，失败回退 `patch --fuzz=2`，再查 `*.rej`；随后 clone `builtin-new` 并软链 `drivers/kernelsu` |
| Apply defconfig and verify | 追加 `CONFIG_KSU_SUSFS*`、删互斥项、`make <defconfig>` 后逐项 `grep` 校验进了 `out/.config` |
| ccache restore/save | 冷编 35~55 分钟，热编 8~15 分钟 |
| Build kernel | `CC="ccache clang"` + `CLANG_TRIPLE` + GNU binutils，末尾 `strings Image | grep SUSFS_VERSION` 反查 |
| Repack boot.img | AOSP `unpack_bootimg.py` 读头参数，`repack.py` 复刻 v0~v4 重建 |
| Upload / Release | artifact 留 30 天；推 tag 自动挂 release |

## 四、参数速查

| 参数 | 常用值 | 说明 |
|---|---|---|
| `clang_prebuilt_tag` | `android-11.0.0_r48` | 5.4 最稳的一代（clang 12） |
| `clang_dirname` | `clang-r383902` | 与上行配套 |
| `build_target` | `Image.gz-dtb` | 高通/MTK 5.4 常见 |
| `repack_boot` | `true` | 仅当仓库存在 `boot/boot.img` |

## 五、失败对照表

1. **defconfig 不存在**：源码不是设备那套，或名字写错；先 `ls arch/arm64/configs/`。
2. **could not read Username**：私有库需 PAT，加 Secret `KERNEL_TOKEN`，`kernel_repo` 写成 `https://<token>@github.com/用户/仓库.git`。
3. **clang 参数不认识**：版本错配，5.4 用 `r383902`，`r487747c` 是 6.1 的。
4. **`CONFIG_KSU_SUSFS` 变 n**：依赖没满足，查 `THREAD_INFO_IN_TASK`（arm64 自动 select）与互斥项是否残留。
5. **编过刷入不开机**：`LOCALVERSION` 与 stock 不一致导致 vendor 模块 KMI 对不上，改 `CONFIG_LOCALVERSION`。
6. **`Image.gz-dtb` 目标不存在**：改 `build_target=Image`，dtb 由 dtbo 分区单独处理。
7. **超时**：上限 350 分钟，5.4 冷编远低于此。

## 六、本地自测（已跑通）

```bash
/opt/python/bin/python3 -m py_compile repack.py
/opt/python/bin/python3 test_repack.py
# 6 用例：header v2 / v3 / 空 ramdisk / 无 bootimg.json / kernel 缺失 / 中文路径
```

## 七、刷完要验的三条

```bash
adb shell su -c "ksud --version"        # 3.0.0
adb shell su -c "ksud susfs version"    # v2.4.0
adb shell su -c "ksud susfs status"
```

再加一步：`adb shell uname -r` 要与 stock 一致，否则 SUSFS 的 uname 伪装起点就露了。