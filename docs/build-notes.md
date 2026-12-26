# 镜像是怎么编出来的

这篇写清楚三件事：底座是什么、这个移植在底座上改了什么、镜像长什么样。**把 `port/` 叠到底座树上、
编译、审计的那一套驱动脚本还没有放进仓库**（见 README 的"还没放进来的"），所以照着这篇你不能在别的电脑上
从头复现一遍——我也没有在别的电脑上从头复现过编译流程。下面每一步都是我这台机器上真实做过的。

## 一、底座

| | |
| --- | --- |
| 构建树 | `Zlion-Y/openwrt-sanechips-mirror`，分支 `pr-zte-zxhn-h3600`（固定在 db8b8d41），叠上 `Zlion-Y/zte-e2631-openwrt` v1.9.1（e82d0af）的覆盖层 |
| 目标 | `sanechips/generic`，32 位 ARM，软浮点（`arm_cortex-a9_musl_eabi`） |
| 上游基线 | OpenWrt main 在 2026-10-10 的快照（1583716e） |
| 之后跟进的上游更新 | 内核 6.18.55 → 6.18.68，以及 uhttpd、dnsmasq、dropbear、procd、odhcpd、ubus、rpcd、libubox、ucode、mbed TLS、busybox、ca-certificates；后来又整体换到上游头上的 hostapd、wifi-scripts、mac80211、firewall4、ubox、nftables、ppp、iw |

底座里本来就有这颗 SoC 的支持（时钟、GPIO、MDIO、PCIe、SPI 控制器、以太网交换机的驱动和 SoC 的设备树
include，都在 `target/linux/sanechips/patches-6.18/`），也有一份 E2628 的起步文件，但那份把闪存当成并行
NAND、也没有无线。这个移植把它改成了能在这台机器上跑的样子。

上游更新是用脚本把上游对应目录整体换掉或打上补丁（每次先打包备份、换完和上游逐文件比对、留标记防止重复应用）。
换完内核版本以后有两类坑，都踩过：

- **新的内核版本会多问新的配置项**。这棵树的内核配置那一步不跑 Kconfig，新符号必须显式给出来，否则停在
  `target/linux failed to build`（`make ARCH=arm listnewconfig` 能把它们列全）
- **带日期的共享库名会变**（libubox、libubus、libucode），所有链接它们的包都得重新链接一遍

## 二、移植层改了什么

都在 `port/` 里。

### 设备树（`port/dts/zx279128s-zte-zxhn-e2628.dts`）

- 并行 NAND（Denali）节点换成 **SPI NAND**：`spifc` 控制器 + `spi-nand`，15 个分区（表在
  [hardware-and-stock-firmware.md](hardware-and-stock-firmware.md) 第三节）。原厂依赖的分区全部 `read-only`，
  OpenWrt 进程误写不到；可写的只有 B 槽的内核区、根文件系统区、版本头和它后面的 `rootfs_data`
- PCIe 打开，给无线芯片的两根板级线：复位 `gpio3 5`（低有效）、使能 `gpio3 7`（高有效）；PHY 走 top CRM 的
  第二个句柄，并设 `dma-coherent`
- USB 关掉：板上没贴元件，探测它会让芯片重启
- 多加了一个 `crm1` 系统控制器节点（重启设备和两个 PCIe PHY 挂在它下面）：SoC 的 include 里那个节点被时钟
  驱动先占住，内核不会往下枚举，没有它就没有 restart handler，每次重启都停在 `Reboot failed -- System halted`
- PL310 缓存维护和受保护的 PCIe MMIO 读串行化（`zte,l2c-io-read-lock`，和 E2631 的板文件一样）

### 内核配置（`port/config/config-6.18`）

- **强制内核命令行**（`CONFIG_CMDLINE_FORCE=y`）：
  `console=ttyAMA0,115200n8 root=/dev/mtdblock7 rootfstype=squashfs ro rootwait`——原厂 U-Boot 传来的参数
  指向的是原厂的分区表。命令行里**不能有 `earlycon`**：这颗 SoC 的 UART 数据寄存器在 0x04，通用的 PL011
  earlycon 往 0x00 写，头 0.6 秒的日志全丢了
- 没有 VFP、NEON（这颗 SoC 本来就没有）
- SPI NAND（`CONFIG_SPI_ZX`、`CONFIG_MTD_SPI_NAND`）代替 Denali；jffs2 作为可写层；UBI/UBIFS 关
- `CONFIG_CACHE_L2X0_IO_LOCK=y`、`CONFIG_ARCH_FORCE_MAX_ORDER=11`（这台机器上一直是这个值）

### 设备的基础文件（`port/base-files/`）

- `etc/board.d/02_network`：LAN 是 `lan1 lan2 lan3`，地址 192.168.5.1（原厂的管理地址，第一次启动时电脑不用改
  网卡）；MAC 取 `tag` 分区 0x1e 处出厂写的那一个
- 无线：`etc/config/iwlwav`、`etc/init.d/iwlwav`、`usr/share/iwlwav/load.sh`（把驱动模块按依赖顺序加载起来），
  开机是否自动加载由 `iwlwav.boot.enabled` 决定，出厂是 0
- `etc/hotplug.d/firmware/20-e2628-iwlwav-cal`：驱动请求校准文件时，从只读的 `wifi` 分区里把它读出来送过去——
  校准数据不进镜像
- `lib/upgrade/platform.sh`：`sysupgrade` 一律拒绝
- 时区、语言（`uci-defaults/`）、apk 的软件源（去掉这棵树上不存在的 snapshot 目标源）

### 无线驱动（`port/iwlwav/`）

这颗 WAVE600 芯片在 OpenWrt 里没有驱动。AVM 按 GPL 公开了它自家固件里这一族的驱动源码（iwlwav），
`RolandoMagico` 把它移植到上游的 cfg80211 / mac80211 上并打成了 OpenWrt 内核包（包的 Makefile 在
`port/iwlwav/Makefile`，源码从它的仓库取）。

`port/iwlwav/patches/` 里的补丁分两类：

- `100-no-lantiq-header`：去掉一行只有 Lantiq 平台才有的头文件
- `110`–`118`（这颗 SoC 和这块板需要的）：
  - 固件下载时每次写完都做一次读刷新（`110`）；对 PCIe 设备的读要和缓存维护串行（`111`）
  - 这块板的固件是 2021 年的（FW 6.1.2.77），而驱动的结构体是照 AVM 08.51 固件写的：CHI 区的布局、
    三个核的布局、`masterVapIDBand` 只有两个字、card config 的字数、可选的 rings 区、消息编号，
    都按 2021 年固件改（`112`–`118`，编译开关 `CPTCFG_IWLWAV_FW_CHI_2021` / `CPTCFG_IWLWAV_FW_CORES_G6`）

固件文件和功率表**不进仓库**：树的 `files/lib/firmware` 里放了 13 个固件文件、`files/usr/share/iwlwav/psd`
里 4 个功率表，全部取自这台机器的原厂分区，没有再分发的许可。

### 叠在镜像根上的文件（`port/files/`）

`etc/hotplug.d/ieee80211/10-wifi-detect`：OpenWrt 自带的热插拔脚本一看到无线设备就去找 netifd 配置它，
而原厂驱动的初始化分两步——先向系统注册无线设备，再自己做校准。两件事撞在一起，固件就报错、没有无线。
这个版本等驱动的状态不再是"正在初始化"（`/sys/module/mtlk/initstate` 不再是 `coming`）再配置。
**它还没有编进任何一版镜像**：现在运行的路由器上是改在可写层里的，下一版镜像才带上。

## 三、镜像长什么样

引导程序定死的布局（一个槽的系统部分 21.25 MiB，后面是 8.75 MiB 的数据区）：

| 文件 | 大小（20261226as） | 内容 |
| --- | --- | --- |
| `e2628-system-<tag>.uImage` | 2,859,195 字节 | 32 字节槽标记 + 64 字节 uImage 头 + zImage（内核）+ 追加的设备树 |
| `e2628-system-<tag>.squashfs` | 6,086,654 字节 | 根文件系统，161 个包 |
| `slot-body.bin` | 22,151,168 字节（0x1520000） | 上面的内核区（补到 0x340000）+ 根文件系统区（补到 0x11e0000）：一次 TFTP 传完、一次写进 B 槽 |
| `version-header-block.bin` | 131,072 字节 | 512 字节版本头 + 0xFF 补满一个擦除块 |

- 内核区上限 3,407,872 字节（`KERNEL_SIZE := 3328k`，含 32 字节标记），超了在构建时就失败，不会把根文件系统
  顶到引导程序校验范围之外
- 根文件系统区里 squashfs 后面的部分保持擦除态（0xFF），因为引导程序校验的是整区
- 版本头以**原厂升级包里的头为模板**（这台机器的原厂升级包 `stock-upgrade-e2628.bin` 里那一块），
  只改槽的起始位置、序号、内核和根文件系统的长度与 CRC。镜像自己不生成版本头的其它字段
- 包管理是 apk；LuCI 中文界面；dropbear；odhcpd 以普通用户运行（为此系统总线的权限表要在它启动前读好，
  见教程的"踩过的坑"）
- 没有内置 initramfs：内核区只有内核
- 全新安装时 root 是空密码，串口里按回车直接进 shell

一次完整重编十几分钟。每次构建完跑一遍审计（内核镜像、设备树、内核配置、软浮点、包清单、分区表……），
20261226as 这版 391 项全过。

## 四、怎么知道新镜像和旧的只差该差的地方

每次换镜像都比一遍，工具在 `tools/compare/`：

- 两个 squashfs 里逐个文件比字节（`compare-squashfs-content`），包管理器的记录逐条比（`compare-apk-db`）
- 两个内核不压缩以后逐字比，每一个不同的字都要能解释成"搬了家的地址 / 分支目标 / 导出表项"
  （`kernel-align`、`kernel-symseq`、`uimage-kernels`）
- 设备树比文本（`dtb-compare`），内核配置逐项比（`compare-kernel-configs`）
- 每个 ELF 依赖的共享库名字在镜像里都找得到（`audit-elf-needed`）；模块用到的符号内核或别的模块都导出
  （`check-undef`）

## 五、踩过的坑（换过东西以后一定要再试一遍）

- **换了 ucode 以后，netifd 空转，LAN 全死。** ucode 2026.12.13 读到文件尾不再报错，netifd 的一个辅助脚本
  按"有没有报错"循环，就停不下来。上游 12 月 14 日修了（5bd4fc4c）。教训：换了解释器或库，要把镜像里
  依赖它旧行为的脚本都查一遍，并且新镜像一定先试启动
- **换了 mac80211 的版本以后，它自己那两个跟内核版本有关的补丁也要跟着上游改**
- **树的包索引把每个带 Makefile 的目录都当成包**：不要在包目录里留 Makefile 的备份
