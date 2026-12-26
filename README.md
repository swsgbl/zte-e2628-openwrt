# zte-e2628-openwrt

中兴 **ZXHN E2628**（中国联通定制版，SoC 中兴 ZX279128S + MaxLinear WAVE600）的 OpenWrt 移植资料：
设备树、内核配置、无线驱动的补丁、刷机方法的文档，以及刷机时真正跑过的脚本和串口工具。

刷法不动原厂留给你的退路：原厂出厂时 A、B 两槽各有一份原厂系统，平时启动的是 B 槽。OpenWrt 写进
B 槽，**版本头最后写**；A 槽里那份原厂一个字节不动。擦掉一个 128 KiB 的块、重启，就回原厂。

| | |
| --- | --- |
| 刷机教程（中文） | [docs/flashing-tutorial.md](docs/flashing-tutorial.md) |
| 硬件与原厂固件的事实 | [docs/hardware-and-stock-firmware.md](docs/hardware-and-stock-firmware.md) |
| 引导程序、A/B 槽与版本头 | [docs/uboot-and-slots.md](docs/uboot-and-slots.md) |
| 镜像是怎么编出来的 | [docs/build-notes.md](docs/build-notes.md) |
| 工具索引 | [tools/README.md](tools/README.md) |
| 许可 | 代码 GPL-2.0-only，文档 CC BY-SA 4.0 |

**English, in short:** a hobby port, not an official OpenWrt target. The stock boot loader keeps two
system slots and picks one by a small version header; from the factory both hold the stock system and
slot B is the one it boots. The port writes OpenWrt into slot B and writes that header last, so the
stock system in slot A is never touched and erasing one erase block returns to stock. There is no
prebuilt image: the Wi-Fi firmware files and the calibration data come from the device itself.
Everything is in Chinese for now. The tutorial documents what was done on one unit, with every
command, and says plainly what was not verified.

## 现在能做什么

在一台机器上实测（2026-12-26 的镜像）：

- OpenWrt 装在 B 槽，内核 6.18.68，LuCI 中文界面，设置跨重启、跨断电保留
- 2.4G 和 5G 无线都可用（Wi-Fi 6：2.4G 20 MHz，5G 80 MHz），驱动开机自动加载
- 1 个 WAN 口 + 3 个 LAN 口，都是千兆；WAN 做 DHCP / DHCPv6 客户端，可以直接接光猫当主路由
- SSH、网页管理
- 回原厂：擦掉 B 槽的版本头（一个块）再重启，引导程序改选 A 槽的原厂（实测过一次）；
  回了原厂，B 槽会在约 30 秒后被原厂重建，再回 OpenWrt 就要重刷
- 装好以后升级不再需要串口（在运行着的系统里擦写 B 槽、回读比对、重启测试，这条路走通过）

## 不能做什么

- 没有预编译固件，也没有通用固件（原因见教程的"常见问题"）
- `sysupgrade` 不支持，升级是重刷整份镜像
- 面板上的两个按键没反应（设备树里没有按键节点），指示灯没配置
- 只在一台机器上验证过；同一个型号名下的其它硬件版本不适用
- 需要拆机接串口（第一次刷、回原厂的时候）

## 仓库结构

```
port/                    移植层：构建树里属于这台机器的文件（text only）
  dts/                   设备树（15 个分区、PCIe 复位/使能引脚、关掉 USB）
  config/config-6.18     目标的内核配置（编进镜像的那一份；强制的内核命令行在这里）
  image/                 目标的镜像定义
  base-files/            设备的基础文件（网络、无线加载脚本与固件校准脚本、时区、语言、升级钩子）
  files/                 叠在镜像根上的文件：等待版无线热插拔脚本（下一版镜像才带）
  iwlwav/                无线驱动包的 Makefile 和 10 个补丁（驱动本身来自上游，见 build-notes）
tools/                   脚本（见 tools/README.md）
  serial/                串口工具 e2628uart.py 和它的命令文件
  flash/                 刷机链的参考副本（某一次刷机真正跑过的脚本，去掉了本机信息）
  compare/               两个镜像之间逐项比对的工具
  re/                    读 U-Boot 镜像里命令表的小工具
  uboot-re/              从 U-Boot 镜像读出的命令表（43 条）
docs/                    教程、硬件笔记、信息图
```

## 还没放进来的

写在这里，免得你以为仓库里有：

- **构建的驱动脚本**（把 `port/` 叠到底座树上、编、审计的那一套）。它们带着我私人配置的开关，
  去掉以后要重新验证一遍才好放出来。`docs/build-notes.md` 把它们做的事一步一步写了。
- **给镜像文件"盖章"的工具**（把镜像的哈希、字节数写进刷机脚本）和**开机自检脚本**（它检查的
  项目里有我自己的东西）。`tools/flash/` 里是某一次刷机的参考副本，不是拿来就能对自己机器跑的工具。
- 在原厂系统里拿 root 用的种子和穷举程序。方法写在教程里（第六节），工具不放。
- 进 U-Boot 的口令。同颗 SoC 的零售版 E2631 有公开的开源移植项目，它的文档里写了。
- 任何原厂固件、出厂参数、无线校准数据、镜像文件、日志、备份。

## 快速开始

读[刷机教程](docs/flashing-tutorial.md)。顺序是：确认型号 → 接串口 → 进 U-Boot → 原厂系统里拿 root
→ 整片备份 → 编译 → 刷（版本头最后写）→ 配置。

## 许可

- 代码（`port/`、`tools/`）：**GPL-2.0-only**，全文见 [LICENSE](LICENSE)。设备树和内核补丁同时以
  BSD-2-Clause 提供（文件头的 `SPDX-License-Identifier`）。无线驱动的补丁跟着驱动本身：
  GPL-2.0-only OR BSD-2-Clause。
- 文档（`docs/`、`README.md`、`tools/README.md`）：**CC BY-SA 4.0**，见 [docs/LICENSE-docs.md](docs/LICENSE-docs.md)。

仓库里不含任何原厂固件、出厂参数或无线校准数据。

## 致谢

底座是 `Zlion-Y/zte-e2631-openwrt`（同颗 SoC 的零售版 E2631 的移植，GPL-2.0）和它所依赖的 OpenWrt
`sanechips` 目标（拉取请求 #25469，`ghahramani`）；无线驱动来自 AVM 按 GPL 公开的 iwlwav 源码，
由 `RolandoMagico` 移植到上游的 cfg80211 / mac80211 上并打成 OpenWrt 内核包。

## 免责声明

这是业余爱好者的个人项目，与中兴、中国联通、MaxLinear、OpenWrt 项目均无关。你在自己的设备上
照此操作，风险自负：先读完教程的"原理"和"回原厂"两节，确认你的硬件是教程对应的那一种，备份做完再动手。
