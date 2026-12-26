# 工具索引

这里的脚本分四类。**它们是我在自己电脑上真正用过的那一份，去掉了本机信息以后的原样副本**（文件名带着
日期，就是它写成的那天），不是整理好给别的机器用的成套工具。每个脚本的头几行都写了它是干什么的、
怎么用、会改什么。

运行它们之前要给的几个变量（原来写死在我电脑上的值）：

| 变量 | 是什么 |
| --- | --- |
| `E2628_WORK` | 工作目录（里面要有 `uart/` 和 `out/`），Git Bash 写法（`/d/...`） |
| `E2628_SCRIPTS` | 放辅助脚本的目录，Git Bash 写法 |
| `E2628_WORK_WSL` / `E2628_SCRIPTS_WSL` | 同上两个，WSL 写法（`/mnt/` 加盘符） |
| `PORT` | USB-TTL 适配器的串口（Windows 上是它的 COM 名，别处是 `/dev/ttyUSB0`） |
| `NIC` | 电脑上有线网卡的名字（`Get-NetAdapter` 里看到的） |

`tools/flash/` 里引用的几个配套脚本没有放进仓库（给镜像文件"盖章"的、开机自检的、分析日志的），所以那
几个脚本在别的机器上跑不起来；它们是用来看的。

## tools/serial/ — 串口工具

见 [serial/README.md](serial/README.md)。`e2628uart.py` 和 `scripts/` 里的命令文件。串口工具与工作副本
逐字节相同（只去了回车符）。

## tools/flash/ — 刷机链的参考副本

见 [flash/README.md](flash/README.md)。某一次刷机（2026-12-26，镜像 20261226as 覆盖 20261226aq）的脚本：
预检、链的前半和后半、Part A / Part B、回滚、写版本头、窗口捕捉、重启、规则集比对。

## tools/compare/ — 两个镜像之间逐项比对

都在 WSL 里跑（除了标 \* 的，Windows 上也行）。

| 文件 | 做什么 |
| --- | --- |
| `compare-images-20261223.py` \* | 按内容比两个镜像（列表和清单） |
| `compare-kernel-configs-20261223.py` \* | 两个内核配置逐项比 |
| `compare-squashfs-content-20261224.py` \* | 两个解开的根文件系统里逐个文件比字节；文本文件给出不同的行 |
| `compare-apk-db-20261224.py` \* | 包管理器的记录逐条比（名字、版本、哪些字段不同） |
| `compare-nand-dump.py` \* | 把 `nand dump` 的控制台记录和一个文件比（核对读回来的一页） |
| `uimage-kernels-20261224.py` \* | 两个 uImage 里的内核解压出来比 |
| `kernel-align5-20261224.py` \* | 两个不压缩的内核逐字比，每一个不同的字都要能解释 |
| `kernel-symseq-al-am-20261224.py` \* | 两个内核的函数按符号顺序配对：谁多谁少、搬了多远、哪些字节真变了 |
| `dtb-compare-20261225.py` | 两个镜像里的设备树当文本比（要 `E2628_WORK_WSL`） |
| `audit-elf-needed-20261225.sh` | 每个 ELF 依赖的共享库在镜像里都找得到（要 `E2628_WORK_WSL`） |
| `check-undef-20261223.py` \* | 模块用到的符号，内核或别的模块都导出（带 `--selftest`） |

## tools/re/ — 读 U-Boot 和内核镜像的小工具

都是只读的 Python 脚本，路径从命令行给。

| 文件 | 做什么 |
| --- | --- |
| `uboot-cmdtable.py` | 从 U-Boot 镜像里把命令表直接读出来（每一条的七个字） |
| `uboot-tables.py` | 读出镜像里给定地址的字符串和命令表 |
| `uboot-default-env.py` | 读出编译进去的默认环境变量 |
| `extract-dtb.py` | 从 uImage 里取出追加的设备树，报告它的范围 |
| `check-cmdline-20261222e.py` | 列出两个镜像的内核里所有 NUL 结尾的字符串（查内核命令行用） |
| `compare-kernel-proper.py` | 比两个 ramboot uImage 里 initramfs 之外的部分 |

`tools/uboot-re/cmdtable.txt` 是 `uboot-cmdtable.py` 从这台机器的 U-Boot 里读出来的 43 条命令；
串口工具的白名单和它的自检都读这个文件，所以它放在工具旁边的那个目录里。
