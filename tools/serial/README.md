# 串口工具 e2628uart.py

和这台机器的 U-Boot、和试运行的镜像打交道的工具。Python 3 + pyserial。

```
py -3 e2628uart.py --help
```

## 它做什么

`enter`、`run`、`shell`、`reboot-enter` 把人需要对着串口做的三步按键自动化：在 `*** Press 1 means
entering boot mode ***` 之后的 3 秒窗口里发 `1`，替你输口令，再按一个键停在 `=>` 提示符。

**每条命令先过白名单再发出去。** 写闪存（`nand write`、`nand erase`）、存环境（`saveenv`）、进"升级"路径
（`bootz`、`bootk` 一类）、碰看门狗、改内存（`mw`、`go`）的命令，不在对应的开关打开时一律不发。开关是显式的：

| 开关 | 允许什么 |
| --- | --- |
| `--allow-boot` | `bootm` / `reset`（`reboot-enter` 里的 `reboot`） |
| `--allow-flash` | B 槽内核区和根文件系统区里的 `nand write` 和按块对齐的 `nand erase` |
| `--allow-erase` | 只允许 `nand erase 0x3a20000 0x20000`（B 槽的版本头块） |
| `--allow-header` | 只允许 `nand write 0x42000000 0x3a20000 0x20000`（版本头，最后写） |
| `--allow-overlay` | `rootfs_data` 分区（版本头后面的可写层）的擦和它的第一个块的写 |

U-Boot 这边没有的命令（比如 `crc32`）它不会替你"凑"出来；`tftp` 传完要核对字节数（`--expect-tftp-size`，
少一个字节就停）；每次往内存里传东西之前它先发 `bdinfo`，读 U-Boot 自己的栈在哪，下载会进到 1 MiB 以内
就拒绝开始。

进了 Linux 以后（`--then-script`，或者 `linux-run`）它只按白名单做只读检查（`insmod` 只有带
`--allow-insmod` 才行）。

## 子命令

| | |
| --- | --- |
| `ports` | 列出串口（什么都不打开） |
| `capture` | 只记录，不发任何字节 |
| `enter` | 自动完成通到 `=>` 的三步按键（等上电横幅：先断电，运行它，再上电） |
| `run` | 发一个命令文件，一条命令一个提示符，每条先检查 |
| `shell` | 交互控制台，每一行先检查再发 |
| `reboot-enter` | 在运行着的镜像里：`reboot`，然后是通到 `=>` 的按键 |
| `tftp` | 只读的 TFTP 服务，绑定在一个地址上 |
| `linux-run` | 启动起来的镜像里的只读检查 |
| `check-script` | 离线：拿一个命令文件过一遍白名单 |
| `set-password` | 把进 U-Boot 的口令存进本地文件（输入时不回显） |
| `verify-password` | 把存下的口令和 U-Boot 镜像里的 SHA-1 摘要比 |
| `selftest` | 离线自检：白名单、掩码、enter / run 的状态机、TFTP 服务 |

## 命令文件（`scripts/`）

一行一条命令，`#` 起头的是注释；每个文件的头几行写着它要什么开关、会改什么。编号是它们在流程里的位置：

| | |
| --- | --- |
| `00-triage-install.txt`、`01-triage.txt` | 只读体检（版本头、坏块、环境、`bdinfo`） |
| `02-ramboot-prep.txt`、`03-ramboot.txt` | 第一次试启动：把内存版的镜像 TFTP 进来、`bootm`（不写闪存） |
| `10-erase-slotb-header-uboot.txt` | 擦掉 B 槽的版本头——回原厂，或者刷之前 |
| `20-linux-readonly.txt`、`2e-`、`2f-net-readonly.txt`、`22-pci-list.txt` | 起来的系统里的只读检查 |
| `30-write-slotb-body.txt`、`30a-readback-slotb.txt` | 写 B 槽（不含版本头）、只回读比对 |
| `30e-check-slotb.txt` | 写完以后、试启动之前：版本头还是空的、B 槽第一页是镜像的第一页 |
| `31-trial-boot-slotb.txt` | 试运行：从闪存读内核进内存，`bootm` |
| `32-write-header.txt`、`32a-readback-header.txt` | 写版本头、只回读比对 |
| `33-reset.txt` | 重启，让引导程序自己选槽 |
| `36-compare-kernel-area.txt` | U-Boot 读回运行着的系统写进去的内核区，和镜像比 |
| `04-mii-info.txt` | 读 MDIO 信息 |

`03-ramboot.txt`、`02-ramboot-prep.txt` 里带着那版内存镜像的哈希和字节数——换成你自己的镜像就要改。

## 关于自检

`selftest` 是对我那套完整的工作目录写的：它要读旁边的 `../uboot-re/cmdtable.txt`、全部命令文件和
`tftp-root/` 里的镜像。从仓库里直接跑，它会在缺文件的地方停下来。我没有改它，免得为了能跑而改掉它检查的东西。

## 口令

进 U-Boot 的口令不在这个仓库里。`set-password` 把它存进工具旁边的一个本地文件（`.gitignore` 挡着它）；
`enter` 和 `reboot-enter` 默认读那个文件。口令从哪来看 [docs/uboot-and-slots.md](../../docs/uboot-and-slots.md)。
