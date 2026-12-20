# USB NCM Tether

本模块用于将手机的 USB 共享从 RNDIS 切换为 CDC-NCM，以便在 macOS 上使用手机的 USB 网络共享。

## 测试环境

- 小米 10 Pro（Mi 10 Pro / `cmi`），Android 13（MIUI）
- Magisk root
- macOS（使用系统原生 CDC-NCM 驱动，无需 HoRNDIS）

> 需要手机内核和 init 脚本支持 `ncm` USB gadget 功能。

## 构建

需要 Go、make、zip：

```bash
make build     # 交叉编译 linux/arm64 的 dhcp_usb0
make package   # 生成
```

构建产物位于 dist/usb_ncm_tether-v1.0.zip

## 配置

默认参数位于 `module/service.sh` 顶部：

- 手机端地址：`192.168.233.1/24`
- DHCP 地址池：`192.168.233.20 - 192.168.233.250`
- DNS：`223.5.5.5, 119.29.29.29`

修改后重新执行 `make package` 并重新安装模块。

## 日志

```text
/data/adb/modules/usb_ncm_tether/run/daemon.log
/data/adb/modules/usb_ncm_tether/run/dhcp.log
```
