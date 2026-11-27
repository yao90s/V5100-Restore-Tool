# V5100 USB 还原工具

用于哈電族 V5100 和 V5100 Plus 的 USB 系统还原。在 64 位 Windows 下通过 WinUSB 连接设备。

## Windows 双击版

下载并双击 [Windows x64 EXE](https://github.com/yao90s/V5100-Restore-Tool/releases/download/v1.1.0/V5100-Restore-Windows-x64.exe)。选择下表中的镜像 ZIP 或解出的 `secur.data`。工具会显示镜像型号和版本。可先点「离线检查」，再让设备进入 USB 还原模式，点「开始还原」。

EXE 内置 Python、USB 运行库和两个原厂 H20。设备仍需配置 WinUSB。确认还原前请备份设备数据。窗口会显示进度和日志，日志文件保存在 `%LOCALAPPDATA%\V5100Restore\Logs`。EXE 未做 Authenticode 签名。

要用自编译的兼容 libusb DLL，可在运行前将 `V5100_LIBUSB_DLL` 设为 DLL 的绝对路径。运行库出处和许可文本在 EXE 所在 Release 的第三方许可包中。

## 选择镜像

按机器型号和地区选择镜像。Windows 双击版可直接读取 ZIP，Python 命令行版使用解出的 `secur.data`。镜像资产和 SHA-256 见 [v1.0.0 镜像 Release](https://github.com/yao90s/V5100-Restore-Tool/releases/tag/v1.0.0)。

| 设备与地区 | 镜像 | 子命令 | USB 写入单元 |
|---|---|---|---:|
| 普通版 V5100 大陆版 | [20051011](https://github.com/yao90s/V5100-Restore-Tool/releases/download/v1.0.0/V5100-CN-20051011.zip) | `flash` | 10,435 |
| 普通版 V5100 台版 | [20050808](https://github.com/yao90s/V5100-Restore-Tool/releases/download/v1.0.0/V5100-TW-20050808.zip) | `flash` | 8,815 |
| V5100 Plus，15 位序列号 | [20051102](https://github.com/yao90s/V5100-Restore-Tool/releases/download/v1.0.0/V5100-Plus-15-digit-20051102.zip) | `flash-plus` | 46,945 |

两种机型的 USB VID/PID 均为 `0930:6504`。GUI 从镜像头显示版本和地区，发送加载器前核对设备标识串 `TMP92CH21FG` 或 `TMP92CH21FG+`。Python 命令行工具按子命令从 `loaders/` 选择原厂 H20。

## Python 命令行版

1. 安装 Python 3.9 或更新版本。对进入还原模式的设备，用 Zadig 配置 WinUSB。
2. 在仓库根目录的 PowerShell 中安装依赖。

   ```powershell
   python -m pip install -r requirements.txt
   ```

3. 将解出的 `secur.data` 放入当前目录，或在命令中填写实际路径。先做离线检查。

   ```powershell
   # Plus
   python -X utf8 -u tools/v5100/usb_flash.py flash-plus .\secur.data --dry
   # 普通版
   python -X utf8 -u tools/v5100/usb_flash.py flash .\secur.data --dry
   ```

4. 让设备进入 USB 还原模式，再运行对应的还原命令。此操作会擦除并写入 NAND。

   ```powershell
   # Plus
   python -X utf8 -u tools/v5100/usb_flash.py flash-plus .\secur.data --log flash_plus.log
   # 普通版
   python -X utf8 -u tools/v5100/usb_flash.py flash .\secur.data --log flash.log
   ```

还原模式按键顺序为按住「桌面」和「F2」再按 RESET，进度条出现后松手。按屏幕提示选择 Y、N，再按 RESET。出现「系统损坏」后再按一次 RESET。

Plus 默认逐页写入。主机每发送一条 4,096 B 数据命令，就等待设备应答。看到 `刷机完成` 后按 RESET。若传输失败，日志会记录出错的块和 USB 端点状态。

普通大陆版与 Plus 已通过命令行真机还原，Plus 的 46,945 个单元写入用时 561.2 秒。Windows EXE 已独立启动，三份镜像均通过 EXE 离线检查。

## 其他输入和抓包

`flash` 也接受已解码镜像和已打包的 USB 载荷。已解码镜像缺少有效文件头时，通过 `--header <512 B USB 文件头>` 指定。使用 `--loader <H20 路径>` 可指定加载器。通过 `--help` 查看参数。

已有 USBPcap 生成的 `.pcapng` 时，先查看总线与设备地址，再预览回放。示例使用总线 1、地址 13。

```powershell
python tools/v5100/usbcap_extract.py capture.pcapng
python tools/v5100/usb_flash.py replay capture.pcapng --bus 1 --dev 13 --dry
```

## 从源码打包 Windows EXE

在装有 Tkinter 的 Windows x64 Python 环境中运行：

```powershell
python -m pip install -r requirements.txt pyinstaller==6.22.3
.\build_windows.ps1
```

EXE 默认输出到 `out/windows/dist/`，构建脚本会打印 SHA-256。
