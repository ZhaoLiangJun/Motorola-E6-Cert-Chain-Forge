# 摩托罗拉 E6 证书链管理工具

面向 Motorola E6（EZX / Linux 平台）的证书链生成、mpkg 签名与真机部署工具，纯 Python + tkinter，可打包为单个 EXE。

## 功能

- **① 创建证链**：生成三层链（HAB CA → 域根 DOMAIN.162-1 → 签名证书），输出 PEM / DER / 策略文件，结构可直接通过设备 `verifyPath`
- **② 签名校验**：重签 mpkg / desktop，解析 `EzXApp-Exec-RSA-SHA1` 与 `EzXApp-Certificate-1-1` 两条目，独立验签
- **③④ 注册键值 / 注册登记**：按包内 `.desktop` 自动填充，生成 SysRegistry / SysMenuTree / SysMime 三段
- **⑤ 设备策略**：`_certmgt_domain.txt` 写入、`mount --bind` 覆盖只读分区、重启 am、校时、回读效验
- **⑥ 密文解析 / ⑦ 密钥详情**：RSA 填充块逐段拆解，P/Q/D/DP/DQ/QINV 全参数
- **⑧ 官方对照 / ⑨ 创建证书 / ⑩ 复刻证书**：与官方五样本比对，单张证书生成与克隆
- **⑪ 设备探针 / ⑫ 文件传输 / ⑬ 日志 / ⑭ 证书工具**
- 传输通道按效率自动优选：FTP > HTTP(wget) > telnet 分块 > USB > SMB

## 环境要求

- Windows 10/11，Python 3.11+（开发用 3.15）
- `cryptography`、`windnd`（拖放，可选）

```bash
pip install cryptography windnd
```

## 运行

```bash
python E6CertChainForge.py
```

自检（不开界面，写 `selftest_report.txt`）：

```bash
python E6CertChainForge.py --selftest
```

## 打包

```bash
pyinstaller --onefile --windowed --name 摩托罗拉E6证书管理工具 ^
  --icon app.ico --version-file version_info.txt ^
  --add-binary "_builddll\python3t.dll;." ^
  --hidden-import cryptography --hidden-import windnd ^
  --hidden-import e6forge --hidden-import e6remote --hidden-import e6transfer ^
  E6CertChainForge.py
```

## 模块

| 文件 | 职责 |
| --- | --- |
| `E6CertChainForge.py` | 主程序（GUI + 全部页签逻辑） |
| `e6forge.py` | 证书链生成、mpkg 打包、链库管理、desktop 解析 |
| `e6remote.py` | telnet / FTP 通道、分块传输、设备扫描 |
| `e6transfer.py` | 多通道探测与自动优选 |

## 说明

- 设备默认地址 `192.168.16.2`，root，空密码；首次使用请在 ② 页确认。
- 生成的 `chains/` 目录含**私钥**，已在 `.gitignore` 中排除，请勿手动提交。
- 仅用于自有设备的研究与恢复，请遵守当地法律与设备保修条款。

## 许可

MIT
