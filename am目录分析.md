# /usr/SYSqtapp/am 六文件分析

对象：真机 `192.168.16.2`（telnet root，只读）之 `/usr/SYSqtapp/am`，另用固件 `CG43\usr\SYSqtapp\am` 的同名文件做本地静态分析（两处尺寸完全一致）。

## 一句话结论

这个目录是 EZX 的**应用管理器（Application Manager，即桌面/主屏主程序）**，六个文件分工是：一个常驻主程序（am）、三份应用注册数据库（SysRegistry / SysMenuTree / SysMime）、两个由主程序拉起的辅助进程（statmemprog / idlefetchdb）。

## 逐文件

| 文件 | 大小 | 类型 | 作用 |
|---|---|---|---|
| `am` | 590 596 B | ELF32 ARM，EXEC | 桌面主进程。当前正在运行（`/proc/6889`、`/proc/6890`）。管应用列表、分类文件夹、图标、启动/卸载、属性与权限、MIME 分发、系统状态服务、通知栏、任务管理、壁纸与屏保；并负责拉起 `statmemprog`、`idlefetchdb`（二进制内直接带 `/usr/SYSqtapp/am/statmemprog &`、`/usr/SYSqtapp/am/idlefetchdb&`）。 |
| `SysRegistry` | 23 503 B | 只读文本，71 段 | 应用注册总表。每段 UUID = 一个分类或一个应用。Type=1 分类 7 条、Type=2 本地应用 60 条、Type=4 MIME 处理项 3 条、Type=3 URL 快捷方式 1 条（Y Portal）。字段：Type / Attribute / BigIcon / Icon / AniIcon / LockEnabled / FixedPosition / FixedAllPosition / Name / Directory / Exec / Args / UserID / GroupID / Daemon。 |
| `SysMenuTree` | 2 936 B | 只读文本 | 菜单树。根段 `2a58c0d6-…` 的 `Items` 列出 7 个分类 UUID；随后每个分类段再用 `Items` 列出本类应用的 UUID **顺序**。即"图标归类 + 排列顺序"。其中 3 个分类段（`67dc1191…`/`48973844…`/`3bb7f1b5…`）Items 为空。 |
| `SysMime` | 4 764 B | 只读文本，39 段 | MIME → 应用映射。每段形如 `[image/jpeg]` + `AppList = {uuid};{uuid};` + `AppID = {默认}`。`image/*` 默认 `9faafa35-0688-4529-8310-04f215cb2d0c`（FileMgr），备选 `5382eeae…`；`text/html` → `95ffa462…`（浏览器）。 |
| `statmemprog` | 24 032 B | ELF32 ARM，EXEC | 应用/数据库占用统计器（`AM_StatMem`）。算每个应用与各库在 flash 上的体积，经 ZMsg 主题 `EZX/AM_STAT_MEM_PROG_START_OK`、`..._GET_APPS_SIZE`、`..._FILL_APPS_NEXT`、`..._FILL_APPS_FINISH`、`..._SYS_BUSY`、`..._PROG_QUIT` 汇报给 am。对应界面"应用程序管理 → 存储占用"。 |
| `idlefetchdb` | 21 500 B | ELF32 ARM，EXEC | 待机屏数据预取（`IDLE_FetchDB`）。提前读日历/闹钟/联系人/世界时钟，避免待机界面等查询；ZMsg 主题 `idle_calendardb`、`_ready`、`_null`、`_quit`。链接 `libezxcalendarengine`、`libezxalarmserver`（`AM_AlarmServer::addAlarm/removeAlarm`）、`libezxicalendar`、`libezxworldcity`。 |

## 关键内部结构（来自 am 的符号与字符串）

- 注册表读取：`AM_RegistryManager::initRegistry` / `initRegistryFiles` / `getConfigFileName(RegFileType)` / `getAppObjById` / `slotAppInstalled` / `slotAppUnInstalled` / `slotAddAppToFolder`。
- 应用数据：`AM_AppDataInterface::getAppLnkById`、`getRootFolder`、`getAllAppList`、`changeFolder`、`getAutoRunApps`。
- 启动链路：`AM_Launcher::launchApp(...)`、`AM_LauncherInterface::autoOpenWithAnotherApp`、`AM_ActionData::invoke`。
- MIME：`AM_MimeType::instance/update`、`getAppByExtEx`。
- 安全：`AM_SecurityManager::verifySecurityByLaunch(...)` —— 与之前逆过的 `verifySecurityByInstall` 同一族，说明**点图标启动时也会走一次安全校验**。
- Java：`AM_JavaPackageManager::preload`、`J2ME_JAID_Registry`，配合 `/ezxlocal/.system/java/*`、`/ezxlocal/.preload/JavaDB`。

## 出厂副本的来路（重要）

`/usr/data_resource/preloadapps/` 里放着一套原始副本：

```
ActionRegistry      2 843 B
SysMenuTree         2 634 B   ← 与 /usr/SYSqtapp/am 的 2 936 B 不同
SysMime             4 642 B   ← 与 4 764 B 不同
SysPluginRegistry   1 127 B
SysRegistry        23 503 B   ← 与目标目录完全同尺寸
qtapps/ javaapps/
```

说明 `/usr/SYSqtapp/am` 下的三份是"被安装/被改写后"的现行版本，工厂恢复时从 `preloadapps` 推回。你之前在 MMC 上看到的 `UserMenuTree.fixed.bak` 就是这套菜单树被手工改过的备份。

## 对现有工具的启示（尚未实现）

一个应用要在桌面出现，需要三处同时成立：

1. 程序目录落在 `Directory` 指定位置（`/usr/SYSqtapp/<xxx>` 或 `/mmc/mmca1/.system/QTDownLoad/<xxx>`）；
2. `SysRegistry` 里有它的 UUID 段（`.desktop` 的 `AppID` 必须等于这个 UUID）；
3. `SysMenuTree` 某个分类的 `Items` 里出现该 UUID（决定归类和顺序），要按文件类型打开还要在 `SysMime` 里登记。

现有 `E6CertChainForge` 的 ④ 页只产出 `.desktop` 本身，**不产出这三份文件的补丁片段**——这是下一个可加的能力：生成"注册三件套"差分片段（新段 + Items 追加 + Mime 段），并给出插入位置。另一条更省事的路是走 mpkg：`AM_QtPackageManager` 装完会调 `slotAppInstalled` 自动注册。

## 证据文件

- 现场只读采集：`am1.log`（目录清单）、`am2.log`（三份文本头部）、`am3.log`（SysRegistry 字段）、`am4.log`、`am5.log`（用户级覆盖文件不存在）、`am6.log`（preloadapps 副本 + am 进程在跑）。
- 本地静态分析：`am_report.txt`（三二进制 ELF 头 + 3346/214/247 条 strings 摘要）、`am_report2.txt`（am 的注册表路径字符串、SysRegistry 段/Type/Name/Directory/Exec 统计、SysMime 39 个 MIME、SysMenuTree 段头）。
