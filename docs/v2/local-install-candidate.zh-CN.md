# 本地安装候选与包内容核查

本说明记录 TraceVeil CLI 的离线 wheel 核查入口、输出和本机实测边界。它不代表桌面安装包验证，也不执行签名、上传或发布。

## 运行核查

在仓库根目录用本机 Python 3.13 运行：

```powershell
$env:PYTHONPATH = (Join-Path $PWD 'src')
$env:PYTHONDONTWRITEBYTECODE = '1'
py -3.13 -m traceveil.v2.package_audit
```

核查器将必要的源码、`pyproject.toml`、README、许可、V2 合成包资源及声明的 schema/example 文件复制到仓库外的临时目录；在那里构建两份 wheel，比较解压后的成员和逻辑内容，再将第一份安装到全新的临时虚拟环境。pip 禁用索引和依赖下载。安装后的命令从另一个临时工作目录运行，导入位置必须落在该虚拟环境内。测试进程还会屏蔽 `tkinter` 导入，验证 CLI 冒烟不依赖图形模块。临时 wheel、虚拟环境和候选文件会在核查结束后清理。

成功时，标准输出为 `traceveil-package-audit-v1` JSON，包含：

- 本地候选 wheel 的 SHA-256、版本和 wheel 内成员清单；
- 构建输入的相对路径与逐文件 SHA-256，以及汇总 manifest SHA-256；
- wheel 声明的运行依赖；
- 两次构建的逻辑内容差异、隔离安装位置、源码树构建残留状态；
- 每个安装后冒烟步骤的名称。

失败时，标准错误只包含固定错误码 JSON。输出不包含仓库绝对路径、异常堆栈或候选正文。自动拒绝开发历史目录、测试/缓存成员、内部简报和清单外文件；还会拒绝重复或不规范的归档成员、源文件哈希与 wheel 不一致、以及当前工作区或用户目录路径进入候选。

## 本机实测记录

2026 年 12 月 16 日在 Windows、Python 3.13 上运行 `test_v2_08_02_package_audit.py`，结果 **2/2 通过**。测试从合成项目数据重建两次本地 wheel，确认逻辑内容一致、归档成员/依赖和 SHA-256 清单可读、所有 `traceveil.v2/data` 资源均入包，并在仓库外新建环境安装成功。安装后的 `--version`、`demo`、`prepare → audit` 均通过；未知但合法的第三方文本返回 3，缺失来源返回 2，预先存在的输出文件返回 2 且原字节保持不变。人工加入 `.concord` 成员的归档以固定拒绝码失败。

同日直接运行上述模块入口的实测 JSON 摘要：候选 SHA-256 为 `9f969976ac0ce82dc0b8f77198ef24cd0a351b829544fc9e36b1e963c0257656`，输入清单 SHA-256 为 `08d130a2ef750cf0b7a204b1fee215090216df8dcf8b2768cc1e0986b43a6b71`，输入 77 个文件、wheel 80 个成员，运行依赖 0 项，重建逻辑差异为空。候选仅临时存在，命令每次都会重建并打印当次哈希。

V2-04-07 的独立 CLI wheel 冒烟也已通过：从安装环境执行 `--version`、`demo` 和 `prepare → audit`，屏蔽图形导入后仍可运行；wheel 元数据没有运行时依赖。该证据只覆盖本机 Windows Python 3.13。

`V2-04-10` 的 Windows 桌面打包与真实窗口验证由独立任务记录；本说明不把 CLI 测试算作桌面证据。Linux、macOS、Python 3.11 与真实桌面产物均未由本次 V2-08-02 核验，不能据此宣称已验证。
