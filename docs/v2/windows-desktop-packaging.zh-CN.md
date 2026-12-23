# TraceVeil V2 Windows 桌面打包与真机验证说明（V2-04-10）

本文档说明 Windows 桌面独立产物的可重复构建方式、三层验证边界以及当前实测平台范围。

## 1. 构建依赖隔离原则

- 核心运行时包 [`pyproject.toml`](../../pyproject.toml) 保持**零第三方运行时依赖**（`dependencies = []`），命令行与无头环境不依赖 GUI 或打包工具。
- [`build_windows_desktop.py`](../../scripts/build_windows_desktop.py) 调用仓库内的 [`tools/desktop_build.py`](../../tools/desktop_build.py) 构建产物。[`desktop_bundle.py`](../../src/traceveil/v2/desktop_bundle.py) 提供随包安装的桌面入口与窗口检查。PyInstaller 使用 `--onedir --windowed`，分发时需保留整个产物目录。也可选择隔离 wheel + venv 启动器。
- `--build` 必须指定 `--out-dir`，目录须位于仓库外且为空或尚未创建。`--smoke` 省略该参数时会在检查结束后清理临时产物。

## 2. 三层验证区分（绝不混淆）

| 验证层级 | 入口函数 / 命令 | 核验内容 | 能否作为真机通过证据 |
| --- | --- | --- | --- |
| 1. 构建脚本与环境检查 | `py -3.13 scripts/build_windows_desktop.py --check` | 构建脚本存在性、零运行时依赖边界、Windows/Tk/PyInstaller 环境探测 + 无头替身回归 | **否**（`headless_double_regression`，`counts_as_real_machine_evidence: false`） |
| 2. 独立产物构建 | `py -3.13 scripts/build_windows_desktop.py --build --out-dir <仓库外目录>` | 干净副本打包 `traceveil-desktop.exe`（含内置 `v2/data` 合成样本），输出文件数与 SHA-256 | 仅证明构建完成 |
| 3. 真机实际窗口冒烟 | `py -3.13 scripts/build_windows_desktop.py --smoke --out-dir <仓库外目录>` | 从**空目录**启动真实产物（剥离 `PYTHONPATH`），渲染真实 Windows Tk 窗口，离线加载 504 合成示例、核对预览与修订失效、清空并退出码 0；断言零剪贴板读取、界面零绝对开发路径、空目录零残留写入 | **是**（`real_windows_tk_artifact`，`counts_as_real_machine_evidence: true`） |

## 3. 可重现验证命令

```powershell
# 1) 构建脚本检查 + 无头替身回归
py -3.13 scripts/build_windows_desktop.py --check

# 2) 构建并从空目录执行真实 Windows 窗口冒烟（全部落盘在临时目录）
py -3.13 scripts/build_windows_desktop.py --smoke

# 3) 运行 V2-04-10 自动化回归测试
$env:PYTHONDONTWRITEBYTECODE='1'; $env:PYTHONPATH='src;tests'
py -3.13 -m unittest test_v2_04_10_desktop_bundle -v
```

## 4. 已验证与未验证平台

- **已验证**：本机 Windows（Python 3.13 + Tkinter + PyInstaller 6.12.0 `--onedir --windowed` 独立可执行产物）。
- **未验证**：Linux 桌面、macOS 桌面、签名与对外分发渠道（均不声称已通过）。
