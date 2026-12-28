# 随机Plus

![icon](icon.png)

随机Plus 是一个硬件熵混合随机数生成器。每生成**一位**随机数，它都会重新、独立地采集一次种子：毫秒级时间、各硬件实时温度，再加上 CPU 片上物理噪声源和系统熵池。种子长度 **8192 bit**，用一次就丢，各位之间不共享任何状态。

- 图形界面：双击 `随机Plus.exe`，点一下按钮生成一位
- 命令行 / 程序调用：`随机Plus.exe -n 100` 一次输出 100 位，每一位的种子单独采集
- 不用安装，不依赖 Python，单个 exe 拷到别的 Windows 电脑上也能用

---

## 文件说明

| 文件 | 说明 |
| --- | --- |
| `随机Plus.exe` | 免安装单文件程序（图形界面 + 命令行） |
| `随机Plus.py` | 完整源码，exe 就是用它打包的 |
| `make_icon.py` | 图标生成脚本（Pillow 程序化绘制） |
| `icon.ico` / `icon.png` | 多尺寸程序图标 / 预览图 |
| `README.md` | 本说明 |

---

## 种子从哪里来

每一位随机数都会把下面这些来源重新读一遍：

| 熵源 | 内容 | 读取方式 |
| --- | --- | --- |
| 时间 | 精确到毫秒的本地时间字符串，外加 `time_ns`、`perf_counter_ns`、QPC 计数器、`GetSystemTimePreciseAsFileTime` 等纳秒级计时，采集开始和结束各读一次 | Python / kernel32 |
| 硬件温度 | ACPI 热区高精度温度（0.1 K）、NVIDIA GPU 核心温度 | Windows 性能计数器 PDH / NVML |
| GPU 实时遥测 | 功耗（mW）、核心/SM/显存频率、风扇转速、显存占用、利用率、累计能耗（mJ） | NVML |
| 系统实时计数 | 中断速率、上下文切换、CPU 性能百分比与频率、CPU 占用、可用内存、磁盘吞吐 | PDH |
| CPU 执行抖动 | 256 次微小运算的耗时差（受缓存、中断、调度影响） | 高精度计时器 |
| CPU 物理真随机 | **RDSEED** 512 bit + RDRAND 512 bit：Intel/AMD 片上基于电路热噪声的硬件随机源 | 机器码直接执行指令（先用 CPUID 检测是否支持） |
| 系统熵池 | 512 bit | `os.urandom` → Windows `BCryptGenRandom` |

某个来源不可用时（比如没有 NVIDIA 显卡，或者 CPU 不支持 RDSEED）会自动跳过，其余来源照常工作。运行 `随机Plus.exe --sources` 可以看到本机实际能用的来源和当前温度。

### 种子怎么拼出来

```mermaid
flowchart LR
    T["毫秒时间"] --> H1["SHA3-512"]
    W["硬件温度"] --> H2["SHA3-512"]
    G["GPU 遥测"] --> H3["SHA3-512"]
    S["系统计数"] --> H4["SHA3-512"]
    J["CPU 抖动"] --> H5["SHA3-512"]
    R["RDSEED/RDRAND"] --> H6["SHA3-512"]
    O["系统熵池"] --> H7["SHA3-512"]
    H1 & H2 & H3 & H4 & H5 & H6 & H7 --> C["拼接 3584 bit + 原始数据"]
    C --> X["SHAKE-256 扩展"]
    X --> SEED["8192 bit 单次种子"]
    SEED --> U["拒绝采样"]
    U --> V["一位随机数"]
```

1. 每个来源先单独用 SHA3-512 压成 512 bit 的一段（带来源名做域分隔），所以段与段之间互不相关；
2. 7 段拼接后连同原始采样数据一起送进 SHAKE-256，扩展成 8192 bit 种子；
3. 用种子派生字节流，通过**拒绝采样**映射到目标区间，结果没有取模偏差；
4. 种子用完立刻丢掉。下一位从第 1 步重新采集，不复用上一位的任何中间量。

---

## 图形界面

双击 `随机Plus.exe`（或者运行 `python 随机Plus.py`）：

- **生成一位真随机数**：点按钮，或者按空格 / 回车
- **熵源实时表**：点击右上角「● 熵源实时表」打开独立实时监测窗，后台线程流畅采样（支持 `30Hz` / `15Hz` / `5Hz` 切换与空格暂停），逐行展示 8 路熵源的实时读数、动态指标与微波形，下方同步绘制硬件热电/系统噪声四通道趋势曲线及完整 8192 bit 混合种子实时熵场（64×16 字节色块与香农熵/指纹）
- 模式：`单个数字 0–9`，或者 `自定义范围`（支持负数和任意大整数）
- **批量生成**：填好位数后点「批量生成」，每一位仍然单独采集种子，后台运行，不卡界面
- 信息区显示这一位的种子时间（毫秒）、实时温度、参与的熵源、种子长度、种子指纹（SHA-256 前 24 位，只用来区分，不能还原种子）和采集耗时
- 结果记录可以一键复制或清空

---

## 命令行 / 被其它程序调用

```text
随机Plus.exe [-n 位数] [--min 最小值] [--max 最大值] [--sep 分隔符]
             [--json] [--detail] [-o 文件] [--sources] [--selftest [N]] [--gui]
```

| 参数 | 说明 |
| --- | --- |
| `-n, --count` | 生成多少位（个），默认 1 |
| `--min` / `--max` | 取值范围（含两端），默认 0~9 |
| `--sep` | 分隔符。0~9 模式默认直接拼接，其它范围默认每行一个；支持 `\n`、`\t` |
| `--json` | 输出 JSON：`{"count","min","max","seed_bits_per_value","values","joined"}` |
| `--detail` | 和 `--json` 一起用，附上每一位的种子时间、温度、熵源、种子指纹、采集耗时 |
| `-o, --out` | 结果同时写入文件（UTF-8） |
| `--sources` | 查看本机熵源与传感器状态 |
| `--selftest [N]` | 统计自检（卡方 + 相邻重复检验），默认 10000 位 |
| `--gui` | 强制打开图形界面 |

约定：标准输出为 UTF-8；成功返回 0，参数错误返回 2，自检未通过返回 1。

### 调用示例

```bat
:: 32 位数字直接拼接
随机Plus.exe -n 32
:: 掷 5 次骰子，逗号分隔
随机Plus.exe -n 5 --min 1 --max 6 --sep ,
:: 写入文件
随机Plus.exe -n 1000 -o result.txt
```

```python
# Python
import subprocess, json
out = subprocess.run([r".\随机Plus.exe", "-n", "16", "--json"],
                     capture_output=True, text=True, encoding="utf-8").stdout
print(json.loads(out)["values"])
```

```powershell
# PowerShell
$digits = & ".\随机Plus.exe" -n 16
```

```csharp
// C#
var p = Process.Start(new ProcessStartInfo("随机Plus.exe", "-n 16") {
    RedirectStandardOutput = true, UseShellExecute = false, CreateNoWindow = true,
    StandardOutputEncoding = Encoding.UTF8 });
string digits = p.StandardOutput.ReadToEnd().Trim();
```

Python 项目也可以直接导入源码，省掉进程启动的开销：

```python
import importlib.util
spec = importlib.util.spec_from_file_location("rp", r".\随机Plus.py")
rp = importlib.util.module_from_spec(spec); spec.loader.exec_module(rp)
eng = rp.EntropyEngine()
print(eng.generate(0, 9).value)                              # 一位
print([r.value for r in eng.generate_many(10, 1, 100)])      # 10 个，各自独立种子
```

---

## 实测（本机 i9-14900HX + RTX 4070 Ti SUPER）

- 每一位种子采集 + 生成约 **3~5 ms**；3000 位用时 14 s
- 3000 位自检：卡方 χ² = 12.26（df = 9，p = 0.01 临界值 21.67）通过；相邻重复 z = −0.24 通过
- 本机可用熵源：毫秒时间、ACPI 热区温度、GPU 温度/遥测、7 项系统计数、CPU 抖动、RDSEED、RDRAND、系统熵池
- exe 是单文件打包，每次启动要先自解压，命令行调用一次大约多 1 s 的启动时间。大批量请用 `-n` 一次取完，不要循环调用 exe

---

## 关于“真随机”的说明

- **温度和时间本身熵很少。** 温度读数精度只有 0.1~1 °C，短时间内几乎不变；毫秒时间也容易被估出来。按要求它们每一位都会参与混合，但真正提供不可预测性的是 **CPU 片上物理噪声源 RDSEED/RDRAND、系统熵池和 CPU 执行抖动**。RDSEED 输出的是芯片内部热噪声采样，属于物理真随机源。
- **8192 bit 是种子长度，不等于有 8192 bit 的熵。** 每一位实际注入的不可预测量主要来自 RDSEED + RDRAND + 系统熵池，大约 1536 bit，已经远超任何穷举能力（2^256 就已经不可能穷举）。
- **为什么没法反推。** 输出经过 SHA3/SHAKE 处理，每一位又用完全独立的新种子，不存在可以拟合的内部状态或周期。已知前面任意多位，都没法推出下一位。
- **严格意义上，任何软件都不能“数学上绝对保证”是真随机。** 随机性最终取决于硬件噪声源本身是否可靠。本程序做了多源冗余：任何一个来源失效甚至被人控制，只要还有一个来源正常，输出就仍然不可预测；另外对 RDSEED/RDRAND 做了上电健康检查（全 0、全 1、重复值会自动停用）。
- 硬盘温度在 Windows 下需要管理员权限，读取也慢（约 0.5 s/次），所以没有放进每一位的采集里。CPU 核心温度没有公开接口，用 ACPI 热区温度代替。

---

## 重新构建

```powershell
pip install pyinstaller pillow
python make_icon.py
pyinstaller --onefile --hide-console hide-early --name 随机Plus --icon icon.ico --add-data "icon.ico;." 随机Plus.py
```

`--hide-console hide-early` 的作用：双击启动时自动隐藏控制台，只显示图形窗口；从命令行或其它程序调用时，正常输出到标准输出。

运行环境：Windows 10/11 x64。源码运行需要 Python 3.8+，只用标准库，图形界面用 tkinter。
