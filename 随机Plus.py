# -*- coding: utf-8 -*-
"""
随机Plus —— 硬件熵混合真随机数生成器
=====================================

每生成“一位”随机数，都会重新、独立地采集一次种子：

  * 毫秒级时间（并附带纳秒级高精度计时器、QPC 计数器）
  * 各硬件实时温度：ACPI 主板/CPU 热区温度、NVIDIA GPU 核心温度
    以及 GPU 功耗、频率、风扇、显存、累计能耗等实时遥测
  * 系统实时计数：中断速率、上下文切换、CPU 性能/频率、内存、磁盘吞吐
  * CPU 执行抖动（Jitter）采样
  * CPU 片上硬件真随机数源 RDSEED / RDRAND（Intel/AMD 基于电路热噪声的 TRNG）
  * Windows 内核 CSPRNG（BCryptGenRandom）

各熵源分别经 SHA3-512 压缩为互不相关的段，拼接后用 SHAKE-256 扩展成
8192 bit 的单次种子，再通过拒绝采样无偏地映射到目标区间。种子用完即弃，
程序内部不保留任何跨位数的状态。

用法：
  无参数运行          -> 打开图形界面
  随机Plus -n 32      -> 命令行输出 32 位 0-9 随机数字（每一位独立种子）
  随机Plus -h         -> 查看全部参数
"""
from __future__ import annotations

import argparse
import collections
import ctypes
import datetime
import hashlib
import json
import math
import os
import platform
import queue
import struct
import sys
import threading
import time
from ctypes import wintypes

APP_NAME = "随机Plus"
APP_VERSION = "1.1.0"
SEED_BITS = 8192                # 每一位随机数所使用的种子长度
DOMAIN = b"RandomPlus/v1"
IS_WIN = os.name == "nt"


def resource_path(name: str) -> str:
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, name)


# ---------------------------------------------------------------------------
# 熵源 1：CPU 片上硬件真随机数（RDSEED / RDRAND）
# ---------------------------------------------------------------------------
class CpuHwRng:
    """通过一小段 x86-64 机器码直接执行 RDSEED / RDRAND 指令。

    RDSEED 直接输出 CPU 内部热噪声熵源经条件化后的结果（NIST SP 800-90B/C），
    是真正的物理随机源。执行前先用 CPUID 检测支持情况，不支持则自动跳过。
    """
    # push rbx; xor eax,eax; cpuid; pop rbx; ret          -> 最大功能号
    _CPUID_MAX = bytes.fromhex("5331C00FA25BC3")
    # push rbx; mov eax,1; cpuid; mov eax,ecx; pop rbx; ret
    _CPUID1_ECX = bytes.fromhex("53B8010000000FA289C85BC3")
    # push rbx; mov eax,7; xor ecx,ecx; cpuid; mov eax,ebx; pop rbx; ret
    _CPUID7_EBX = bytes.fromhex("53B80700000031C90FA289D85BC3")
    # int rd(uint64_t *out): 最多重试 128 次，成功写入 *out 并返回 1，否则返回 0
    _RDSEED64 = bytes.fromhex("BA80000000" "480FC7F8" "7209" "F390" "FFCA" "75F4"
                              "31C0" "C3" "488901" "B801000000" "C3")
    _RDRAND64 = bytes.fromhex("BA80000000" "480FC7F0" "7209" "F390" "FFCA" "75F4"
                              "31C0" "C3" "488901" "B801000000" "C3")

    def __init__(self) -> None:
        self.has_rdseed = False
        self.has_rdrand = False
        self._rdseed = None
        self._rdrand = None
        if not IS_WIN or struct.calcsize("P") != 8:
            return
        if platform.machine().lower() not in ("amd64", "x86_64"):
            return
        try:
            self._setup()
            self._health_check()
        except Exception:
            self.has_rdseed = self.has_rdrand = False

    def _setup(self) -> None:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.VirtualAlloc.restype = ctypes.c_void_p
        k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        k32.VirtualProtect.restype = wintypes.BOOL
        k32.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD,
                                       ctypes.POINTER(wintypes.DWORD)]
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        k32.FlushInstructionCache.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t]

        blobs = [self._CPUID_MAX, self._CPUID1_ECX, self._CPUID7_EBX, self._RDSEED64, self._RDRAND64]
        mem = k32.VirtualAlloc(None, 4096, 0x3000, 0x04)            # MEM_COMMIT|RESERVE, RW
        if not mem:
            return
        addrs = []
        for i, blob in enumerate(blobs):
            ctypes.memmove(mem + i * 64, blob, len(blob))
            addrs.append(mem + i * 64)
        old = wintypes.DWORD()
        if not k32.VirtualProtect(mem, 4096, 0x20, ctypes.byref(old)):  # PAGE_EXECUTE_READ
            return
        k32.FlushInstructionCache(k32.GetCurrentProcess(), mem, 4096)

        fn_u32 = ctypes.CFUNCTYPE(ctypes.c_uint32)
        fn_rd = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.POINTER(ctypes.c_uint64))
        max_leaf = fn_u32(addrs[0])()
        ecx1 = fn_u32(addrs[1])() if max_leaf >= 1 else 0
        ebx7 = fn_u32(addrs[2])() if max_leaf >= 7 else 0
        self.has_rdrand = bool((ecx1 >> 30) & 1)
        self.has_rdseed = bool((ebx7 >> 18) & 1)
        self._rdseed = fn_rd(addrs[3]) if self.has_rdseed else None
        self._rdrand = fn_rd(addrs[4]) if self.has_rdrand else None

    @staticmethod
    def _call(fn, words: int) -> bytes:
        out = bytearray()
        v = ctypes.c_uint64()
        for _ in range(words):
            if fn(ctypes.byref(v)) != 1:
                break
            out += struct.pack("<Q", v.value)
        return bytes(out)

    def _health_check(self) -> None:
        # 简单健康检测：不得出现全 0 / 全 1 / 重复字（防止已知的固件缺陷）
        for attr, fn in (("has_rdseed", self._rdseed), ("has_rdrand", self._rdrand)):
            if fn is None:
                continue
            words = self._call(fn, 16)
            vals = [words[i:i + 8] for i in range(0, len(words), 8)]
            bad = (len(vals) < 16 or len(set(vals)) != len(vals)
                   or any(w in (b"\x00" * 8, b"\xff" * 8) for w in vals))
            if bad:
                setattr(self, attr, False)

    def rdseed(self, words: int = 8) -> bytes:
        return self._call(self._rdseed, words) if self.has_rdseed else b""

    def rdrand(self, words: int = 8) -> bytes:
        return self._call(self._rdrand, words) if self.has_rdrand else b""


# ---------------------------------------------------------------------------
# 熵源 2：Windows 性能计数器（ACPI 热区温度 + 系统实时计数）
# ---------------------------------------------------------------------------
class _PdhUnion(ctypes.Union):
    _fields_ = [("longValue", ctypes.c_long), ("doubleValue", ctypes.c_double),
                ("largeValue", ctypes.c_longlong), ("strValue", ctypes.c_void_p)]


class _PdhFmtValue(ctypes.Structure):
    _fields_ = [("CStatus", wintypes.DWORD), ("u", _PdhUnion)]


class _PdhItem(ctypes.Structure):
    _fields_ = [("szName", ctypes.c_wchar_p), ("FmtValue", _PdhFmtValue)]


class PdhSensors:
    COUNTERS = [
        ("thermal", r"\Thermal Zone Information(*)\High Precision Temperature"),   # 0.1 K
        ("cpu_perf", r"\Processor Information(*)\% Processor Performance"),
        ("cpu_freq", r"\Processor Information(_Total)\Processor Frequency"),
        ("cpu_time", r"\Processor(_Total)\% Processor Time"),
        ("interrupts", r"\Processor(_Total)\Interrupts/sec"),
        ("ctx_switch", r"\System\Context Switches/sec"),
        ("mem_avail", r"\Memory\Available Bytes"),
        ("disk_bytes", r"\PhysicalDisk(_Total)\Disk Bytes/sec"),
    ]
    _FMT = 0x00000200 | 0x00008000           # PDH_FMT_DOUBLE | PDH_FMT_NOCAP100
    _MORE_DATA = 0x800007D2

    def __init__(self) -> None:
        self.ok = False
        self.counters = []
        if not IS_WIN:
            return
        try:
            pdh = ctypes.WinDLL("pdh")
            pdh.PdhOpenQueryW.restype = wintypes.DWORD
            pdh.PdhOpenQueryW.argtypes = [ctypes.c_wchar_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_void_p)]
            pdh.PdhAddEnglishCounterW.restype = wintypes.DWORD
            pdh.PdhAddEnglishCounterW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_size_t,
                                                  ctypes.POINTER(ctypes.c_void_p)]
            pdh.PdhCollectQueryData.restype = wintypes.DWORD
            pdh.PdhCollectQueryData.argtypes = [ctypes.c_void_p]
            pdh.PdhGetFormattedCounterArrayW.restype = wintypes.DWORD
            pdh.PdhGetFormattedCounterArrayW.argtypes = [ctypes.c_void_p, wintypes.DWORD,
                                                         ctypes.POINTER(wintypes.DWORD),
                                                         ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
            self.pdh = pdh
            self.q = ctypes.c_void_p()
            if pdh.PdhOpenQueryW(None, 0, ctypes.byref(self.q)) != 0:
                return
            for name, path in self.COUNTERS:
                h = ctypes.c_void_p()
                if pdh.PdhAddEnglishCounterW(self.q, path, 0, ctypes.byref(h)) == 0:
                    self.counters.append((name, h))
            pdh.PdhCollectQueryData(self.q)
            self.ok = bool(self.counters)
        except Exception:
            self.ok = False

    def read(self) -> dict:
        out: dict = {}
        if not self.ok:
            return out
        try:
            self.pdh.PdhCollectQueryData(self.q)
            for name, h in self.counters:
                size, count = wintypes.DWORD(0), wintypes.DWORD(0)
                st = self.pdh.PdhGetFormattedCounterArrayW(h, self._FMT, ctypes.byref(size),
                                                          ctypes.byref(count), None)
                if st != self._MORE_DATA or size.value == 0:
                    continue
                buf = (ctypes.c_byte * size.value)()
                if self.pdh.PdhGetFormattedCounterArrayW(h, self._FMT, ctypes.byref(size),
                                                         ctypes.byref(count), buf) != 0:
                    continue
                items = ctypes.cast(buf, ctypes.POINTER(_PdhItem))
                vals = []
                for i in range(count.value):
                    it = items[i]
                    if it.FmtValue.CStatus in (0, 1):
                        vals.append((it.szName or "", it.FmtValue.u.doubleValue))
                out[name] = vals
        except Exception:
            pass
        return out


# ---------------------------------------------------------------------------
# 熵源 3：NVIDIA GPU 实时遥测（NVML）
# ---------------------------------------------------------------------------
class NvmlSensors:
    def __init__(self) -> None:
        self.ok = False
        self.devs = []
        cands = []
        if IS_WIN:
            sysroot = os.environ.get("SystemRoot", r"C:\Windows")
            cands = [os.path.join(sysroot, "System32", "nvml.dll"),
                     os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"),
                                  "NVIDIA Corporation", "NVSMI", "nvml.dll")]
        else:
            cands = ["libnvidia-ml.so.1"]
        self.lib = None
        for c in cands:
            try:
                self.lib = ctypes.CDLL(c)
                break
            except OSError:
                continue
        if self.lib is None:
            return
        try:
            if self.lib.nvmlInit_v2() != 0:
                return
            n = ctypes.c_uint()
            self.lib.nvmlDeviceGetCount_v2(ctypes.byref(n))
            for i in range(n.value):
                h = ctypes.c_void_p()
                if self.lib.nvmlDeviceGetHandleByIndex_v2(i, ctypes.byref(h)) == 0:
                    nm = ctypes.create_string_buffer(96)
                    self.lib.nvmlDeviceGetName(h, nm, 96)
                    self.devs.append((nm.value.decode("utf-8", "replace"), h))
            self.ok = bool(self.devs)
        except Exception:
            self.ok = False

    def read(self) -> list:
        res = []
        if not self.ok:
            return res
        lib = self.lib
        for name, h in self.devs:
            d = {"name": name}
            try:
                v = ctypes.c_uint()
                if lib.nvmlDeviceGetTemperature(h, 0, ctypes.byref(v)) == 0:
                    d["temp_c"] = v.value
                if lib.nvmlDeviceGetPowerUsage(h, ctypes.byref(v)) == 0:
                    d["power_mw"] = v.value
                for key, clk in (("clk_gfx", 0), ("clk_sm", 1), ("clk_mem", 2)):
                    if lib.nvmlDeviceGetClockInfo(h, clk, ctypes.byref(v)) == 0:
                        d[key] = v.value
                if lib.nvmlDeviceGetFanSpeed(h, ctypes.byref(v)) == 0:
                    d["fan_pct"] = v.value
                e = ctypes.c_ulonglong()
                if lib.nvmlDeviceGetTotalEnergyConsumption(h, ctypes.byref(e)) == 0:
                    d["energy_mj"] = e.value
                mem = (ctypes.c_ulonglong * 3)()
                if lib.nvmlDeviceGetMemoryInfo(h, mem) == 0:
                    d["mem_used"] = mem[2]
                util = (ctypes.c_uint * 2)()
                if lib.nvmlDeviceGetUtilizationRates(h, util) == 0:
                    d["util"] = (util[0], util[1])
            except Exception:
                pass
            res.append(d)
        return res


# ---------------------------------------------------------------------------
# 熵源 4：时间（毫秒级可读时间 + 多路纳秒计时器）
# ---------------------------------------------------------------------------
class TimeSource:
    def __init__(self) -> None:
        self.k32 = None
        if IS_WIN:
            try:
                self.k32 = ctypes.WinDLL("kernel32")
                self.k32.GetTickCount64.restype = ctypes.c_ulonglong
            except Exception:
                self.k32 = None

    def read(self):
        now = datetime.datetime.now()
        ms_str = now.strftime("%Y-%m-%d %H:%M:%S.") + f"{now.microsecond // 1000:03d}"
        raw = bytearray(ms_str.encode())
        raw += struct.pack("<qqqqq", time.time_ns(), time.perf_counter_ns(), time.monotonic_ns(),
                           time.process_time_ns(), time.thread_time_ns())
        if self.k32 is not None:
            qpc = ctypes.c_longlong()
            ft = ctypes.c_ulonglong()
            self.k32.QueryPerformanceCounter(ctypes.byref(qpc))
            self.k32.GetSystemTimePreciseAsFileTime(ctypes.byref(ft))
            raw += struct.pack("<qQQ", qpc.value, ft.value, self.k32.GetTickCount64())
        return ms_str, bytes(raw)


def cpu_jitter(samples: int = 256) -> bytes:
    """CPU 执行抖动：反复测量一小段运算的耗时，缓存/中断/调度带来的不确定性即为熵。"""
    pc = time.perf_counter_ns
    buf = bytearray()
    x = pc() & 0xFFFFFFFFFFFFFFFF
    prev = pc()
    for i in range(samples):
        for _ in range(1 + (x & 7)):
            x = (x * 6364136223846793005 + 1442695040888963407 + i) & 0xFFFFFFFFFFFFFFFF
        now = pc()
        buf += struct.pack("<I", (now - prev) & 0xFFFFFFFF)
        prev = now
    return bytes(buf)


# ---------------------------------------------------------------------------
# 结果对象与核心引擎
# ---------------------------------------------------------------------------
def _tz_name(name: str) -> str:
    """\\_TZ.TZ00 -> TZ00"""
    return name.replace("\\_TZ.", "").strip("\\") or name


class RandomResult:
    __slots__ = ("value", "lo", "hi", "seed_time", "seed_bits", "fingerprint",
                 "temps", "sources", "elapsed_ms")

    def to_dict(self) -> dict:
        return {k: getattr(self, k) for k in self.__slots__}


class EntropyEngine:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.time_src = TimeSource()
        self.hw = CpuHwRng()
        self.pdh = PdhSensors()
        self.nvml = NvmlSensors()

    # ---- 读取一次全部熵源的原始采样 ----
    def sample(self) -> dict:
        t0 = time.perf_counter_ns()
        t_ns = time.time_ns()
        ms_str, t_raw1 = self.time_src.read()
        with self.lock:
            pdh = self.pdh.read()
            gpu = self.nvml.read()
        jit = cpu_jitter(256)
        hw_seed = self.hw.rdseed(8)          # 512 bit 物理真随机
        hw_rand = self.hw.rdrand(8)          # 512 bit
        os_rng = os.urandom(64)              # 512 bit 内核 CSPRNG
        _, t_raw2 = self.time_src.read()
        elapsed = (time.perf_counter_ns() - t0) / 1e6
        return {"t_ns": t_ns, "ms_str": ms_str, "t_raw": t_raw1 + t_raw2, "pdh": pdh, "gpu": gpu,
                "jit": jit, "hw_seed": hw_seed, "hw_rand": hw_rand, "os_rng": os_rng, "elapsed": elapsed}

    # ---- 一次完整的独立种子采集 ----
    def collect_seed(self):
        seed, temps, sources, s = self.build_seed(self.sample())
        return seed, s["ms_str"], temps, sources, s["elapsed"]

    @staticmethod
    def build_seed(s: dict):
        ms_str, elapsed = s["ms_str"], s["elapsed"]
        pdh = dict(s["pdh"])
        gpu, jit = s["gpu"], s["jit"]
        hw_seed, hw_rand, os_rng = s["hw_seed"], s["hw_rand"], s["os_rng"]
        t_raw1, t_raw2 = s["t_raw"], b""
        thermal = pdh.pop("thermal", [])
        temps = {}
        for name, deci_k in thermal:
            temps[f"热区 {_tz_name(name)}"] = round(deci_k / 10.0 - 273.15, 2)
        for g in gpu:
            if "temp_c" in g:
                temps[f"GPU {g['name']}"] = float(g["temp_c"])

        sysinfo = repr(sorted(pdh.items())).encode() + struct.pack(
            "<QQ", os.getpid(), threading.get_ident())

        segments = [
            ("time", t_raw1 + t_raw2),
            ("temperature", repr(thermal).encode() + repr([g.get("temp_c") for g in gpu]).encode()),
            ("gpu_telemetry", repr(gpu).encode()),
            ("system_counters", sysinfo),
            ("cpu_jitter", jit),
            ("cpu_trng", hw_seed + hw_rand),
            ("os_csprng", os_rng),
        ]
        sources = ["毫秒时间"]
        if thermal:
            sources.append("ACPI热区温度")
        if gpu:
            sources.append("GPU温度/遥测")
        if pdh:
            sources.append("系统实时计数")
        sources.append("CPU抖动")
        if hw_seed:
            sources.append("CPU-RDSEED")
        if hw_rand:
            sources.append("CPU-RDRAND")
        sources.append("系统CSPRNG")

        # 各熵源先独立压缩为 512 bit 段，再拼接；段与段之间互不相关
        core = b"".join(hashlib.sha3_512(DOMAIN + b"/" + n.encode() + b"\x00" + raw).digest()
                        for n, raw in segments)
        raw_all = b"".join(struct.pack("<I", len(r)) + r for _, r in segments)
        seed = hashlib.shake_256(DOMAIN + b"/seed\x00" + core + raw_all).digest(SEED_BITS // 8)
        return seed, temps, sources, s

    @staticmethod
    def _map_uniform(seed: bytes, lo: int, hi: int):
        span = hi - lo + 1
        if span == 1:
            return lo
        nbits = (span - 1).bit_length()
        nbytes = (nbits + 7) // 8
        mask = (1 << nbits) - 1
        stream = hashlib.shake_256(DOMAIN + b"/out\x00" + seed).digest(max(512, nbytes * 64))
        for i in range(0, len(stream) - nbytes + 1, nbytes):
            v = int.from_bytes(stream[i:i + nbytes], "big") & mask
            if v < span:                       # 拒绝采样，保证完全无偏
                return lo + v
        return None

    def generate(self, lo: int = 0, hi: int = 9) -> RandomResult:
        if lo > hi:
            raise ValueError("最小值不能大于最大值")
        while True:
            seed, ms_str, temps, sources, elapsed = self.collect_seed()
            v = self._map_uniform(seed, lo, hi)
            if v is not None:
                break
        r = RandomResult()
        r.value, r.lo, r.hi = v, lo, hi
        r.seed_time = ms_str
        r.seed_bits = len(seed) * 8
        r.fingerprint = hashlib.sha256(seed).hexdigest()[:24]
        r.temps = temps
        r.sources = sources
        r.elapsed_ms = round(elapsed, 3)
        del seed
        return r

    def generate_many(self, count: int, lo: int = 0, hi: int = 9, callback=None):
        out = []
        for i in range(count):
            r = self.generate(lo, hi)          # 每一位都重新独立采集种子
            out.append(r)
            if callback:
                callback(i + 1, r)
        return out

    def describe(self) -> list:
        lines = []
        ms_str, _ = self.time_src.read()
        lines.append(("毫秒时间", ms_str))
        pdh = self.pdh.read()
        th = pdh.get("thermal", [])
        if th:
            lines.append(("ACPI 热区温度", "，".join(f"{_tz_name(n)} {v / 10 - 273.15:.1f}°C" for n, v in th)))
        else:
            lines.append(("ACPI 热区温度", "不可用"))
        gpu = self.nvml.read()
        if gpu:
            for g in gpu:
                lines.append((f"GPU {g['name']}",
                              f"{g.get('temp_c', '?')}°C，功耗 {g.get('power_mw', 0) / 1000:.2f} W，"
                              f"核心 {g.get('clk_gfx', '?')} MHz，风扇 {g.get('fan_pct', '?')}%"))
        else:
            lines.append(("GPU 遥测 (NVML)", "不可用"))
        others = [k for k in pdh if k != "thermal"]
        lines.append(("系统实时计数", f"{len(others)} 项可用（{', '.join(others)}）" if others else "不可用"))
        lines.append(("CPU RDSEED（物理真随机）", "可用" if self.hw.has_rdseed else "不可用"))
        lines.append(("CPU RDRAND", "可用" if self.hw.has_rdrand else "不可用"))
        lines.append(("系统 CSPRNG", "可用 (BCryptGenRandom)" if IS_WIN else "可用 (os.urandom)"))
        lines.append(("单次种子长度", f"{SEED_BITS} bit"))
        return lines


# ---------------------------------------------------------------------------
# 统计自检
# ---------------------------------------------------------------------------
def selftest(engine: EntropyEngine, n: int) -> int:
    print(f"正在生成 {n} 位 0-9 随机数字（每位独立种子）……", flush=True)
    t = time.perf_counter()
    digits = [engine.generate(0, 9).value for _ in range(n)]
    dt = time.perf_counter() - t
    counts = [digits.count(d) for d in range(10)]
    exp = n / 10
    chi2 = sum((c - exp) ** 2 / exp for c in counts)
    eq = sum(1 for a, b in zip(digits, digits[1:]) if a == b)
    m = n - 1
    z = (eq - m * 0.1) / ((m * 0.1 * 0.9) ** 0.5) if m > 0 else 0.0
    print(f"耗时 {dt:.2f} s，平均 {dt / n * 1000:.2f} ms/位")
    print("频数: " + "  ".join(f"{d}:{c}" for d, c in enumerate(counts)))
    ok1 = chi2 < 21.666
    ok2 = abs(z) < 2.576
    print(f"卡方检验 χ²={chi2:.3f} (df=9, p=0.01 临界 21.666) -> {'通过' if ok1 else '未通过'}")
    print(f"相邻重复检验 z={z:.3f} (|z|<2.576) -> {'通过' if ok2 else '未通过'}")
    return 0 if (ok1 and ok2) else 1


# ---------------------------------------------------------------------------
# 熵源实时表辅助与独立监测窗口
# ---------------------------------------------------------------------------
def _make_seed_palette() -> list:
    stops = [
        (0, (18, 22, 54)),
        (85, (88, 62, 224)),
        (170, (34, 211, 238)),
        (255, (255, 79, 139)),
    ]
    pal = []
    for v in range(256):
        for (x0, c0), (x1, c1) in zip(stops, stops[1:]):
            if x0 <= v <= x1:
                t = (v - x0) / (x1 - x0)
                r = int(c0[0] + (c1[0] - c0[0]) * t)
                g = int(c0[1] + (c1[1] - c0[1]) * t)
                b = int(c0[2] + (c1[2] - c0[2]) * t)
                pal.append(f"#{r:02x}{g:02x}{b:02x}")
                break
    return pal


def _byte_shannon(data: bytes) -> float:
    n = len(data)
    if not n:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    h = 0.0
    for c in counts:
        if c:
            p = c / n
            h -= p * math.log2(p)
    return h


def _bit_ones_pct(data: bytes) -> float:
    if not data:
        return 0.0
    return int.from_bytes(data, "big").bit_count() * 100.0 / (len(data) * 8)


def _hex_preview(data: bytes, nbytes: int = 8) -> str:
    if not data:
        return "—"
    h = data[:nbytes].hex().upper()
    return " ".join(h[i:i + 4] for i in range(0, len(h), 4)) + " …"


def _analyze_monitor_frame(seq: int, s: dict, seed: bytes, temps: dict,
                           sources: list, palette: list) -> dict:
    pdh = s["pdh"]
    thermal = pdh.get("thermal", [])
    gpu = s["gpu"]
    jit = s["jit"]
    jit_vals = struct.unpack(f"<{len(jit) // 4}I", jit) if jit else ()
    if jit_vals:
        sv = sorted(jit_vals)
        n = len(sv)
        jit_med = sv[n // 2]
        # 裁去极少数调度尖峰（取 5%~95%）计算常规抖动 σ，波形更直观
        core = sv[max(0, n // 20):max(1, n - n // 20)]
        mean = sum(core) / len(core)
        jit_std = math.sqrt(sum((x - mean) ** 2 for x in core) / len(core))
        jit_span = sv[-1] - sv[0]
        p05 = sv[max(0, int(n * 0.05))]
        p95 = sv[min(n - 1, int(n * 0.95))]
        cap = max(p95, p05 + 100)
        jit_wave = tuple(min(max(v, p05), cap) for v in jit_vals[32:80])
    else:
        jit_med = jit_std = jit_span = 0.0
        jit_wave = ()

    intr = pdh["interrupts"][0][1] if pdh.get("interrupts") else None
    ctx = pdh["ctx_switch"][0][1] if pdh.get("ctx_switch") else None
    cpu_pct = pdh["cpu_time"][0][1] if pdh.get("cpu_time") else None

    tz_list = [(_tz_name(name), round(val / 10.0 - 273.15, 2)) for name, val in thermal]
    tz_primary = tz_list[0][1] if tz_list else None

    gpu0 = gpu[0] if gpu else None
    gpu_temp = float(gpu0["temp_c"]) if (gpu0 and "temp_c" in gpu0) else None
    gpu_w = gpu0["power_mw"] / 1000.0 if (gpu0 and "power_mw" in gpu0) else None
    gpu_clk = gpu0.get("clk_gfx") if gpu0 else None
    gpu_fan = gpu0.get("fan_pct") if gpu0 else None
    gpu_energy = gpu0.get("energy_mj") if gpu0 else None

    hw_seed, hw_rand, os_rng = s["hw_seed"], s["hw_rand"], s["os_rng"]
    # 64 × 16 = 1024 字节 = 完整 8192-bit 混合种子点阵
    img_rows = " ".join(
        "{" + " ".join(palette[b] for b in seed[r * 64:(r + 1) * 64]) + "}"
        for r in range(16)
    )
    return {
        "seq": seq,
        "t_ns": s["t_ns"],
        "ms_str": s["ms_str"],
        "elapsed": s["elapsed"],
        "tz_list": tz_list,
        "tz_primary": tz_primary,
        "gpu0": gpu0,
        "gpu_temp": gpu_temp,
        "gpu_w": gpu_w,
        "gpu_clk": gpu_clk,
        "gpu_fan": gpu_fan,
        "gpu_energy": gpu_energy,
        "intr": intr,
        "ctx": ctx,
        "cpu_pct": cpu_pct,
        "jit_med": jit_med,
        "jit_std": jit_std,
        "jit_span": jit_span,
        "jit_wave": jit_wave,
        "hw_seed": hw_seed,
        "hw_seed_hex": _hex_preview(hw_seed),
        "hw_seed_ones": _bit_ones_pct(hw_seed),
        "hw_rand": hw_rand,
        "hw_rand_hex": _hex_preview(hw_rand),
        "hw_rand_ones": _bit_ones_pct(hw_rand),
        "os_rng": os_rng,
        "os_rng_hex": _hex_preview(os_rng),
        "os_rng_ones": _bit_ones_pct(os_rng),
        "seed_fp": hashlib.sha256(seed).hexdigest()[:24],
        "seed_shannon": _byte_shannon(seed),
        "seed_ones": _bit_ones_pct(seed),
        "img_rows": img_rows,
        "source_count": len(sources),
    }


class _MiniSparkline:
    """表格行内超轻量实时微波形（每帧仅 1 次 canvas.coords 调用）。"""
    def __init__(self, tk, parent, color: str, width: int = 108, height: int = 24,
                 bg: str = "#121530", border: str = "#252b58") -> None:
        self.w, self.h = width, height
        self.cv = tk.Canvas(parent, width=width, height=height, bg=bg,
                            highlightthickness=1, highlightbackground=border, bd=0)
        mid = height / 2
        self.cv.create_line(2, mid, width - 2, mid, fill="#22274f", dash=(2, 3))
        self.line = self.cv.create_line(2, mid, width - 2, mid, fill=color, width=1.6, smooth=False)

    def update(self, vals, lo=None, hi=None, min_span: float = 1e-6) -> None:
        n = len(vals)
        if n < 2:
            return
        vmin = min(vals) if lo is None else lo
        vmax = max(vals) if hi is None else hi
        span = vmax - vmin
        pad_x, pad_y = 3.0, 3.0
        usable_w = self.w - 2 * pad_x
        usable_h = self.h - 2 * pad_y
        step = usable_w / (n - 1)
        pts = []
        if span < min_span:
            mid = self.h / 2.0
            for i in range(n):
                pts.append(pad_x + i * step)
                pts.append(mid)
        else:
            for i, v in enumerate(vals):
                t = (v - vmin) / span
                if t < 0.0:
                    t = 0.0
                elif t > 1.0:
                    t = 1.0
                pts.append(pad_x + i * step)
                pts.append(self.h - pad_y - t * usable_h)
        self.cv.coords(self.line, *pts)


class _DualWaveCanvas:
    """底部双轨四通道实时示波器，预创建图元实现零闪烁流畅滚动。"""
    def __init__(self, tk, parent, font_ui: str, font_mono: str,
                 width: int = 446, height: int = 162, bg: str = "#121530") -> None:
        self.w, self.h = width, height
        self.cv = tk.Canvas(parent, width=width, height=height, bg=bg,
                            highlightthickness=1, highlightbackground="#252b58", bd=0)
        # 两条轨道的纵向区域
        self.t1 = (24.0, 74.0)
        self.t2 = (102.0, 152.0)
        # 网格与中缝分割线
        self.g1 = self.cv.create_line(8, 49, width - 8, 49, fill="#1d2247", dash=(2, 4))
        self.g2 = self.cv.create_line(8, 127, width - 8, 127, fill="#1d2247", dash=(2, 4))
        self.div = self.cv.create_line(8, 82, width - 8, 82, fill="#282f63")

        # 标题与图例文本（左/右对齐）
        self.lbl_t1_l = self.cv.create_text(10, 11, anchor="w", font=(font_ui, 8, "bold"),
                                            fill="#22d3ee", text="热区温度 —")
        self.lbl_t1_r = self.cv.create_text(width - 10, 11, anchor="e", font=(font_mono, 8),
                                            fill="#ff4f8b", text="GPU 功耗 —")
        self.lbl_t2_l = self.cv.create_text(10, 91, anchor="w", font=(font_ui, 8, "bold"),
                                            fill="#fbbf24", text="系统中断 —")
        self.lbl_t2_r = self.cv.create_text(width - 10, 91, anchor="e", font=(font_mono, 8),
                                            fill="#a78bfa", text="CPU 抖动 σ —")

        m1, m2 = sum(self.t1) / 2, sum(self.t2) / 2
        self.l_temp = self.cv.create_line(8, m1, width - 8, m1, fill="#22d3ee", width=1.8)
        self.l_gpuw = self.cv.create_line(8, m1, width - 8, m1, fill="#ff4f8b", width=1.8)
        self.l_intr = self.cv.create_line(8, m2, width - 8, m2, fill="#fbbf24", width=1.8)
        self.l_jit = self.cv.create_line(8, m2, width - 8, m2, fill="#a78bfa", width=1.8)
        self.cv.bind("<Configure>", self._on_resize)

    def _on_resize(self, ev) -> None:
        if ev.width < 100 or ev.width == self.w:
            return
        self.w = ev.width
        self.cv.coords(self.g1, 8, 49, self.w - 8, 49)
        self.cv.coords(self.g2, 8, 127, self.w - 8, 127)
        self.cv.coords(self.div, 8, 82, self.w - 8, 82)
        self.cv.coords(self.lbl_t1_r, self.w - 10, 11)
        self.cv.coords(self.lbl_t2_r, self.w - 10, 91)

    def _plot(self, line_id, vals, y_top: float, y_bot: float, min_span: float) -> None:
        n = len(vals)
        if n < 2:
            return
        x0, x1 = 8.0, self.w - 8.0
        step = (x1 - x0) / (n - 1)
        vmin, vmax = min(vals), max(vals)
        span = vmax - vmin
        h = y_bot - y_top
        pts = []
        if span < min_span:
            mid = (y_top + y_bot) / 2.0
            for i in range(n):
                pts.append(x0 + i * step)
                pts.append(mid)
        else:
            for i, v in enumerate(vals):
                t = (v - vmin) / span
                pts.append(x0 + i * step)
                pts.append(y_bot - t * h)
        self.cv.coords(line_id, *pts)

    def update(self, temp_hist, gpuw_hist, intr_hist, jit_hist,
               t1_l: str, t1_r: str, t2_l: str, t2_r: str) -> None:
        self._plot(self.l_temp, temp_hist, self.t1[0], self.t1[1], 0.15)
        self._plot(self.l_gpuw, gpuw_hist, self.t1[0], self.t1[1], 0.05)
        self._plot(self.l_intr, intr_hist, self.t2[0], self.t2[1], 100.0)
        self._plot(self.l_jit, jit_hist, self.t2[0], self.t2[1], 10.0)
        self.cv.itemconfig(self.lbl_t1_l, text=t1_l)
        self.cv.itemconfig(self.lbl_t1_r, text=t1_r)
        self.cv.itemconfig(self.lbl_t2_l, text=t2_l)
        self.cv.itemconfig(self.lbl_t2_r, text=t2_r)


class EntropyMonitorWindow:
    """独立后台采样的流畅实时熵源监测表窗口。"""
    RATES = [("30Hz", 1.0 / 30.0), ("15Hz", 1.0 / 15.0), ("5Hz", 1.0 / 5.0)]

    def __init__(self, tk, root, engine: EntropyEngine, on_close) -> None:
        self.tk = tk
        self.root = root
        self.engine = engine
        self.on_close_cb = on_close

        self.BG, self.CARD, self.CARD2 = "#0f1226", "#181c3a", "#21264d"
        self.FG, self.SUB, self.ACC, self.ACC2 = "#e8eaff", "#8b90c7", "#6c4dff", "#22d3ee"
        self.PINK, self.GREEN, self.AMBER, self.DIM = "#ff4f8b", "#34d399", "#fbbf24", "#59608f"
        self.FONT, self.MONO = "Microsoft YaHei UI", "Consolas"

        self.stop_ev = threading.Event()
        self.pause_ev = threading.Event()
        self.interval_ref = [self.RATES[0][1]]
        self.latest_lock = threading.Lock()
        self.latest_frame = [None]
        self.last_seq = -1
        self.after_id = None
        self.palette = _make_seed_palette()

        # 滚动历史缓存
        self.hist_dt = collections.deque(maxlen=48)
        self.hist_temp = collections.deque(maxlen=96)
        self.hist_gpuw = collections.deque(maxlen=96)
        self.hist_intr = collections.deque(maxlen=96)
        self.hist_jit = collections.deque(maxlen=96)
        self.fps_times = collections.deque(maxlen=32)
        self.last_t_ns = None
        self.last_energy = None
        self.last_valid_pdh = {"intr": 0.0, "ctx": 0.0, "cpu": 0.0}
        self.temp_minmax = [None, None]
        self.gpu_temp_minmax = [None, None]

        self.win = tk.Toplevel(root)
        self.win.title(f"{APP_NAME}  ·  熵源实时表")
        self.win.configure(bg=self.BG)
        try:
            self.win.iconbitmap(resource_path("icon.ico"))
        except Exception:
            pass
        self.win.protocol("WM_DELETE_WINDOW", self.close)
        self.win.bind("<space>", lambda e: self.toggle_pause())

        self._build_ui()
        self.win.update_idletasks()
        self.win.minsize(self.win.winfo_reqwidth(), self.win.winfo_reqheight())

        self.worker = threading.Thread(target=self._sample_loop, daemon=True)
        self.worker.start()
        self._schedule_ui()

    def _build_ui(self) -> None:
        tk = self.tk
        wrap = tk.Frame(self.win, bg=self.BG, padx=18, pady=14)
        wrap.pack(fill="both", expand=True)

        # ---- 1. 顶部栏 ----
        top = tk.Frame(wrap, bg=self.BG)
        top.pack(fill="x", pady=(0, 10))

        left = tk.Frame(top, bg=self.BG)
        left.pack(side="left")
        tk.Label(left, text="熵源实时表", font=(self.FONT, 15, "bold"),
                 fg=self.FG, bg=self.BG).pack(side="left")
        self.status_lbl = tk.Label(left, text="  ● 采集中", font=(self.FONT, 9, "bold"),
                                   fg=self.GREEN, bg=self.BG)
        self.status_lbl.pack(side="left", pady=(4, 0))
        self.clock_var = tk.StringVar(value="--:--:--.---")
        tk.Label(left, textvariable=self.clock_var, font=(self.MONO, 11, "bold"),
                 fg=self.ACC2, bg=self.CARD, padx=8, pady=2).pack(side="left", padx=(14, 6))
        self.fps_var = tk.StringVar(value="-- Hz · -- ms")
        tk.Label(left, textvariable=self.fps_var, font=(self.MONO, 9),
                 fg=self.SUB, bg=self.BG).pack(side="left", pady=(2, 0))

        right = tk.Frame(top, bg=self.BG)
        right.pack(side="right")
        self.rate_btns = {}
        for label, sec in self.RATES:
            b = tk.Button(right, text=label, relief="flat", bd=0, cursor="hand2",
                          font=(self.MONO, 9), padx=8, pady=3,
                          command=lambda lb=label, sc=sec: self._set_rate(lb, sc))
            b.pack(side="left", padx=(0, 4))
            self.rate_btns[label] = b
        self._update_rate_styles("30Hz")

        self.pause_btn = tk.Button(right, text="暂停", bg=self.CARD2, fg=self.FG,
                                   activebackground="#2c3366", activeforeground=self.FG,
                                   relief="flat", bd=0, cursor="hand2",
                                   font=(self.FONT, 9, "bold"), padx=12, pady=3,
                                   command=self.toggle_pause)
        self.pause_btn.pack(side="left", padx=(6, 0))

        # ---- 2. 各熵源实时表格 ----
        tbl_card = tk.Frame(wrap, bg=self.CARD, padx=12, pady=8,
                            highlightthickness=1, highlightbackground="#252b58")
        tbl_card.pack(fill="x", pady=(0, 10))
        tbl_card.columnconfigure(0, minsize=148)
        tbl_card.columnconfigure(1, minsize=52)
        tbl_card.columnconfigure(2, minsize=292, weight=1)
        tbl_card.columnconfigure(3, minsize=132)
        tbl_card.columnconfigure(4, minsize=114)

        headers = [("熵源名称", "w"), ("状态", "center"), ("实时读数 / 样本流", "w"),
                   ("动态指标", "w"), ("实时波动", "center")]
        for c, (txt, anc) in enumerate(headers):
            tk.Label(tbl_card, text=txt, font=(self.FONT, 9, "bold"), fg=self.SUB,
                     bg=self.CARD, anchor=anc).grid(row=0, column=c, sticky="ew", padx=4, pady=(0, 5))
        tk.Frame(tbl_card, height=1, bg="#2c3366").grid(row=1, column=0, columnspan=5, sticky="ew", pady=(0, 4))

        row_defs = [
            ("time",   "毫秒时间 & QPC",   self.ACC2),
            ("temp",   "ACPI 热区温度",    "#38bdf8"),
            ("gpu",    "GPU 温度与遥测",   self.PINK),
            ("sys",    "系统实时计数",     self.AMBER),
            ("jitter", "CPU 执行抖动",     "#a78bfa"),
            ("rdseed", "CPU-RDSEED 物理源", "#8b74ff"),
            ("rdrand", "CPU-RDRAND",       self.ACC2),
            ("osrng",  "系统 CSPRNG",      self.GREEN),
        ]
        self.rows = {}
        grid_r = 2
        for idx, (key, title, color) in enumerate(row_defs):
            tk.Label(tbl_card, text=title, font=(self.FONT, 9, "bold"), fg=self.FG,
                     bg=self.CARD, anchor="w").grid(row=grid_r, column=0, sticky="w", padx=4, pady=3)
            st_lbl = tk.Label(tbl_card, text="等待", font=(self.FONT, 8, "bold"),
                              fg=self.DIM, bg=self.CARD, anchor="center")
            st_lbl.grid(row=grid_r, column=1, sticky="ew", padx=4)
            val_var = tk.StringVar(value="—")
            tk.Label(tbl_card, textvariable=val_var, font=(self.MONO, 9), fg=self.FG,
                     bg=self.CARD, anchor="w").grid(row=grid_r, column=2, sticky="ew", padx=4)
            met_var = tk.StringVar(value="—")
            tk.Label(tbl_card, textvariable=met_var, font=(self.MONO, 9), fg=color,
                     bg=self.CARD, anchor="w").grid(row=grid_r, column=3, sticky="ew", padx=4)
            spark = _MiniSparkline(tk, tbl_card, color=color)
            spark.cv.grid(row=grid_r, column=4, padx=(4, 2), pady=2)
            self.rows[key] = (st_lbl, val_var, met_var, spark)
            grid_r += 1
            if idx < len(row_defs) - 1:
                tk.Frame(tbl_card, height=1, bg="#21264c").grid(
                    row=grid_r, column=0, columnspan=5, sticky="ew")
                grid_r += 1

        # ---- 3. 底部可视化双栏：实时多通道示波器 + 8192-bit 种子熵场 ----
        bot = tk.Frame(wrap, bg=self.BG)
        bot.pack(fill="both", expand=True)
        bot.columnconfigure(0, weight=3)
        bot.columnconfigure(1, weight=2)

        # 左卡：四通道趋势示波器
        wave_card = tk.Frame(bot, bg=self.CARD, padx=10, pady=8,
                             highlightthickness=1, highlightbackground="#252b58")
        wave_card.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        tk.Label(wave_card, text="硬件热电与系统噪声实时波形", font=(self.FONT, 9, "bold"),
                 fg=self.FG, bg=self.CARD, anchor="w").pack(fill="x", pady=(0, 6))
        self.dual_wave = _DualWaveCanvas(tk, wave_card, self.FONT, self.MONO)
        self.dual_wave.cv.pack(fill="both", expand=True)

        # 右卡：8192-bit 混合种子实时熵场
        seed_card = tk.Frame(bot, bg=self.CARD, padx=10, pady=8,
                             highlightthickness=1, highlightbackground="#252b58")
        seed_card.grid(row=0, column=1, sticky="nsew")
        s_head = tk.Frame(seed_card, bg=self.CARD)
        s_head.pack(fill="x", pady=(0, 6))
        tk.Label(s_head, text="8192-bit 混合种子实时熵场", font=(self.FONT, 9, "bold"),
                 fg=self.FG, bg=self.CARD).pack(side="left")
        tk.Label(s_head, text="64×16 B", font=(self.MONO, 8),
                 fg=self.SUB, bg=self.CARD).pack(side="right", pady=(2, 0))

        self.src_img = tk.PhotoImage(master=self.win, width=64, height=16)
        self.dst_img = tk.PhotoImage(master=self.win, width=256, height=64)
        img_box = tk.Frame(seed_card, bg="#252b58", padx=1, pady=1)
        img_box.pack(pady=(2, 8))
        tk.Label(img_box, image=self.dst_img, bg="#121530", bd=0).pack()

        self.seed_stat_var = tk.StringVar(value="香农熵 — bit/B   1位占比 —%")
        self.seed_fp_var = tk.StringVar(value="指纹  SHA-256: —")
        self.seed_cnt_var = tk.StringVar(value="采样  第 0 帧  ·  全源独立实时混合")
        tk.Label(seed_card, textvariable=self.seed_stat_var, font=(self.MONO, 9),
                 fg=self.ACC2, bg=self.CARD, anchor="w").pack(fill="x", pady=1)
        tk.Label(seed_card, textvariable=self.seed_fp_var, font=(self.MONO, 8),
                 fg=self.FG, bg=self.CARD, anchor="w").pack(fill="x", pady=1)
        tk.Label(seed_card, textvariable=self.seed_cnt_var, font=(self.FONT, 8),
                 fg=self.SUB, bg=self.CARD, anchor="w").pack(fill="x", pady=(2, 0))

        tk.Label(wrap, text="后台线程独立实时采集，不影响主界面操作；按空格键暂停/继续",
                 fg=self.SUB, bg=self.BG, font=(self.FONT, 8)).pack(pady=(8, 0))

    def _update_rate_styles(self, active: str) -> None:
        for label, btn in self.rate_btns.items():
            if label == active:
                btn.configure(bg=self.ACC, fg="white", activebackground="#5a3cf0", activeforeground="white")
            else:
                btn.configure(bg=self.CARD2, fg=self.SUB, activebackground="#2c3366", activeforeground=self.FG)

    def _set_rate(self, label: str, sec: float) -> None:
        self.interval_ref[0] = sec
        self._update_rate_styles(label)

    def toggle_pause(self) -> None:
        if self.pause_ev.is_set():
            self.pause_ev.clear()
            self.pause_btn.configure(text="暂停")
            self.status_lbl.configure(text="  ● 采集中", fg=self.GREEN)
        else:
            self.pause_ev.set()
            self.pause_btn.configure(text="继续")
            self.status_lbl.configure(text="  ● 已暂停", fg=self.AMBER)

    def _sample_loop(self) -> None:
        seq = 0
        next_t = time.perf_counter()
        while not self.stop_ev.is_set():
            if self.pause_ev.is_set():
                self.stop_ev.wait(0.05)
                next_t = time.perf_counter()
                continue
            try:
                s = self.engine.sample()
                seed, temps, sources, _ = self.engine.build_seed(s)
                seq += 1
                frame = _analyze_monitor_frame(seq, s, seed, temps, sources, self.palette)
                with self.latest_lock:
                    self.latest_frame[0] = frame
            except Exception:
                pass
            interval = self.interval_ref[0]
            next_t += interval
            now = time.perf_counter()
            if now > next_t + interval:
                next_t = now
            rem = next_t - now
            if rem > 0.002:
                self.stop_ev.wait(rem)

    def _set_row(self, key: str, online: bool, val: str, metric: str) -> None:
        st_lbl, val_var, met_var, _ = self.rows[key]
        st_lbl.configure(text="在线" if online else "无", fg=self.GREEN if online else self.DIM)
        val_var.set(val)
        met_var.set(metric)

    def _render(self, f: dict) -> None:
        now_pc = time.perf_counter()
        self.fps_times.append(now_pc)
        if len(self.fps_times) >= 2:
            dt_span = self.fps_times[-1] - self.fps_times[0]
            fps = (len(self.fps_times) - 1) / dt_span if dt_span > 0 else 0.0
        else:
            fps = 0.0

        self.clock_var.set(f["ms_str"][11:])
        self.fps_var.set(f"{fps:4.1f} Hz · 采集 {f['elapsed']:4.1f} ms")

        # 1) 毫秒时间 & QPC
        dt_ms = (f["t_ns"] - self.last_t_ns) / 1e6 if self.last_t_ns is not None else f["elapsed"]
        self.last_t_ns = f["t_ns"]
        self.hist_dt.append(f["elapsed"])
        self._set_row("time", True,
                      f"{f['ms_str'][11:]}  ns …{f['t_ns'] % 1_000_000_000:09d}",
                      f"帧间隔 {dt_ms:5.1f} ms")
        self.rows["time"][3].update(self.hist_dt, min_span=0.5)

        # 2) ACPI 热区温度
        tz_list = f["tz_list"]
        if tz_list:
            tp = f["tz_primary"]
            self.hist_temp.append(tp)
            lo_t, hi_t = self.temp_minmax
            self.temp_minmax[0] = tp if lo_t is None else min(lo_t, tp)
            self.temp_minmax[1] = tp if hi_t is None else max(hi_t, tp)
            tz_txt = "  ".join(f"{n} {v:4.1f}°C" for n, v in tz_list[:3])
            self._set_row("temp", True, tz_txt,
                          f"{self.temp_minmax[0]:.1f}~{self.temp_minmax[1]:.1f}°C")
            self.rows["temp"][3].update(list(self.hist_temp)[-48:], min_span=0.15)
        else:
            self._set_row("temp", False, "未检测到 ACPI 热区", "—")

        # 3) GPU 温度与遥测
        if f["gpu0"] is not None:
            gt, gw = f["gpu_temp"], f["gpu_w"]
            clk, fan = f["gpu_clk"], f["gpu_fan"]
            parts = []
            if gt is not None:
                parts.append(f"{gt:4.1f}°C")
                lo_g, hi_g = self.gpu_temp_minmax
                self.gpu_temp_minmax[0] = gt if lo_g is None else min(lo_g, gt)
                self.gpu_temp_minmax[1] = gt if hi_g is None else max(hi_g, gt)
            if gw is not None:
                parts.append(f"{gw:5.2f}W")
                self.hist_gpuw.append(gw)
            elif gt is not None:
                self.hist_gpuw.append(gt)
            if clk is not None:
                parts.append(f"{clk:4d}MHz")
            if fan is not None:
                parts.append(f"风{fan:2d}%")
            if f["gpu_energy"] is not None:
                de = (f["gpu_energy"] - self.last_energy) if self.last_energy is not None else 0
                self.last_energy = f["gpu_energy"]
                met = f"能耗 +{max(0, de)} mJ"
            else:
                met = f"温度 {gt:.1f}°C" if gt is not None else "—"
            self._set_row("gpu", True, " | ".join(parts), met)
            self.rows["gpu"][3].update(list(self.hist_gpuw)[-48:], min_span=0.05)
        else:
            self._set_row("gpu", False, "未检测到 NVIDIA GPU", "—")

        # 4) 系统实时计数
        if f["intr"] is not None:
            self.last_valid_pdh["intr"] = f["intr"]
        if f["ctx"] is not None:
            self.last_valid_pdh["ctx"] = f["ctx"]
        if f["cpu_pct"] is not None:
            self.last_valid_pdh["cpu"] = f["cpu_pct"]
        if self.engine.pdh.ok:
            intr = self.last_valid_pdh["intr"]
            ctx = self.last_valid_pdh["ctx"]
            cpu = self.last_valid_pdh["cpu"]
            self.hist_intr.append(intr)
            self._set_row("sys", True,
                          f"中断 {intr / 1000:5.1f}k/s | 切换 {ctx / 1000:5.1f}k/s",
                          f"CPU {cpu:5.1f}%")
            self.rows["sys"][3].update(list(self.hist_intr)[-48:], min_span=100.0)
        else:
            self._set_row("sys", False, "性能计数器不可用", "—")

        # 5) CPU 执行抖动
        self.hist_jit.append(f["jit_std"])
        self._set_row("jitter", True,
                      f"中位 {f['jit_med'] / 1000:4.2f}µs | 极差 {f['jit_span'] / 1000:5.2f}µs",
                      f"σ {f['jit_std']:.1f} ns")
        self.rows["jitter"][3].update(f["jit_wave"], min_span=50.0)

        # 6) CPU-RDSEED
        if f["hw_seed"]:
            self._set_row("rdseed", True, f["hw_seed_hex"], f"1位比 {f['hw_seed_ones']:5.1f}%")
            self.rows["rdseed"][3].update(f["hw_seed"][:32], lo=0, hi=255)
        else:
            self._set_row("rdseed", False, "CPU 不支持或自检未通过", "—")

        # 7) CPU-RDRAND
        if f["hw_rand"]:
            self._set_row("rdrand", True, f["hw_rand_hex"], f"1位比 {f['hw_rand_ones']:5.1f}%")
            self.rows["rdrand"][3].update(f["hw_rand"][:32], lo=0, hi=255)
        else:
            self._set_row("rdrand", False, "CPU 不支持或自检未通过", "—")

        # 8) 系统 CSPRNG
        self._set_row("osrng", True, f["os_rng_hex"], f"1位比 {f['os_rng_ones']:5.1f}%")
        self.rows["osrng"][3].update(f["os_rng"][:32], lo=0, hi=255)

        # 底部双轨四通道示波器
        t1_l = f"ACPI 热区 {f['tz_primary']:.1f}°C" if f["tz_primary"] is not None else "ACPI 热区 无"
        if f["gpu_w"] is not None and f["gpu_temp"] is not None:
            t1_r = f"GPU {f['gpu_temp']:.0f}°C · {f['gpu_w']:.2f}W"
        elif f["gpu_temp"] is not None:
            t1_r = f"GPU {f['gpu_temp']:.1f}°C"
        else:
            t1_r = "GPU 遥测 无"
        t2_l = f"系统中断 {self.last_valid_pdh['intr'] / 1000:5.1f} k/s"
        t2_r = f"CPU 抖动 σ {f['jit_std']:5.0f} ns"
        self.dual_wave.update(self.hist_temp, self.hist_gpuw, self.hist_intr, self.hist_jit,
                              t1_l, t1_r, t2_l, t2_r)

        # 底部 8192-bit 实时混合种子熵场
        self.src_img.put(f["img_rows"])
        self.dst_img.tk.call(self.dst_img, "copy", self.src_img, "-zoom", 4, 4)
        self.seed_stat_var.set(f"香农熵 {f['seed_shannon']:.2f} bit/B   1位占比 {f['seed_ones']:5.1f}%")
        self.seed_fp_var.set(f"指纹  SHA-256: {f['seed_fp']}…")
        self.seed_cnt_var.set(f"采样  第 {f['seq']} 帧  ·  {f['source_count']} 路熵源实时混合")

    def _schedule_ui(self) -> None:
        if self.stop_ev.is_set():
            return
        try:
            if not self.win.winfo_exists():
                self.close()
                return
        except Exception:
            self.close()
            return

        if not self.pause_ev.is_set():
            with self.latest_lock:
                frame = self.latest_frame[0]
            if frame is not None and frame["seq"] != self.last_seq:
                self.last_seq = frame["seq"]
                self._render(frame)

        self.after_id = self.win.after(16, self._schedule_ui)

    def focus(self) -> None:
        try:
            self.win.deiconify()
            self.win.lift()
            self.win.focus_force()
        except Exception:
            pass

    def close(self) -> None:
        if self.stop_ev.is_set():
            return
        self.stop_ev.set()
        if self.after_id is not None:
            try:
                self.win.after_cancel(self.after_id)
            except Exception:
                pass
            self.after_id = None
        if self.on_close_cb:
            self.on_close_cb()
        try:
            if self.win.winfo_exists():
                self.win.destroy()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 图形界面
# ---------------------------------------------------------------------------
def run_gui(engine: EntropyEngine) -> int:
    import tkinter as tk

    if IS_WIN:
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass

    BG, CARD, CARD2 = "#0f1226", "#181c3a", "#21264d"
    FG, SUB, ACC, ACC2, PINK = "#e8eaff", "#8b90c7", "#6c4dff", "#22d3ee", "#ff4f8b"
    FONT = "Microsoft YaHei UI"
    MONO = "Consolas"

    root = tk.Tk()
    root.title(f"{APP_NAME}  ·  硬件熵真随机数生成器  v{APP_VERSION}")
    root.configure(bg=BG)
    try:
        root.iconbitmap(default=resource_path("icon.ico"))
    except Exception:
        pass

    outer = tk.Frame(root, bg=BG, padx=22, pady=16)
    outer.pack(fill="both", expand=True)

    # 标题
    head = tk.Frame(outer, bg=BG)
    head.pack(fill="x")
    tk.Label(head, text=APP_NAME, font=(FONT, 20, "bold"), fg=FG, bg=BG).pack(side="left")
    tk.Label(head, text="  时间 × 温度 × 硬件噪声", font=(FONT, 10), fg=SUB, bg=BG).pack(side="left", pady=(10, 0))
    monitor_btn = tk.Button(head, text="● 熵源实时表", bg=CARD2, fg=ACC2,
                            activebackground="#2c3366", activeforeground=FG,
                            padx=12, pady=4, relief="flat", bd=0, cursor="hand2",
                            font=(FONT, 9, "bold"),
                            highlightthickness=1, highlightbackground="#313970")
    monitor_btn.pack(side="right", pady=(4, 0))

    # 结果显示
    res_card = tk.Frame(outer, bg=CARD, padx=10, pady=8)
    res_card.pack(fill="x", pady=(12, 10))
    result_var = tk.StringVar(value="?")
    result_lbl = tk.Label(res_card, textvariable=result_var, font=(FONT, 72, "bold"),
                          fg=SUB, bg=CARD, height=1, width=8)
    result_lbl.pack(fill="x")
    hint_var = tk.StringVar(value="点击下方按钮或按空格键生成")
    tk.Label(res_card, textvariable=hint_var, font=(FONT, 9), fg=SUB, bg=CARD).pack()

    # 模式选择
    mode = tk.StringVar(value="digit")
    mode_row = tk.Frame(outer, bg=BG)
    mode_row.pack(fill="x")
    rb_kw = dict(bg=BG, fg=FG, selectcolor=CARD2, activebackground=BG, activeforeground=FG,
                 font=(FONT, 10), highlightthickness=0, bd=0)
    tk.Radiobutton(mode_row, text="单个数字 0–9", variable=mode, value="digit", **rb_kw).pack(side="left")
    tk.Radiobutton(mode_row, text="自定义范围", variable=mode, value="range", **rb_kw).pack(side="left", padx=(16, 4))
    ent_kw = dict(bg=CARD2, fg=FG, insertbackground=FG, relief="flat", font=(MONO, 11), width=9,
                  highlightthickness=1, highlightbackground=CARD2, highlightcolor=ACC)
    lo_var, hi_var = tk.StringVar(value="1"), tk.StringVar(value="100")
    tk.Entry(mode_row, textvariable=lo_var, **ent_kw).pack(side="left", ipady=2)
    tk.Label(mode_row, text=" 至 ", fg=SUB, bg=BG, font=(FONT, 10)).pack(side="left")
    tk.Entry(mode_row, textvariable=hi_var, **ent_kw).pack(side="left", ipady=2)

    # 生成按钮
    btn_kw = dict(relief="flat", bd=0, cursor="hand2", font=(FONT, 14, "bold"))
    gen_btn = tk.Button(outer, text="生成一位真随机数", bg=ACC, fg="white", activebackground="#5a3cf0",
                        activeforeground="white", pady=10, **btn_kw)
    gen_btn.pack(fill="x", pady=(12, 8))

    # 批量
    batch_row = tk.Frame(outer, bg=BG)
    batch_row.pack(fill="x")
    tk.Label(batch_row, text="批量位数", fg=SUB, bg=BG, font=(FONT, 10)).pack(side="left")
    count_var = tk.StringVar(value="16")
    tk.Entry(batch_row, textvariable=count_var, **ent_kw).pack(side="left", padx=6, ipady=2)
    batch_btn = tk.Button(batch_row, text="批量生成", bg=CARD2, fg=FG, activebackground="#2c3366",
                          activeforeground=FG, padx=14, pady=3, relief="flat", bd=0, cursor="hand2",
                          font=(FONT, 10))
    batch_btn.pack(side="left")
    progress_var = tk.StringVar(value="")
    tk.Label(batch_row, textvariable=progress_var, fg=SUB, bg=BG, font=(FONT, 9)).pack(side="left", padx=8)

    # 种子信息
    info = tk.Frame(outer, bg=CARD, padx=12, pady=8)
    info.pack(fill="x", pady=(10, 8))
    info_vars = {}
    for row, key in enumerate(["种子时间", "实时温度", "参与熵源", "种子长度", "种子指纹", "采集耗时"]):
        tk.Label(info, text=key, fg=SUB, bg=CARD, font=(FONT, 9), anchor="w", width=8).grid(
            row=row, column=0, sticky="nw", pady=1)
        v = tk.StringVar(value="—")
        tk.Label(info, textvariable=v, fg=FG, bg=CARD, font=(FONT, 9), anchor="w", justify="left",
                 wraplength=420).grid(row=row, column=1, sticky="w", pady=1)
        info_vars[key] = v

    # 历史记录
    hist_head = tk.Frame(outer, bg=BG)
    hist_head.pack(fill="x")
    tk.Label(hist_head, text="结果记录", fg=SUB, bg=BG, font=(FONT, 10)).pack(side="left")
    small_kw = dict(bg=CARD2, fg=FG, activebackground="#2c3366", activeforeground=FG, padx=10, pady=1,
                    relief="flat", bd=0, cursor="hand2", font=(FONT, 9))
    clear_btn = tk.Button(hist_head, text="清空", **small_kw)
    clear_btn.pack(side="right")
    copy_btn = tk.Button(hist_head, text="复制", **small_kw)
    copy_btn.pack(side="right", padx=6)
    hist = tk.Text(outer, height=4, width=52, bg=CARD, fg=ACC2, insertbackground=FG, relief="flat",
                   font=(MONO, 12), wrap="char", padx=8, pady=6, highlightthickness=0)
    hist.pack(fill="both", expand=True, pady=(4, 6))

    tk.Label(outer, text="每一位数字都重新采集时间、温度与硬件噪声，种子用完即弃、互不相关",
             fg=SUB, bg=BG, font=(FONT, 8)).pack()

    state = {"last_mode": None, "busy": False, "fade": None, "monitor": None}

    def open_monitor():
        mon = state["monitor"]
        if mon is not None:
            mon.focus()
            return
        state["monitor"] = EntropyMonitorWindow(
            tk, root, engine, on_close=lambda: state.__setitem__("monitor", None))

    def on_root_close():
        mon = state["monitor"]
        if mon is not None:
            mon.close()
        root.destroy()

    def get_range():
        if mode.get() == "digit":
            return 0, 9
        lo, hi = int(lo_var.get().strip()), int(hi_var.get().strip())
        if lo > hi:
            raise ValueError("最小值不能大于最大值")
        return lo, hi

    def fade(step=0):
        cols = ["#ffffff", "#d9f6fd", "#a7ecf9", "#6fe0f4", "#3fd7ef", ACC2]
        result_lbl.configure(fg=cols[min(step, len(cols) - 1)])
        if step < len(cols) - 1:
            state["fade"] = root.after(40, fade, step + 1)

    def show_result(r: RandomResult):
        s = str(r.value)
        size = 72 if len(s) <= 4 else 52 if len(s) <= 7 else 34 if len(s) <= 12 else 18
        result_lbl.configure(font=(FONT, size, "bold"))
        result_var.set(s)
        if state["fade"]:
            root.after_cancel(state["fade"])
        fade()
        info_vars["种子时间"].set(r.seed_time)
        info_vars["实时温度"].set("，".join(f"{k} {v:.1f}°C" for k, v in r.temps.items()) or "无可读温度传感器")
        info_vars["参与熵源"].set(" + ".join(r.sources))
        info_vars["种子长度"].set(f"{r.seed_bits} bit（本位专用，用后即弃）")
        info_vars["种子指纹"].set(f"SHA-256: {r.fingerprint}…")
        info_vars["采集耗时"].set(f"{r.elapsed_ms:.2f} ms")
        hint_var.set(f"范围 [{r.lo}, {r.hi}]")

    def append_hist(values, lo, hi):
        sep = "" if (lo >= 0 and hi <= 9) else ", "
        key = (lo, hi)
        text = sep.join(str(v) for v in values)
        if hist.index("end-1c") != "1.0":
            if state["last_mode"] != key:
                hist.insert("end", "\n")
            elif sep:
                hist.insert("end", sep)
        state["last_mode"] = key
        hist.insert("end", text)
        hist.see("end")

    def on_generate(event=None):
        if event is not None and event.keysym == "space" and isinstance(event.widget, tk.Entry):
            return
        if state["busy"]:
            return
        try:
            lo, hi = get_range()
        except ValueError as e:
            hint_var.set(f"范围输入有误：{e}")
            return
        r = engine.generate(lo, hi)
        show_result(r)
        append_hist([r.value], lo, hi)

    q: "queue.Queue" = queue.Queue()

    def poll():
        last = None
        done = None
        while True:
            try:
                item = q.get_nowait()
            except queue.Empty:
                break
            if item[0] == "progress":
                last = item
            else:
                done = item
        if last:
            _, i, n, r = last
            progress_var.set(f"{i}/{n}")
            show_result(r)
        if done:
            _, results, lo, hi = done
            append_hist([r.value for r in results], lo, hi)
            progress_var.set(f"完成 {len(results)} 位")
            state["busy"] = False
            gen_btn.configure(state="normal")
            batch_btn.configure(state="normal")
        else:
            root.after(60, poll)

    def on_batch():
        if state["busy"]:
            return
        try:
            lo, hi = get_range()
            n = int(count_var.get().strip())
            if not 1 <= n <= 100000:
                raise ValueError("位数需在 1~100000 之间")
        except ValueError as e:
            hint_var.set(f"输入有误：{e}")
            return
        state["busy"] = True
        gen_btn.configure(state="disabled")
        batch_btn.configure(state="disabled")

        def worker():
            res = engine.generate_many(n, lo, hi, callback=lambda i, r: q.put(("progress", i, n, r)))
            q.put(("done", res, lo, hi))

        threading.Thread(target=worker, daemon=True).start()
        root.after(60, poll)

    def on_copy():
        root.clipboard_clear()
        root.clipboard_append(hist.get("1.0", "end-1c"))
        hint_var.set("已复制到剪贴板")

    def on_clear():
        hist.delete("1.0", "end")
        state["last_mode"] = None

    monitor_btn.configure(command=open_monitor)
    gen_btn.configure(command=on_generate)
    batch_btn.configure(command=on_batch)
    copy_btn.configure(command=on_copy)
    clear_btn.configure(command=on_clear)
    root.protocol("WM_DELETE_WINDOW", on_root_close)
    root.bind("<space>", on_generate)
    root.bind("<Return>", on_generate)

    root.update_idletasks()
    root.minsize(root.winfo_reqwidth(), root.winfo_reqheight())
    root.mainloop()
    return 0


# ---------------------------------------------------------------------------
# 命令行接口（供其它程序调用）
# ---------------------------------------------------------------------------
EPILOG = """示例：
  随机Plus.exe -n 32                       输出 32 位 0-9 数字，直接拼接，如 40918273...
  随机Plus.exe -n 5 --min 1 --max 100      输出 5 个 1~100 的整数，每行一个
  随机Plus.exe -n 6 --sep ,                输出 6 位数字，用逗号分隔
  随机Plus.exe -n 10 --json --detail       JSON 输出，附每一位的种子时间/温度/指纹
  随机Plus.exe --sources                   查看本机可用熵源与实时温度
  随机Plus.exe --selftest 5000             统计自检（卡方 + 相邻重复检验）
  随机Plus.exe                             无参数：打开图形界面

说明：批量生成时每一位都独立重新采集种子，标准输出编码为 UTF-8，
     成功返回码 0，参数错误返回码 2。"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="随机Plus", description="随机Plus —— 硬件熵混合真随机数生成器",
                                formatter_class=argparse.RawDescriptionHelpFormatter, epilog=EPILOG)
    p.add_argument("-n", "--count", type=int, help="生成多少位（个）随机数，默认 1")
    p.add_argument("--min", dest="lo", type=int, default=0, help="最小值（含），默认 0")
    p.add_argument("--max", dest="hi", type=int, default=9, help="最大值（含），默认 9")
    p.add_argument("--sep", default=None,
                   help="分隔符；0-9 模式默认无分隔直接拼接，其它范围默认换行。支持 \\n \\t")
    p.add_argument("--json", action="store_true", help="以 JSON 输出")
    p.add_argument("--detail", action="store_true", help="JSON 中附带每一位的种子时间、温度、熵源与指纹")
    p.add_argument("-o", "--out", help="同时把结果写入指定文件（UTF-8）")
    p.add_argument("--sources", action="store_true", help="显示本机熵源与传感器状态")
    p.add_argument("--selftest", type=int, nargs="?", const=10000, metavar="N", help="统计自检，默认 10000 位")
    p.add_argument("--gui", action="store_true", help="打开图形界面")
    p.add_argument("-v", "--version", action="version", version=f"{APP_NAME} {APP_VERSION}")
    return p


def run_cli(argv) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except Exception:
            pass
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.gui:
        return run_gui(EntropyEngine())

    engine = EntropyEngine()
    if args.sources:
        for k, v in engine.describe():
            print(f"{k}：{v}")
        return 0
    if args.selftest is not None:
        if args.selftest < 10:
            parser.error("--selftest 至少 10 位")
        return selftest(engine, args.selftest)

    n = 1 if args.count is None else args.count
    if n < 1:
        parser.error("-n/--count 必须 ≥ 1")
    if args.lo > args.hi:
        parser.error("--min 不能大于 --max")

    results = engine.generate_many(n, args.lo, args.hi)
    values = [r.value for r in results]

    if args.sep is None:
        sep = "" if (args.lo >= 0 and args.hi <= 9) else "\n"
    else:
        sep = args.sep.replace("\\n", "\n").replace("\\t", "\t")
    joined = sep.join(str(v) for v in values)

    if args.json:
        doc = {"count": n, "min": args.lo, "max": args.hi, "seed_bits_per_value": SEED_BITS,
               "values": values, "joined": joined}
        if args.detail:
            doc["items"] = [{"value": r.value, "seed_time": r.seed_time, "seed_fingerprint": r.fingerprint,
                             "temperatures_c": r.temps, "sources": r.sources, "collect_ms": r.elapsed_ms}
                            for r in results]
        text = json.dumps(doc, ensure_ascii=False, indent=2 if args.detail else None)
    else:
        text = joined

    sys.stdout.write(text + "\n")
    sys.stdout.flush()
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    return 0


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        return run_gui(EntropyEngine())
    return run_cli(argv)


if __name__ == "__main__":
    sys.exit(main())
