#!/usr/bin/env python3
"""Аудит того, как вручную отображённый образ выглядит из чужого процесса.

Использование: python probe_mapped_image.py <pid> <base-hex> [size-hex]

Печатает JSON: первые 64 байта по базе (заголовки), регионы с protect/type
в диапазоне образа, число RWX-регионов, есть ли база в списке модулей
(EnumProcessModulesEx MODULE_LIST_ALL) и стартовые адреса потоков цели, которые
лежат не в MEM_IMAGE. Всё только чтение (PROCESS_QUERY_INFORMATION|PROCESS_VM_READ),
процесс не трогается. Базовый адрес берётся из ответа blox-inject attach (поле base).

Пример:
  blox-inject.exe attach --pid 1234 --method manual --json   -> "base":"0x..."
  python probe_mapped_image.py 1234 0x1bf7f0a0000

"""
import ctypes
import json
import sys

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll", use_last_error=True)

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
THREAD_QUERY_INFORMATION = 0x0040
MEM_COMMIT = 0x1000
PAGE_GUARD = 0x100
PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
PROT_NAMES = {PAGE_NOACCESS: "NO", PAGE_READONLY: "R", PAGE_READWRITE: "RW", PAGE_WRITECOPY: "WC",
              PAGE_EXECUTE: "X", PAGE_EXECUTE_READ: "RX", PAGE_EXECUTE_READWRITE: "RWX",
              PAGE_EXECUTE_WRITECOPY: "XWC"}


class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_ulonglong), ("AllocationBase", ctypes.c_ulonglong),
                ("AllocationProtect", ctypes.c_uint), ("PartitionId", ctypes.c_ushort),
                ("RegionSize", ctypes.c_ulonglong), ("State", ctypes.c_uint),
                ("Protect", ctypes.c_uint), ("Type", ctypes.c_uint)]


class THREADENTRY32(ctypes.Structure):
    _fields_ = [("dwSize", ctypes.c_uint), ("cntUsage", ctypes.c_uint),
                ("th32ThreadID", ctypes.c_uint), ("th32OwnerProcessID", ctypes.c_uint),
                ("tpBasePri", ctypes.c_long), ("tpDeltaPri", ctypes.c_long), ("dwFlags", ctypes.c_uint)]


def main():
    pid = int(sys.argv[1])
    base = int(sys.argv[2], 0)
    size = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0x1E000
    h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        print(json.dumps({"error": "OpenProcess %d" % ctypes.get_last_error()}))
        return 1

    hdr = ctypes.create_string_buffer(64)
    got = ctypes.c_size_t(0)
    ok_read = bool(k32.ReadProcessMemory(ctypes.c_void_p(h), ctypes.c_void_p(base), hdr, 64, ctypes.byref(got)))
    header = list(hdr.raw[:got.value]) if ok_read else None

    regions = []
    rwx = 0
    addrs = []
    a = base
    end = base + size
    while a < end:
        mbi = MBI()
        n = k32.VirtualQueryEx(ctypes.c_void_p(h), ctypes.c_void_p(a), ctypes.byref(mbi), ctypes.sizeof(mbi))
        if not n:
            break
        p = mbi.Protect & 0xFF
        if p in (PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY):
            rwx += 1
        regions.append({"base": hex(mbi.BaseAddress), "size": hex(mbi.RegionSize),
                        "state": hex(mbi.State), "type": {0x20000: "private", 0x40000: "mapped", 0x1000000: "image"}.get(mbi.Type, hex(mbi.Type)),
                        "protect": PROT_NAMES.get(p, hex(p))})
        addrs.append((pid, mbi.BaseAddress, mbi.RegionSize, mbi.Type, p))
        if mbi.RegionSize == 0:
            break
        a = mbi.BaseAddress + mbi.RegionSize

    def region_of(addr):
        mbi = MBI()
        if not k32.VirtualQueryEx(ctypes.c_void_p(h), ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
            return None
        p = mbi.Protect & 0xFF
        return {"type": {0x20000: "private", 0x40000: "mapped", 0x1000000: "image"}.get(mbi.Type, hex(mbi.Type)),
                "protect": PROT_NAMES.get(p, hex(p)), "region": hex(mbi.BaseAddress),
                "in_stuffed_image": mbi.BaseAddress <= base < mbi.BaseAddress + mbi.RegionSize}

    # module list membership
    MODULE_LIST_ALL = 0x03
    psapi.EnumProcessModulesEx.restype = ctypes.c_bool
    mods = (ctypes.c_void_p * 1024)()
    need = ctypes.c_uint(0)
    in_module_list = None
    if psapi.EnumProcessModulesEx(ctypes.c_void_p(h), mods, ctypes.sizeof(mods), ctypes.byref(need), MODULE_LIST_ALL):
        cnt = need.value // ctypes.sizeof(ctypes.c_void_p)
        in_module_list = any(mods[i] == base for i in range(min(cnt, 1024)))

    # threads whose start address is not inside any MEM_IMAGE region
    snap = k32.CreateToolhelp32Snapshot(0x4, pid)
    te = THREADENTRY32()
    te.dwSize = ctypes.sizeof(te)
    suspicious = []
    total_threads = 0
    if k32.Thread32First(ctypes.c_void_p(snap), ctypes.byref(te)):
        while True:
            if te.th32OwnerProcessID != pid:
                te.dwSize = ctypes.sizeof(te)
                if not k32.Thread32Next(ctypes.c_void_p(snap), ctypes.byref(te)):
                    break
                continue
            total_threads += 1
            th = k32.OpenThread(THREAD_QUERY_INFORMATION, False, te.th32ThreadID)
            if th:
                start = ctypes.c_ulonglong(0)
                ret = ntdll.NtQueryInformationThread(ctypes.c_void_p(th), 9, ctypes.byref(start), 8, None)
                if ret == 0 and start.value:
                    reg = region_of(start.value)
                    if reg is None or reg["type"] != "image" or reg.get("in_stuffed_image"):
                        suspicious.append({"tid": te.th32ThreadID, "start": hex(start.value),
                                           "start_region": reg})
                k32.CloseHandle(ctypes.c_void_p(th))
            te.dwSize = ctypes.sizeof(te)
            if not k32.Thread32Next(ctypes.c_void_p(snap), ctypes.byref(te)):
                break
    k32.CloseHandle(ctypes.c_void_p(snap))

    print(json.dumps({
        "pid": pid,
        "base": hex(base),
        "header_all_zero": header is not None and all(b == 0 for b in header),
        "header_first_64": header,
        "regions": regions,
        "rwx_regions": rwx,
        "in_module_list": in_module_list,
        "threads": total_threads,
        "threads_starting_in_private_memory": suspicious,
    }, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())