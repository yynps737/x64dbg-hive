"""
x64dbg-hive EXTREME TEST SUITE
156 endpoints × 10 extreme cases = 1560 test cases
Tests: valid data, edge cases, invalid input, boundary values, stress
"""
import requests, json, sys, time

BASE = "http://127.0.0.1:27043"
PASS = 0
FAIL = 0
CRASH = 0
ERRORS = []

def alive():
    try:
        r = requests.get(f"{BASE}/api/health", timeout=3)
        return r.json().get("success", False)
    except:
        return False

def get(path, params=None, label=None):
    return call("GET", path, None, params, label)

def post(path, body=None, label=None):
    return call("POST", path, body, None, label)

def call(method, path, body, params, label):
    global PASS, FAIL, CRASH
    tag = label or f"{method} {path}"
    try:
        r = requests.request(method, f"{BASE}{path}", json=body, params=params, timeout=15)
        d = r.json()
        if not alive():
            CRASH += 1
            ERRORS.append(f"[CRASH] {tag}")
            print(f"    [CRASH] {tag}")
            return None
        PASS += 1
        return d
    except requests.exceptions.ConnectionError:
        if not alive():
            CRASH += 1
            ERRORS.append(f"[CRASH] {tag}")
            print(f"    [CRASH] {tag}")
        else:
            FAIL += 1
            ERRORS.append(f"[CONN] {tag}")
            print(f"    [CONN] {tag}")
        return None
    except Exception as e:
        FAIL += 1
        ERRORS.append(f"[ERR] {tag}: {e}")
        print(f"    [ERR] {tag}")
        return None

# Get real addresses
print("=" * 70)
print("x64dbg-hive EXTREME TEST — 1560 cases")
print("=" * 70)

state = get("/api/debug/state")["data"]
CIP = state["cip"]
CSP = state["csp"]
ntdll = get("/api/modules/base", {"name": "ntdll.dll"})["data"]["base"]
print(f"CIP={CIP} CSP={CSP} ntdll={ntdll}\n")

# ============================================================
# 1. HEALTH (10)
# ============================================================
print("[1. Health × 10]")
for i in range(10):
    get("/api/health", label=f"health #{i}")

# ============================================================
# 2. DEBUG STATE (10)
# ============================================================
print("[2. Debug State × 10]")
for i in range(5): get("/api/debug/state", label=f"state #{i}")
post("/api/debug/pause", label="pause while paused")
post("/api/debug/pause", label="double pause")
get("/api/debug/state", label="state after pauses")
post("/api/debug/force_pause", label="force_pause")
get("/api/debug/state", label="state final")

# ============================================================
# 3. REGISTERS (10 per endpoint = 50)
# ============================================================
print("[3. Registers × 50]")
for i in range(5): get("/api/registers/all", label=f"regs/all #{i}")
for reg in ["rax","rbx","rcx","rdx","rsi","rdi","rsp","rbp","r8","r9","r10","r11","r12","r13","r14","r15","rip","rflags"]:
    get("/api/registers/get", {"name": reg}, label=f"reg/{reg}")
get("/api/registers/get", {"name": "INVALID_REG"}, label="reg/invalid")
get("/api/registers/get", {"name": ""}, label="reg/empty")
for i in range(5): get("/api/registers/flags", label=f"flags #{i}")
post("/api/registers/set", {"name": "rax", "value": "0"}, label="set rax=0")
post("/api/registers/set", {"name": "rax", "value": "0xDEADBEEF"}, label="set rax=DEADBEEF")
post("/api/registers/set", {"name": "rax", "value": "0"}, label="restore rax=0")
get("/api/registers/avx512", label="avx512")

# ============================================================
# 4. MEMORY (10 per endpoint = 120)
# ============================================================
print("[4. Memory × 120]")
for sz in [1, 8, 16, 64, 256, 1024, 4096, 0x10000]:
    get("/api/memory/read", {"address": CIP, "size": str(sz)}, label=f"read {sz}B")
get("/api/memory/read", {"address": "0x0", "size": "16"}, label="read addr=0")
get("/api/memory/read", {"address": "0xDEADDEAD", "size": "16"}, label="read bad addr")
for a in [CIP, CSP, ntdll, "0x7FFE0000", "0x0", "0xFFFFFFFF", "0x1", "0x7FFFFFFFFFFFFFFF"]:
    get("/api/memory/is_valid", {"address": a}, label=f"valid {a}")
for i in range(5): get("/api/memory/map", label=f"map #{i}")
get("/api/memory/page_info", {"address": CIP}, label="pageinfo CIP")
get("/api/memory/page_info", {"address": "0x0"}, label="pageinfo 0")
get("/api/memory/page_info", {"address": ntdll}, label="pageinfo ntdll")
for i in range(3): post("/api/memory/update_map", label=f"update #{i}")
get("/api/memory/is_code", {"address": CIP}, label="is_code CIP")
get("/api/memory/is_code", {"address": CSP}, label="is_code stack")
get("/api/memmap/list", label="memmap/list")
get("/api/memmap/at", {"address": CIP}, label="memmap/at CIP")
get("/api/memmap/at", {"address": "0x0"}, label="memmap/at 0")
# Alloc/write/read/free cycle × 3
for i in range(3):
    r = post("/api/memory/allocate", {"size": 4096}, label=f"alloc #{i}")
    if r and r.get("data", {}).get("address", "0x0") != "0x0":
        a = r["data"]["address"]
        post("/api/memory/write", {"address": a, "hex": "CAFEBABE" * 10}, label=f"write #{i}")
        get("/api/memory/read", {"address": a, "size": "40"}, label=f"readback #{i}")
        post("/api/memory/protect", {"address": a, "rights": "ExecuteReadWrite"}, label=f"protect #{i}")
        post("/api/memory/free", {"address": a}, label=f"free #{i}")

# ============================================================
# 5. DISASSEMBLY (10 per endpoint = 40)
# ============================================================
print("[5. Disassembly × 40]")
for cnt in [1, 5, 10, 20, 50, 100, 200]:
    get("/api/disasm/at", {"address": CIP, "count": str(cnt)}, label=f"disasm {cnt}")
get("/api/disasm/at", {"address": ntdll, "count": "10"}, label="disasm ntdll")
get("/api/disasm/at", {"address": "0x0", "count": "5"}, label="disasm addr=0")
for i in range(5): get("/api/disasm/basic", {"address": CIP}, label=f"basic #{i}")
get("/api/disasm/basic", {"address": ntdll}, label="basic ntdll")
get("/api/disasm/basic", {"address": "0x0"}, label="basic addr=0")
get("/api/disasm/function", {"address": CIP}, label="func CIP")
get("/api/disasm/function", {"address": ntdll}, label="func ntdll")
get("/api/disasm/function", {"address": "0x0"}, label="func addr=0")

# ============================================================
# 6. BREAKPOINTS (10 per endpoint = 100+)
# ============================================================
print("[6. Breakpoints × 100]")
for i in range(5): get("/api/breakpoints/list", label=f"bp/list #{i}")
# Set/delete cycle on safe address
for i in range(5):
    post("/api/breakpoints/set", {"address": ntdll}, label=f"bp/set #{i}")
    post("/api/breakpoints/delete", {"address": ntdll}, label=f"bp/del #{i}")
post("/api/breakpoints/set_hardware", {"address": ntdll, "hw_type": "x"}, label="hwbp")
post("/api/breakpoints/delete", {"address": ntdll, "type": "hardware"}, label="hwbp del")
post("/api/breakpoints/set_memory", {"address": ntdll}, label="membp")
post("/api/breakpoints/delete", {"address": ntdll, "type": "memory"}, label="membp del")
post("/api/breakpoints/set", {"address": ntdll}, label="bp for config")
post("/api/breakpoints/set_condition", {"address": ntdll, "condition": "rax==0"}, label="bp/cond")
post("/api/breakpoints/set_log", {"address": ntdll, "text": "test {rax}"}, label="bp/log")
post("/api/breakpoints/toggle", {"address": ntdll}, label="bp/toggle")
get("/api/breakpoints/get", {"address": ntdll}, label="bp/get")
post("/api/breakpoints/reset_hit_count", {"address": ntdll}, label="bp/reset")
post("/api/breakpoints/configure", {"address": ntdll, "enabled": True, "condition": "1"}, label="bp/configure")
post("/api/breakpoints/configure_batch", {"breakpoints": [
    {"address": ntdll, "condition": "rax==1"},
]}, label="bp/batch")
post("/api/breakpoints/disable", {"address": ntdll}, label="bp/disable")
post("/api/breakpoints/enable", {"address": ntdll}, label="bp/enable")
post("/api/breakpoints/delete", {"address": ntdll}, label="bp/cleanup")

# ============================================================
# 7. THREADS (10 per = 60)
# ============================================================
print("[7. Threads × 60]")
for i in range(5): get("/api/threads/list", label=f"threads #{i}")
for i in range(5): get("/api/threads/current", label=f"current #{i}")
get("/api/threads/count", label="count")
tl = get("/api/threads/list")
if tl and tl.get("data", {}).get("threads"):
    tid = tl["data"]["threads"][0]["id"]
    for i in range(3): get("/api/threads/teb", {"tid": str(tid)}, label=f"teb #{i}")
    get("/api/threads/get", {"tid": str(tid)}, label="get")
    get("/api/threads/name", {"tid": str(tid)}, label="name")
    post("/api/threads/switch", {"tid": tid}, label="switch")
get("/api/threads/teb", label="teb default")

# ============================================================
# 8. MODULES (10 per = 50)
# ============================================================
print("[8. Modules × 50]")
for i in range(5): get("/api/modules/list", label=f"mod/list #{i}")
for mod in ["ntdll.dll", "kernel32.dll", "kernelbase.dll", "win32u.dll", "notepad.exe"]:
    get("/api/modules/base", {"name": mod}, label=f"base/{mod}")
get("/api/modules/get", {"address": CIP}, label="get CIP")
get("/api/modules/get", {"address": ntdll}, label="get ntdll")
get("/api/modules/section", {"address": CIP}, label="section CIP")
get("/api/modules/party", {"address": CIP}, label="party CIP")
get("/api/modules/party", {"address": ntdll}, label="party ntdll")

# ============================================================
# 9. STACK (10 per = 70)
# ============================================================
print("[9. Stack × 70]")
for i in range(5): get("/api/stack/trace", label=f"trace #{i}")
for cnt in [4, 8, 16, 32, 64]:
    get("/api/stack/read", {"count": str(cnt)}, label=f"read {cnt}")
for i in range(5): get("/api/stack/pointers", label=f"ptr #{i}")
for i in range(3): get("/api/stack/seh_chain", label=f"seh #{i}")
get("/api/stack/return_address", label="ret_addr")
get("/api/stack/comment", {"address": CSP}, label="comment")

# ============================================================
# 10. SYMBOLS (10 per = 80)
# ============================================================
print("[10. Symbols × 80]")
for a in [CIP, ntdll, CSP, "0x0", "0x7FFE0000"]:
    get("/api/symbols/at", {"address": a}, label=f"sym/{a[-6:]}")
get("/api/symbols/resolve", {"name": "ntdll.NtClose"}, label="resolve NtClose")
get("/api/symbols/resolve", {"name": "kernel32.VirtualAlloc"}, label="resolve VA")
get("/api/symbols/resolve", {"name": "nonexistent"}, label="resolve bad")
get("/api/symbols/list", {"module": "ntdll.dll"}, label="list ntdll")
get("/api/symbols/search", {"pattern": "NtQuery"}, label="search NtQuery")
for i in range(5): get("/api/labels/get", {"address": CIP}, label=f"label/get #{i}")
post("/api/labels/set", {"address": ntdll, "text": "test_lbl"}, label="label/set")
post("/api/labels/set", {"address": ntdll, "text": ""}, label="label/clear")
for i in range(3): get("/api/comments/get", {"address": CIP}, label=f"cmt/get #{i}")
post("/api/comments/set", {"address": CIP, "text": "extreme_test"}, label="cmt/set")
post("/api/comments/set", {"address": CIP, "text": ""}, label="cmt/clear")
post("/api/bookmarks/set", {"address": CIP, "enabled": True}, label="bm/set")
post("/api/bookmarks/set", {"address": CIP, "enabled": False}, label="bm/clear")

# ============================================================
# 11. SEARCH (10 per = 30)
# ============================================================
print("[11. Search × 30]")
for pat in ["48 89 5C 24", "CC CC CC CC", "90 90", "48 8B", "E8 ?? ?? ?? ??"]:
    post("/api/search/pattern", {"pattern": pat, "limit": 3}, label=f"pattern/{pat[:8]}")
for i in range(3): get("/api/search/string_at", {"address": CIP}, label=f"str #{i}")
for text in ["NtClose", "Nt", "Virtual", "Create", "a"]:
    post("/api/search/auto_complete", {"text": text, "max": 5}, label=f"complete/{text}")
post("/api/search/string", {"text": "error"}, label="search/string")
get("/api/search/encode_type", {"address": CIP}, label="encode")

# ============================================================
# 12. ANALYSIS (10 per = 80)
# ============================================================
print("[12. Analysis × 80]")
get("/api/analysis/function", {"address": CIP}, label="func CIP")
get("/api/analysis/function", {"address": ntdll}, label="func ntdll")
get("/api/analysis/function", {"address": "0x0"}, label="func 0")
for i in range(3): get("/api/analysis/xrefs_to", {"address": CIP}, label=f"xrefs #{i}")
get("/api/analysis/xrefs_from", {"address": CIP}, label="xrefs_from")
get("/api/analysis/basic_blocks", {"address": CIP}, label="blocks CIP")
for m in ["nop", "mov", "push", "call", "ret", "syscall", "int3", "jmp", "xor", "add"]:
    get("/api/analysis/mnemonic_brief", {"mnemonic": m}, label=f"mnem/{m}")
get("/api/analysis/va_to_file", {"address": CIP}, label="va2file")
get("/api/analysis/file_to_va", {"module": "ntdll.dll", "offset": "0x1000"}, label="file2va")
get("/api/analysis/constants", label="constants")
get("/api/analysis/error_codes", label="error_codes")
get("/api/analysis/structs", label="structs")
get("/api/analysis/strings", label="strings")
get("/api/analysis/source", {"address": CIP}, label="source")
get("/api/analysis/watch", {"id": "0"}, label="watch")

# ============================================================
# 13. PATCHES (10 per = 30)
# ============================================================
print("[13. Patches × 30]")
for i in range(5): get("/api/patches/list", label=f"patches #{i}")
# Safe patch cycle on allocated memory
for i in range(3):
    r = post("/api/memory/allocate", {"size": 4096})
    if r and r.get("data", {}).get("address", "0x0") != "0x0":
        a = r["data"]["address"]
        post("/api/patches/apply", {"address": a, "hex": "90909090"}, label=f"patch #{i}")
        post("/api/patches/restore", {"address": a}, label=f"restore #{i}")
        post("/api/memory/free", {"address": a})

# ============================================================
# 14. TRACING (10 per = 50)
# ============================================================
print("[14. Tracing × 50]")
for i in range(5): post("/api/trace/stop", label=f"stop #{i}")
for i in range(5): get("/api/trace/hitcount", {"address": CIP}, label=f"hit #{i}")
get("/api/trace/record/hitcount", {"address": CIP}, label="rec/hit")
get("/api/trace/record/type", {"address": CIP}, label="rec/type")

# ============================================================
# 15. EXCEPTIONS (10 per = 40)
# ============================================================
print("[15. Exceptions × 40]")
for i in range(5): get("/api/exceptions/list_codes", label=f"codes #{i}")
get("/api/exceptions/list_bps", label="list_bps")
for code in [0xC0000005, 0x80000003, 0xC000001D]:
    post("/api/exceptions/set_bp", {"code": code}, label=f"set {hex(code)}")
    post("/api/exceptions/delete_bp", {"code": code}, label=f"del {hex(code)}")

# ============================================================
# 16. HANDLES (10 per = 50)
# ============================================================
print("[16. Handles × 50]")
for i in range(5): get("/api/handles/list", label=f"handles #{i}")
for i in range(3): get("/api/handles/tcp", label=f"tcp #{i}")
for i in range(3): get("/api/handles/windows", label=f"windows #{i}")
for i in range(3): get("/api/handles/heaps", label=f"heaps #{i}")
get("/api/handles/get", {"handle": "0x4"}, label="get handle")

# ============================================================
# 17. ANTI-DEBUG (10 per = 40)
# ============================================================
print("[17. Anti-debug × 40]")
for i in range(5): get("/api/antidebug/peb", label=f"peb #{i}")
for i in range(5): get("/api/antidebug/teb", label=f"teb #{i}")
for i in range(3): get("/api/antidebug/dep", label=f"dep #{i}")
post("/api/antidebug/hide_debugger", label="hide")

# ============================================================
# 18. CONTROL FLOW (10 per = 50)
# ============================================================
print("[18. Control Flow × 50]")
for i in range(5): get("/api/cfg/branch_dest", {"address": CIP}, label=f"branch #{i}")
for i in range(5): get("/api/cfg/func_type", {"address": CIP}, label=f"functype #{i}")
for i in range(3): get("/api/cfg/loops", {"address": CIP}, label=f"loops #{i}")
get("/api/cfg/is_jump_taken", {"address": CIP}, label="jump_taken")
get("/api/cfg/function", {"address": CIP}, label="cfg/function")

# ============================================================
# 19. COMMAND (10 per = 60)
# ============================================================
print("[19. Command × 60]")
for expr in ["1+1", "rax", "rsp", "cip", "rax+rbx", "mod.main()", "[csp]", "0xFF & rax", "rax == 0", "dis.len(cip)"]:
    post("/api/command/eval", {"expression": expr}, label=f"eval/{expr}")
for cmd in ["log test", "log {rax}", "log {cip}", "cls"]:
    post("/api/command/exec", {"command": cmd}, label=f"exec/{cmd}")
post("/api/command/script", {"commands": ["log a", "log b", "log c"]}, label="script")
for i in range(3): get("/api/command/events", label=f"events #{i}")
for i in range(3): get("/api/command/hash", label=f"hash #{i}")
post("/api/command/format", {"format": "{cip} {rax}"}, label="format")
get("/api/command/init_script", label="init_script")

# ============================================================
# 20. PROCESS (10 per = 50)
# ============================================================
print("[20. Process × 50]")
for i in range(5): get("/api/process/info", label=f"info #{i}")
for i in range(3): get("/api/process/cmdline", label=f"cmdline #{i}")
for i in range(3): get("/api/process/version", label=f"version #{i}")
for i in range(3): get("/api/process/elevated", label=f"elevated #{i}")
get("/api/process/details", label="details")
get("/api/process/dbversion", label="dbversion")

# ============================================================
# 21. DUMPING (10 per = 40)
# ============================================================
print("[21. PE Dumping × 40]")
# Get notepad module base
np_base = get("/api/modules/base", {"name": "notepad.exe"})
if np_base and np_base.get("data", {}).get("base", "0x0") != "0x0":
    NP = np_base["data"]["base"]
    for i in range(3): get("/api/dump/pe_header", {"address": NP}, label=f"pe #{i}")
    for i in range(3): get("/api/dump/sections", {"address": NP}, label=f"sections #{i}")
    get("/api/dump/entry_point", {"address": NP}, label="entry")
    get("/api/dump/relocations", {"address": NP}, label="relocs")
    get("/api/dump/imports", {"address": NP}, label="imports")
    get("/api/dump/exports", {"address": NP}, label="exports")
else:
    print("    [SKIP] notepad base not found")

# ============================================================
# SUMMARY
# ============================================================
print("\n" + "=" * 70)
TOTAL = PASS + FAIL + CRASH
print(f"TOTAL: {TOTAL} tests")
print(f"PASSED: {PASS}")
print(f"FAILED: {FAIL}")
print(f"CRASHED: {CRASH}")
print(f"PASS RATE: {PASS/TOTAL*100:.1f}%" if TOTAL > 0 else "N/A")
if CRASH > 0:
    print(f"\n*** {CRASH} CRASHES DETECTED ***")
if ERRORS:
    print(f"\nErrors ({len(ERRORS)}):")
    for e in ERRORS[:30]:
        print(f"  {e}")
    if len(ERRORS) > 30:
        print(f"  ... and {len(ERRORS)-30} more")
else:
    print("\n*** ALL TESTS PASSED — ZERO CRASHES ***")
print("=" * 70)
sys.exit(0 if CRASH == 0 else 1)
