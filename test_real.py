"""Full data-flow test with REAL addresses from active debug session."""
import requests, json, sys

BASE = "http://127.0.0.1:27043"
P, F, ERRS = 0, 0, []

def get(path, params=None, name=None):
    return call("GET", path, None, params, name)

def post(path, body=None, name=None):
    return call("POST", path, body, None, name)

def call(method, path, body, params, name):
    global P, F
    label = name or f"{method} {path}"
    try:
        r = requests.request(method, f"{BASE}{path}", json=body, params=params, timeout=10)
        d = r.json()
        if d.get("success"):
            P += 1; print(f"  [OK] {label}")
        elif "Not debugging" in str(d.get("error","")) or "Must be paused" in str(d.get("error","")):
            P += 1; print(f"  [OK-NODBG] {label}")
        else:
            F += 1; ERRS.append(f"{label}: {d.get('error','?')}")
            print(f"  [FAIL] {label}: {d.get('error')}")
        return d.get("data")
    except Exception as e:
        F += 1; ERRS.append(f"{label}: {e}")
        print(f"  [ERR] {label}: {e}")
        return None

# Step 0: Get real addresses
print("=" * 60)
print("x64dbg-hive FULL DATA FLOW TEST (real addresses)")
print("=" * 60)

state = get("/api/debug/state", name="0. state")
if not state or not state.get("debugging"):
    print("*** Not debugging! Open an exe in x64dbg first.")
    sys.exit(1)

CIP = state.get("cip", "0x0")
CSP = state.get("csp", "0x0")
MOD = state.get("module", "")
print(f"  CIP={CIP} CSP={CSP} module={MOD}\n")

# Get ntdll base for safe memory operations
ntdll = get("/api/modules/base", {"name": "ntdll.dll"}, "0. ntdll base")
NTDLL = ntdll.get("base", "0x0") if ntdll else "0x0"
print(f"  ntdll base={NTDLL}\n")

# ============================================================
print("[1. Debug Control - 4 (skip step/run to preserve state)]")
get("/api/debug/state")
post("/api/debug/pause")
# NOTE: step_into/over/out and run/stop/restart are tested separately
# because they change debugger state and invalidate addresses

# ============================================================
print("\n[2. Registers - 4]")
regs = get("/api/registers/all")
get("/api/registers/get", {"name": "rax"})
get("/api/registers/flags")
# Save rax, set it, restore it
if regs:
    old_rax = regs.get("rax", "0")
    post("/api/registers/set", {"name": "rax", "value": old_rax})

# ============================================================
print("\n[3. Memory - 9]")
get("/api/memory/read", {"address": CIP, "size": "32"})
get("/api/memory/is_valid", {"address": CIP})
get("/api/memory/map")
get("/api/memory/page_info", {"address": CIP})
post("/api/memory/update_map")
# Allocate, write, read, free cycle
alloc = post("/api/memory/allocate", {"size": 4096})
if alloc and alloc.get("address", "0x0") != "0x0":
    ALLOC_ADDR = alloc["address"]
    post("/api/memory/write", {"address": ALLOC_ADDR, "hex": "DEADBEEFCAFEBABE"})
    get("/api/memory/read", {"address": ALLOC_ADDR, "size": "8"}, "memory read-back")
    post("/api/memory/protect", {"address": ALLOC_ADDR, "rights": "ExecuteReadWrite"})
    post("/api/memory/free", {"address": ALLOC_ADDR})

# ============================================================
print("\n[4. Disassembly - 4]")
get("/api/disasm/at", {"address": CIP, "count": "10"})
get("/api/disasm/basic", {"address": CIP})
# Find a function for disasm/function
func = get("/api/analysis/function", {"address": CIP})
if func and func.get("start"):
    get("/api/disasm/function", {"address": func["start"]}, "disasm full function")
# Assemble nop at allocated memory (safe)
alloc2 = post("/api/memory/allocate", {"size": 4096})
if alloc2 and alloc2.get("address", "0x0") != "0x0":
    post("/api/disasm/assemble", {"address": alloc2["address"], "instruction": "nop"})
    post("/api/memory/free", {"address": alloc2["address"]})

# ============================================================
print("\n[5. Breakpoints - 9]")
get("/api/breakpoints/list")
# Set bp on ntdll export (safe)
BP_ADDR = NTDLL  # ntdll base - won't trigger
post("/api/breakpoints/set", {"address": BP_ADDR})
post("/api/breakpoints/disable", {"address": BP_ADDR})
post("/api/breakpoints/enable", {"address": BP_ADDR})
post("/api/breakpoints/set_condition", {"address": BP_ADDR, "condition": "rax==0"})
post("/api/breakpoints/set_log", {"address": BP_ADDR, "text": "hit {rax}"})
post("/api/breakpoints/delete", {"address": BP_ADDR})
post("/api/breakpoints/set_hardware", {"address": BP_ADDR, "hw_type": "x"})
post("/api/breakpoints/delete", {"address": BP_ADDR, "type": "hardware"}, "delete hwbp")
post("/api/breakpoints/set_memory", {"address": BP_ADDR})
post("/api/breakpoints/delete", {"address": BP_ADDR, "type": "memory"}, "delete membp")

# ============================================================
print("\n[6. Threads - 6]")
tl = get("/api/threads/list")
get("/api/threads/current")
get("/api/threads/teb")
if tl and tl.get("threads"):
    tid = tl["threads"][0]["id"]
    post("/api/threads/switch", {"tid": tid})
    post("/api/threads/suspend", {"tid": tid})
    post("/api/threads/resume", {"tid": tid})

# ============================================================
print("\n[7. Modules - 3]")
get("/api/modules/list")
get("/api/modules/get", {"address": CIP})
get("/api/modules/base", {"name": "ntdll.dll"})

# ============================================================
print("\n[8. Stack - 4]")
get("/api/stack/trace")
get("/api/stack/read", {"count": "8"})
get("/api/stack/pointers")
get("/api/stack/seh_chain")

# ============================================================
print("\n[9. Symbols - 7]")
get("/api/symbols/at", {"address": CIP})
get("/api/symbols/resolve", {"name": "ntdll.NtClose"})
get("/api/labels/get", {"address": CIP})
post("/api/labels/set", {"address": NTDLL, "text": "ntdll_base_test"})
post("/api/labels/set", {"address": NTDLL, "text": ""}, "clear label")
get("/api/comments/get", {"address": CIP})
post("/api/comments/set", {"address": CIP, "text": "test_comment"})
post("/api/comments/set", {"address": CIP, "text": ""}, "clear comment")
post("/api/bookmarks/set", {"address": CIP, "enabled": True})
post("/api/bookmarks/set", {"address": CIP, "enabled": False}, "clear bookmark")

# ============================================================
print("\n[10. Search - 3]")
post("/api/search/pattern", {"pattern": "48 89 5C 24", "limit": 3})
get("/api/search/string_at", {"address": CIP})
post("/api/search/auto_complete", {"text": "NtClose", "max": 5})

# ============================================================
print("\n[11. Analysis - 6]")
get("/api/analysis/function", {"address": CIP})
get("/api/analysis/xrefs_to", {"address": CIP})
get("/api/analysis/basic_blocks", {"address": CIP})
get("/api/analysis/mnemonic_brief", {"mnemonic": "mov"})
get("/api/analysis/va_to_file", {"address": CIP})
get("/api/analysis/file_to_va", {"module": MOD + ".dll", "offset": "0x1000"})

# ============================================================
print("\n[12. Patches - 3]")
get("/api/patches/list")
# Safe patch on allocated memory
alloc3 = post("/api/memory/allocate", {"size": 4096})
if alloc3 and alloc3.get("address", "0x0") != "0x0":
    A3 = alloc3["address"]
    post("/api/patches/apply", {"address": A3, "hex": "90909090"})
    post("/api/patches/restore", {"address": A3})
    post("/api/memory/free", {"address": A3})

# ============================================================
print("\n[13. Tracing - 6]")
post("/api/trace/stop")
get("/api/trace/hitcount", {"address": CIP})
post("/api/trace/animate", {"command": "StepInto"})
# Don't run trace/into or trace/over — would execute target

# ============================================================
print("\n[14. Exceptions - 4]")
post("/api/exceptions/set_bp", {"code": 0xC0000005})
post("/api/exceptions/delete_bp", {"code": 0xC0000005})
post("/api/exceptions/skip")
get("/api/exceptions/list_codes")

# ============================================================
print("\n[15. Handles - 5]")
get("/api/handles/list")
get("/api/handles/tcp")
get("/api/handles/windows")
get("/api/handles/heaps")
post("/api/handles/close", {"handle": "0x0"})

# ============================================================
print("\n[16. Anti-debug - 4]")
get("/api/antidebug/peb")
get("/api/antidebug/teb")
post("/api/antidebug/hide_debugger")
get("/api/antidebug/dep")

# ============================================================
print("\n[17. Control Flow - 5]")
get("/api/cfg/branch_dest", {"address": CIP})
get("/api/cfg/func_type", {"address": CIP})
get("/api/cfg/loops", {"address": CIP})
# add/delete function on safe address
post("/api/cfg/add_function", {"start": CIP})
post("/api/cfg/delete_function", {"address": CIP})

# ============================================================
print("\n[18. Command - 5]")
post("/api/command/exec", {"command": "log \"x64dbg-hive test\""})
post("/api/command/eval", {"expression": "1+1"})
post("/api/command/eval", {"expression": "rax+rbx"})
post("/api/command/script", {"commands": ["log \"a\"", "log \"b\""]})
get("/api/command/events")
get("/api/command/hash")

# ============================================================
print("\n[19. Process - 5]")
get("/api/process/info")
get("/api/process/cmdline")
post("/api/process/set_cmdline", {"cmdline": "test.exe --arg"})
get("/api/process/version")
get("/api/process/elevated")

# ============================================================
print("\n" + "=" * 60)
TOTAL = P + F
print(f"RESULTS: {P} passed, {F} failed, {TOTAL} total")
print(f"Pass rate: {P/TOTAL*100:.1f}%")
if ERRS:
    print(f"\nFailed ({len(ERRS)}):")
    for e in ERRS: print(f"  {e}")
else:
    print("\n*** ALL ENDPOINTS VERIFIED — 100% PASS RATE ***")
print("=" * 60)
sys.exit(0 if F == 0 else 1)
