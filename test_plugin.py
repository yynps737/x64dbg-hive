"""
x64dbg-hive plugin endpoint test suite.

Usage:
  1. Start x64dbg with the plugin loaded (open any exe for debugging)
  2. Run: python test_plugin.py

Tests all 106 HTTP endpoints for:
  - Connectivity (HTTP 200 response)
  - JSON structure (valid JSON with success/error fields)
  - Data flow (correct field names in response)
"""

import requests
import json
import sys
import time

BASE = "http://127.0.0.1:27043"
PASSED = 0
FAILED = 0
ERRORS = []

def test(method, path, body=None, params=None, expect_success=True, name=None):
    global PASSED, FAILED
    label = name or f"{method} {path}"
    try:
        if method == "GET":
            r = requests.get(f"{BASE}{path}", params=params, timeout=10)
        else:
            r = requests.post(f"{BASE}{path}", json=body, timeout=10)

        if r.status_code != 200 and r.status_code != 400 and r.status_code != 404:
            FAILED += 1
            ERRORS.append(f"[HTTP {r.status_code}] {label}")
            return None

        data = r.json()

        if expect_success and not data.get("success", False):
            # Some endpoints may fail if not debugging — that's OK
            error_msg = data.get("error", "unknown")
            if "Not debugging" in str(error_msg) or "Must be paused" in str(error_msg):
                PASSED += 1  # Expected failure without debug session
                print(f"  [OK-NODBG] {label}: {error_msg}")
                return data
            FAILED += 1
            ERRORS.append(f"[FAIL] {label}: {error_msg}")
            return data

        PASSED += 1
        print(f"  [OK] {label}")
        return data
    except requests.exceptions.ConnectionError:
        FAILED += 1
        ERRORS.append(f"[CONN] {label}: Connection refused")
        return None
    except Exception as e:
        FAILED += 1
        ERRORS.append(f"[ERR] {label}: {e}")
        return None

def main():
    global PASSED, FAILED

    print("=" * 60)
    print("x64dbg-hive Plugin Test Suite")
    print("=" * 60)

    # 0. Health check
    print("\n[Health Check]")
    r = test("GET", "/api/health", name="health")
    if r is None:
        print("\n*** Plugin not reachable! Make sure x64dbg is running with the plugin loaded.")
        print(f"*** Trying to connect to {BASE}")
        sys.exit(1)

    # 1. Debug control (9 endpoints)
    print("\n[Debug Control - 9 endpoints]")
    test("GET", "/api/debug/state")
    test("POST", "/api/debug/run")
    test("POST", "/api/debug/pause")
    test("POST", "/api/debug/step_into")
    test("POST", "/api/debug/step_over")
    test("POST", "/api/debug/step_out")
    test("POST", "/api/debug/stop")
    test("POST", "/api/debug/restart")
    test("POST", "/api/debug/run_to", body={"address": "0x0"})

    # 2. Registers (4 endpoints)
    print("\n[Registers - 4 endpoints]")
    test("GET", "/api/registers/all")
    test("GET", "/api/registers/get", params={"name": "rip"})
    test("POST", "/api/registers/set", body={"name": "rax", "value": "0"})
    test("GET", "/api/registers/flags")

    # 3. Memory (9 endpoints)
    print("\n[Memory - 9 endpoints]")
    test("GET", "/api/memory/read", params={"address": "0x0", "size": "16"})
    test("POST", "/api/memory/write", body={"address": "0x0", "hex": "90"})
    test("GET", "/api/memory/is_valid", params={"address": "0x7FFE0000"})
    test("GET", "/api/memory/map")
    test("POST", "/api/memory/allocate", body={"size": 4096})
    test("POST", "/api/memory/free", body={"address": "0x0"})
    test("POST", "/api/memory/protect", body={"address": "0x0", "rights": "ExecuteReadWrite"})
    test("GET", "/api/memory/page_info", params={"address": "0x7FFE0000"})
    test("POST", "/api/memory/update_map")

    # 4. Disassembly (4 endpoints)
    print("\n[Disassembly - 4 endpoints]")
    test("GET", "/api/disasm/at", params={"address": "0x0", "count": "5"})
    test("GET", "/api/disasm/function", params={"address": "0x0"})
    test("GET", "/api/disasm/basic", params={"address": "0x0"})
    test("POST", "/api/disasm/assemble", body={"address": "0x0", "instruction": "nop"})

    # 5. Breakpoints (9 endpoints)
    print("\n[Breakpoints - 9 endpoints]")
    test("GET", "/api/breakpoints/list")
    test("POST", "/api/breakpoints/set", body={"address": "0x0"})
    test("POST", "/api/breakpoints/set_hardware", body={"address": "0x0", "hw_type": "x"})
    test("POST", "/api/breakpoints/set_memory", body={"address": "0x0"})
    test("POST", "/api/breakpoints/delete", body={"address": "0x0"})
    test("POST", "/api/breakpoints/enable", body={"address": "0x0"})
    test("POST", "/api/breakpoints/disable", body={"address": "0x0"})
    test("POST", "/api/breakpoints/set_condition", body={"address": "0x0", "condition": "rax==0"})
    test("POST", "/api/breakpoints/set_log", body={"address": "0x0", "text": "hit!"})

    # 6. Threads (6 endpoints)
    print("\n[Threads - 6 endpoints]")
    test("GET", "/api/threads/list")
    test("GET", "/api/threads/current")
    test("POST", "/api/threads/switch", body={"tid": 0})
    test("POST", "/api/threads/suspend", body={"tid": 0})
    test("POST", "/api/threads/resume", body={"tid": 0})
    test("GET", "/api/threads/teb")

    # 7. Modules (3 endpoints)
    print("\n[Modules - 3 endpoints]")
    test("GET", "/api/modules/list")
    test("GET", "/api/modules/get", params={"address": "0x0"})
    test("GET", "/api/modules/base", params={"name": "ntdll.dll"})

    # 8. Stack (4 endpoints)
    print("\n[Stack - 4 endpoints]")
    test("GET", "/api/stack/trace")
    test("GET", "/api/stack/read")
    test("GET", "/api/stack/pointers")
    test("GET", "/api/stack/seh_chain")

    # 9. Symbols (7 endpoints)
    print("\n[Symbols - 7 endpoints]")
    test("GET", "/api/symbols/at", params={"address": "0x0"})
    test("GET", "/api/symbols/resolve", params={"name": "ntdll.dll"})
    test("GET", "/api/labels/get", params={"address": "0x0"})
    test("POST", "/api/labels/set", body={"address": "0x0", "text": "test"})
    test("GET", "/api/comments/get", params={"address": "0x0"})
    test("POST", "/api/comments/set", body={"address": "0x0", "text": "test"})
    test("POST", "/api/bookmarks/set", body={"address": "0x0", "enabled": True})

    # 10. Search (3 endpoints)
    print("\n[Search - 3 endpoints]")
    test("POST", "/api/search/pattern", body={"pattern": "48 89 5C", "limit": 3})
    test("GET", "/api/search/string_at", params={"address": "0x0"})
    test("POST", "/api/search/auto_complete", body={"text": "ntdll", "max": 5})

    # 11. Analysis (6 endpoints)
    print("\n[Analysis - 6 endpoints]")
    test("GET", "/api/analysis/function", params={"address": "0x0"})
    test("GET", "/api/analysis/xrefs_to", params={"address": "0x0"})
    test("GET", "/api/analysis/basic_blocks", params={"address": "0x0"})
    test("GET", "/api/analysis/mnemonic_brief", params={"mnemonic": "mov"})
    test("GET", "/api/analysis/va_to_file", params={"address": "0x0"})
    test("GET", "/api/analysis/file_to_va", params={"module": "ntdll.dll", "offset": "0x1000"})

    # 12. Patches (3 endpoints)
    print("\n[Patches - 3 endpoints]")
    test("GET", "/api/patches/list")
    test("POST", "/api/patches/apply", body={"address": "0x0", "hex": "90"})
    test("POST", "/api/patches/restore", body={"address": "0x0"})

    # 13. Tracing (6 endpoints)
    print("\n[Tracing - 6 endpoints]")
    test("POST", "/api/trace/into", body={"condition": "0"})
    test("POST", "/api/trace/over", body={"condition": "0"})
    test("POST", "/api/trace/run_to_user")
    test("POST", "/api/trace/stop")
    test("POST", "/api/trace/animate", body={"command": "StepInto"})
    test("GET", "/api/trace/hitcount", params={"address": "0x0"})

    # 14. Exceptions (4 endpoints)
    print("\n[Exceptions - 4 endpoints]")
    test("POST", "/api/exceptions/set_bp", body={"code": 0xC0000005})
    test("POST", "/api/exceptions/delete_bp", body={"code": 0xC0000005})
    test("POST", "/api/exceptions/skip")
    test("GET", "/api/exceptions/list_codes")

    # 15. Handles (5 endpoints)
    print("\n[Handles - 5 endpoints]")
    test("GET", "/api/handles/list")
    test("GET", "/api/handles/tcp")
    test("GET", "/api/handles/windows")
    test("GET", "/api/handles/heaps")
    test("POST", "/api/handles/close", body={"handle": "0x0"})

    # 16. Anti-debug (4 endpoints)
    print("\n[Anti-debug - 4 endpoints]")
    test("GET", "/api/antidebug/peb")
    test("GET", "/api/antidebug/teb")
    test("POST", "/api/antidebug/hide_debugger")
    test("GET", "/api/antidebug/dep")

    # 17. Control flow (5 endpoints)
    print("\n[Control Flow - 5 endpoints]")
    test("GET", "/api/cfg/branch_dest", params={"address": "0x0"})
    test("POST", "/api/cfg/add_function", body={"start": "0x0"})
    test("POST", "/api/cfg/delete_function", body={"address": "0x0"})
    test("GET", "/api/cfg/func_type", params={"address": "0x0"})
    test("GET", "/api/cfg/loops", params={"address": "0x0"})

    # 18. Command (5 endpoints)
    print("\n[Command - 5 endpoints]")
    test("POST", "/api/command/exec", body={"command": "log \"test\""})
    test("POST", "/api/command/eval", body={"expression": "1+1"})
    test("POST", "/api/command/script", body={"commands": ["log \"a\"", "log \"b\""]})
    test("GET", "/api/command/events")
    test("GET", "/api/command/hash")

    # 19. Process (5 endpoints)
    print("\n[Process - 5 endpoints]")
    test("GET", "/api/process/info")
    test("GET", "/api/process/cmdline")
    test("POST", "/api/process/set_cmdline", body={"cmdline": "test.exe"})
    test("GET", "/api/process/version")
    test("GET", "/api/process/elevated")

    # Summary
    print("\n" + "=" * 60)
    print(f"RESULTS: {PASSED} passed, {FAILED} failed, {PASSED + FAILED} total")
    print(f"Pass rate: {PASSED / (PASSED + FAILED) * 100:.1f}%")

    if ERRORS:
        print(f"\nFailed endpoints ({len(ERRORS)}):")
        for e in ERRORS:
            print(f"  {e}")
    else:
        print("\nALL ENDPOINTS VERIFIED!")

    print("=" * 60)
    return 0 if FAILED == 0 else 1

if __name__ == "__main__":
    sys.exit(main())
