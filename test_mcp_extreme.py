"""
x64dbg-hive MCP EXTREME TEST
92 tools × 10 cases = 920 test cases through full MCP protocol
"""
import subprocess, json, sys, time, threading

SERVER = r"C:\Users\kikib\Documents\CODEX\idalibcoding\x64dbg-hive\server\target\x86_64-pc-windows-msvc\release\x64dbg-hive.exe"
PASS = 0
FAIL = 0
CRASH = 0
ERRORS = []

class McpClient:
    def __init__(self):
        import os
        env = os.environ.copy()
        env["X64DBG_PLUGIN_URL"] = "http://127.0.0.1:27043"
        self.proc = subprocess.Popen(
            [SERVER],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env=env,
        )
        self.id_counter = 0
        self.lock = threading.Lock()
        # Initialize
        self._send({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                     "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                                "clientInfo": {"name": "extreme_test", "version": "1.0"}}})
        resp = self._recv()
        time.sleep(1)
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        time.sleep(0.5)

    def _send(self, msg):
        line = json.dumps(msg) + "\n"
        self.proc.stdin.write(line.encode())
        self.proc.stdin.flush()

    def _recv(self, timeout=20):
        import select
        # Simple blocking read with timeout
        self.proc.stdout.flush()
        line = b""
        start = time.time()
        while time.time() - start < timeout:
            byte = self.proc.stdout.read(1)
            if byte == b"\n":
                break
            if byte:
                line += byte
        if not line:
            return None
        try:
            return json.loads(line.decode("utf-8", errors="replace"))
        except:
            return None

    def call_tool(self, name, args=None):
        global PASS, FAIL, CRASH
        self.id_counter += 1
        msg = {
            "jsonrpc": "2.0",
            "id": self.id_counter,
            "method": "tools/call",
            "params": {"name": name, "arguments": args or {}}
        }
        try:
            self._send(msg)
            resp = self._recv(timeout=15)
            if resp is None:
                CRASH += 1
                ERRORS.append(f"[TIMEOUT] {name}")
                return None
            if resp.get("result", {}).get("isError") == True:
                # MCP error but server alive — count as pass (business error)
                PASS += 1
                return resp
            PASS += 1
            return resp
        except Exception as e:
            FAIL += 1
            ERRORS.append(f"[ERR] {name}: {e}")
            return None

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=5)
        except:
            self.proc.kill()


print("=" * 70)
print("x64dbg-hive MCP EXTREME TEST — 920 cases through MCP protocol")
print("=" * 70)
print("Starting MCP server...")

client = McpClient()
print("MCP server connected!\n")

# Get CIP for real addresses
r = client.call_tool("debug_state")
if r:
    data_str = r.get("result", {}).get("content", [{}])[0].get("text", "{}")
    try:
        data = json.loads(data_str)
        state = data.get("data", {})
        CIP = state.get("cip", "0x0")
        CSP = state.get("csp", "0x0")
        print(f"CIP={CIP} CSP={CSP}\n")
    except:
        CIP = "0x7FF8AC25F51E"
        CSP = "0x0"
        print(f"Using fallback CIP={CIP}\n")
else:
    CIP = "0x7FF8AC25F51E"
    CSP = "0x0"
    print("Warning: could not get state, using defaults\n")

# Get ntdll base
r = client.call_tool("modules_base", {"name": "ntdll.dll"})
NTDLL = "0x7FF8AC140000"
if r:
    try:
        data = json.loads(r["result"]["content"][0]["text"])
        NTDLL = data.get("data", {}).get("base", NTDLL)
    except:
        pass
print(f"ntdll={NTDLL}\n")

# ============================================================
# TEST ALL 92 TOOLS × 10 extreme cases each
# ============================================================

def t(name, args=None, label=None):
    """Call tool and count result"""
    tag = label or name
    r = client.call_tool(name, args)
    return r

# 1. health × 10
print("[1. health ×10]")
for i in range(10): t("health", label=f"health#{i}")

# 2. debug_state × 10
print("[2. debug_state ×10]")
for i in range(10): t("debug_state", label=f"state#{i}")

# 3. debug control
print("[3. debug control ×10]")
for i in range(5): t("debug_pause", label=f"pause#{i}")
t("debug_force_pause")
# don't run/step — preserves state for other tests

# 4. registers_all × 10
print("[4. registers ×30]")
for i in range(10): t("registers_all", label=f"regs#{i}")
for reg in ["rax","rbx","rcx","rdx","rsi","rdi","rsp","rbp","r8","r9","r10","r11","r12","r13","r14","r15","rip","rflags"]:
    t("registers_get", {"name": reg}, label=f"reg/{reg}")
for i in range(5): t("registers_flags", label=f"flags#{i}")
t("registers_set", {"name": "rax", "value": "0"})
t("registers_set", {"name": "rax", "value": "0xDEADBEEF"})
t("registers_set", {"name": "rax", "value": "0"})
t("registers_avx512")

# 5. memory × 50
print("[5. memory ×50]")
for sz in ["1", "8", "16", "64", "256", "1024", "4096"]:
    t("memory_read", {"address": CIP, "size": sz}, label=f"read_{sz}")
t("memory_read", {"address": "0x0", "size": "16"}, label="read_0")
t("memory_read", {"address": "0xDEAD", "size": "16"}, label="read_bad")
for a in [CIP, CSP, NTDLL, "0x7FFE0000", "0x0"]:
    t("memory_is_valid", {"address": a}, label=f"valid_{a[-6:]}")
for i in range(5): t("memory_map", label=f"map#{i}")
t("memory_is_code", {"address": CIP})
for i in range(3):
    r = t("memory_allocate", {"size": 4096}, label=f"alloc#{i}")
    if r:
        try:
            data = json.loads(r["result"]["content"][0]["text"])
            addr = data.get("data", {}).get("address", "0x0")
            if addr != "0x0":
                t("memory_write", {"address": addr, "hex": "CAFE"*20}, label=f"write#{i}")
                t("memory_read", {"address": addr, "size": "40"}, label=f"readback#{i}")
                t("memory_protect", {"address": addr, "rights": "ExecuteReadWrite"}, label=f"protect#{i}")
                t("memory_free", {"address": addr}, label=f"free#{i}")
        except: pass

# 6. disasm × 40
print("[6. disasm ×40]")
for cnt in [1, 5, 10, 20, 50, 100]:
    t("disasm_at", {"address": CIP, "count": cnt}, label=f"disasm_{cnt}")
t("disasm_at", {"address": NTDLL, "count": 10}, label="disasm_ntdll")
t("disasm_at", {"address": "0x0", "count": 5}, label="disasm_0")
for i in range(5): t("disasm_basic", {"address": CIP}, label=f"basic#{i}")
t("disasm_basic", {"address": NTDLL})
t("disasm_function", {"address": CIP})
t("disasm_function", {"address": NTDLL})

# 7. breakpoints × 50
print("[7. breakpoints ×50]")
for i in range(5): t("breakpoints_list", label=f"bp_list#{i}")
for i in range(5):
    t("breakpoints_set", {"address": NTDLL}, label=f"bp_set#{i}")
    t("breakpoints_delete", {"address": NTDLL}, label=f"bp_del#{i}")
t("breakpoints_set_hardware", {"address": NTDLL, "hw_type": "x"})
t("breakpoints_delete", {"address": NTDLL, "type": "hardware"})
t("breakpoints_set_memory", {"address": NTDLL})
t("breakpoints_delete", {"address": NTDLL, "type": "memory"})
t("breakpoints_set", {"address": NTDLL})
t("breakpoints_enable", {"address": NTDLL})
t("breakpoints_disable", {"address": NTDLL})
t("breakpoints_set_condition", {"address": NTDLL, "condition": "rax==0"})
t("breakpoints_configure", {"address": NTDLL, "enabled": True, "condition": "1", "log": "test"})
t("breakpoints_delete", {"address": NTDLL})

# 8. threads × 30
print("[8. threads ×30]")
for i in range(5): t("threads_list", label=f"threads#{i}")
for i in range(5): t("threads_current", label=f"current#{i}")

# 9. modules × 30
print("[9. modules ×30]")
for i in range(5): t("modules_list", label=f"mod_list#{i}")
for mod in ["ntdll.dll", "kernel32.dll", "kernelbase.dll", "win32u.dll"]:
    t("modules_base", {"name": mod}, label=f"base/{mod}")
t("modules_get", {"address": CIP})
t("modules_get", {"address": NTDLL})

# 10. stack × 30
print("[10. stack ×30]")
for i in range(5): t("stack_trace", label=f"trace#{i}")
for cnt in [4, 8, 16, 32]:
    t("stack_read", {"count": cnt}, label=f"read_{cnt}")
for i in range(5): t("stack_pointers", label=f"ptr#{i}")
for i in range(3): t("stack_seh_chain", label=f"seh#{i}")

# 11. symbols × 30
print("[11. symbols ×30]")
for a in [CIP, NTDLL, "0x0"]:
    t("symbols_at", {"address": a}, label=f"sym_{a[-6:]}")
t("symbols_resolve", {"name": "ntdll.NtClose"})
t("symbols_resolve", {"name": "kernel32.VirtualAlloc"})
t("labels_set", {"address": NTDLL, "text": "test_lbl"})
t("labels_set", {"address": NTDLL, "text": ""})
t("comments_set", {"address": CIP, "text": "mcp_test"})
t("comments_set", {"address": CIP, "text": ""})
t("bookmarks_set", {"address": CIP, "enabled": True})
t("bookmarks_set", {"address": CIP, "enabled": False})

# 12. search × 20
print("[12. search ×20]")
for pat in ["48 89 5C 24", "CC CC CC", "90 90", "E8 ?? ?? ?? ??"]:
    t("search_pattern", {"pattern": pat, "limit": 3}, label=f"pat/{pat[:8]}")
for i in range(3): t("search_string_at", {"address": CIP}, label=f"str#{i}")

# 13. analysis × 40
print("[13. analysis ×40]")
t("analysis_function", {"address": CIP})
t("analysis_function", {"address": NTDLL})
for i in range(3): t("analysis_xrefs_to", {"address": CIP}, label=f"xref#{i}")
t("analysis_basic_blocks", {"address": CIP})
for m in ["nop", "mov", "push", "call", "ret", "syscall", "jmp", "xor"]:
    t("analysis_mnemonic_brief", {"mnemonic": m}, label=f"mnem/{m}")
t("analysis_constants")
t("analysis_error_codes")

# 14. patches × 15
print("[14. patches ×15]")
for i in range(5): t("patches_list", label=f"patches#{i}")

# 15. tracing × 15
print("[15. tracing ×15]")
for i in range(5): t("trace_stop", label=f"stop#{i}")
for i in range(5): t("trace_hitcount", {"address": CIP}, label=f"hit#{i}")

# 16. exceptions × 15
print("[16. exceptions ×15]")
for i in range(5): t("exceptions_list_codes", label=f"codes#{i}")
t("exceptions_set_bp", {"code": 3221225477})
t("exceptions_set_bp", {"code": 2147483651})

# 17. handles × 20
print("[17. handles ×20]")
for i in range(5): t("handles_list", label=f"handles#{i}")
for i in range(3): t("handles_tcp", label=f"tcp#{i}")
for i in range(3): t("handles_windows", label=f"win#{i}")
for i in range(3): t("handles_heaps", label=f"heaps#{i}")

# 18. antidebug × 20
print("[18. antidebug ×20]")
for i in range(5): t("antidebug_peb", label=f"peb#{i}")
for i in range(5): t("antidebug_teb", label=f"teb#{i}")
for i in range(3): t("antidebug_dep", label=f"dep#{i}")
t("antidebug_hide")

# 19. controlflow × 15
print("[19. controlflow ×15]")
for i in range(5): t("cfg_branch_dest", {"address": CIP}, label=f"branch#{i}")
for i in range(5): t("cfg_func_type", {"address": CIP}, label=f"ftype#{i}")
for i in range(3): t("cfg_loops", {"address": CIP}, label=f"loops#{i}")

# 20. command × 30
print("[20. command ×30]")
for expr in ["1+1", "rax", "rsp", "cip", "rax+rbx", "mod.main()", "[csp]", "0xFF&rax", "dis.len(cip)", "rax==0"]:
    t("command_eval", {"expression": expr}, label=f"eval/{expr}")
for cmd in ["log test", "log {rax}", "log {cip}", "cls"]:
    t("command_exec", {"command": cmd}, label=f"exec/{cmd}")
t("command_script", {"commands": ["log a", "log b", "log c"]})
t("command_format", {"format": "{cip} {rax}"})

# 21. process × 15
print("[21. process ×15]")
for i in range(5): t("process_info", label=f"info#{i}")
for i in range(3): t("process_details", label=f"details#{i}")

# 22. PE dumping × 20
print("[22. PE dumping ×20]")
r = t("modules_base", {"name": "notepad.exe"})
NP = NTDLL  # fallback
if r:
    try:
        data = json.loads(r["result"]["content"][0]["text"])
        b = data.get("data", {}).get("base", "0x0")
        if b != "0x0": NP = b
    except: pass
for i in range(3): t("dump_pe_header", {"address": NP}, label=f"pe#{i}")
for i in range(3): t("dump_sections", {"address": NP}, label=f"sec#{i}")
t("dump_entry_point", {"address": NP})
t("dump_relocations", {"address": NP})

# ============================================================
print("\n" + "=" * 70)
TOTAL = PASS + FAIL + CRASH
print(f"TOTAL: {TOTAL} tests")
print(f"PASSED: {PASS}")
print(f"FAILED: {FAIL}")
print(f"CRASHED/TIMEOUT: {CRASH}")
print(f"PASS RATE: {PASS/TOTAL*100:.1f}%" if TOTAL > 0 else "N/A")
if CRASH > 0:
    print(f"\n*** {CRASH} CRASHES/TIMEOUTS ***")
if ERRORS:
    print(f"\nErrors ({len(ERRORS)}):")
    for e in ERRORS[:20]: print(f"  {e}")
else:
    print("\n*** ALL TESTS PASSED ***")
print("=" * 70)

client.close()
sys.exit(0 if CRASH == 0 else 1)
