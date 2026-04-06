// bridge_executor.h - Direct wrapper around x64dbg Bridge API
//
// ALL handlers are dispatched to the GUI thread by HttpServer::dispatch()
// via gui_exec. So bridge_executor calls are ALREADY on the main thread.
// No need for gui_exec here — direct calls are safe.

#pragma once

#include "../common.h"

class BridgeExecutor
{
public:
    // State
    bool is_debugging() const { return DbgIsDebugging(); }
    bool is_running() const { return DbgIsRunning(); }
    bool require_paused() const { return is_debugging() && !is_running(); }

    // Command execution
    bool exec_cmd(const std::string& cmd) { return DbgCmdExecDirect(cmd.c_str()); }

    // Expression evaluation
    duint eval(const std::string& expr) { return DbgValFromString(expr.c_str()); }
    bool is_valid_expr(const std::string& expr) { return DbgIsValidExpression(expr.c_str()); }

    // Memory
    bool mem_read(duint va, void* buf, duint size) { return DbgMemRead(va, buf, size); }
    bool mem_write(duint va, const void* buf, duint size) { return DbgMemWrite(va, buf, size); }
    bool mem_is_valid(duint va) { return DbgMemIsValidReadPtr(va); }

    // Disassembly — use expression engine instead (dis.len/dis.text)
    // DbgDisasmAt/DbgDisasmFastAt crash due to ABI mismatch

    // Registers
    bool get_reg_dump(REGDUMP* dump) { return DbgGetRegDumpEx((REGDUMP_AVX512*)dump, sizeof(REGDUMP)); }

    // Labels & Comments — via StringFormatInline (safe from any thread)
    std::string get_label_str(duint addr)
    {
        auto f = DbgFunctions();
        if (!f || !f->StringFormatInline) return "";
        char result[512] = {};
        std::string fmt = "{label:" + addr_hex(addr) + "}";
        f->StringFormatInline(fmt.c_str(), sizeof(result), result);
        return result;
    }
    bool get_label(duint addr, char* buf)
    {
        auto s = get_label_str(addr);
        strncpy(buf, s.c_str(), 255);
        return !s.empty();
    }
    bool set_label(duint addr, const char* text)
    {
        return exec_cmd("lbl " + addr_hex(addr) + ", " + text);
    }
    std::string get_comment_str(duint addr)
    {
        auto f = DbgFunctions();
        if (!f || !f->StringFormatInline) return "";
        char result[512] = {};
        std::string fmt = "{comment:" + addr_hex(addr) + "}";
        f->StringFormatInline(fmt.c_str(), sizeof(result), result);
        return result;
    }
    bool get_comment(duint addr, char* buf)
    {
        auto s = get_comment_str(addr);
        strncpy(buf, s.c_str(), 255);
        return !s.empty();
    }
    bool set_comment(duint addr, const char* text)
    {
        return exec_cmd("cmt " + addr_hex(addr) + ", " + text);
    }

    // Module
    bool get_module(duint addr, char* buf) { return DbgGetModuleAt(addr, buf); }

    // Functions
    bool get_function(duint addr, duint* start, duint* end) { return DbgFunctionGet(addr, start, end); }

    // String
    bool get_string(duint addr, char* buf) { return DbgGetStringAt(addr, buf); }

    // Process info
    DWORD get_pid() { return DbgGetProcessId(); }
    DWORD get_tid() { return DbgGetThreadId(); }
    duint get_peb(DWORD pid) { return DbgGetPebAddress(pid); }
    duint get_teb(DWORD tid) { return DbgGetTebAddress(tid); }

    // Extended functions
    const DBGFUNCTIONS* funcs() { return DbgFunctions(); }

    // Assembly
    bool assemble_at(duint addr, const char* instr) { return DbgAssembleAt(addr, instr); }

    // Branch
    duint get_branch_dest(duint addr) { return DbgGetBranchDestination(addr); }
    bool is_jump_going(duint addr) { return DbgIsJumpGoingToExecute(addr); }

    // Bookmarks
    bool set_bookmark(duint addr, bool set) { return DbgSetBookmarkAt(addr, set); }

    // Symbols
    // get_symbol_info — use StringFormatInline instead of DbgGetSymbolInfoAt
    std::string get_symbol_str(duint addr)
    {
        auto f = DbgFunctions();
        if (!f || !f->StringFormatInline) return "";
        char result[512] = {};
        std::string fmt = "{sym:" + addr_hex(addr) + "}";
        f->StringFormatInline(fmt.c_str(), sizeof(result), result);
        return result;
    }
};

BridgeExecutor& get_bridge();
