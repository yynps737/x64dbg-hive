// tools.rs - MCP tool definitions for x64dbg-hive
// Each tool maps to one or more plugin HTTP endpoints.
use std::sync::Arc;
use rmcp::{ServerHandler, model::{ServerCapabilities, ServerInfo, Implementation}, tool};
use crate::client::PluginClient;

#[derive(Clone)]
pub struct X64dbgMcpServer {
    pub client: Arc<PluginClient>,
}

// Helper: GET route
async fn g(c: &PluginClient, path: &str, params: serde_json::Value) -> String {
    c.route("GET", path, params).await.unwrap_or_else(|e| format!("{{\"error\": \"{}\"}}", e))
}

// Helper: POST route
async fn p(c: &PluginClient, path: &str, params: serde_json::Value) -> String {
    c.route("POST", path, params).await.unwrap_or_else(|e| format!("{{\"error\": \"{}\"}}", e))
}

#[tool(tool_box)]
impl X64dbgMcpServer {
    // =========================================================================
    // Debug Control
    // =========================================================================

    #[tool(description = "Get debugger state: debugging, running, CIP, module")]
    async fn debug_state(&self) -> String { g(&self.client, "/api/debug/state", serde_json::json!({})).await }

    #[tool(description = "Resume execution")]
    async fn debug_run(&self) -> String { p(&self.client, "/api/debug/run", serde_json::json!({})).await }

    #[tool(description = "Pause execution")]
    async fn debug_pause(&self) -> String { p(&self.client, "/api/debug/pause", serde_json::json!({})).await }

    #[tool(description = "Step into (execute one instruction, follow calls)")]
    async fn debug_step_into(&self) -> String { p(&self.client, "/api/debug/step_into", serde_json::json!({})).await }

    #[tool(description = "Step over (execute one instruction, skip calls)")]
    async fn debug_step_over(&self) -> String { p(&self.client, "/api/debug/step_over", serde_json::json!({})).await }

    #[tool(description = "Step out (run until return from current function)")]
    async fn debug_step_out(&self) -> String { p(&self.client, "/api/debug/step_out", serde_json::json!({})).await }

    #[tool(description = "Stop debugging")]
    async fn debug_stop(&self) -> String { p(&self.client, "/api/debug/stop", serde_json::json!({})).await }

    #[tool(description = "Restart debugging")]
    async fn debug_restart(&self) -> String { p(&self.client, "/api/debug/restart", serde_json::json!({})).await }

    #[tool(description = "Run to specific address")]
    async fn debug_run_to(&self, #[tool(param)] address: String) -> String {
        p(&self.client, "/api/debug/run_to", serde_json::json!({"address": address})).await
    }

    #[tool(description = "Force pause (wait until actually paused)")]
    async fn debug_force_pause(&self) -> String { p(&self.client, "/api/debug/force_pause", serde_json::json!({})).await }

    // =========================================================================
    // Registers
    // =========================================================================

    #[tool(description = "Read all general-purpose registers and flags")]
    async fn registers_all(&self) -> String { g(&self.client, "/api/registers/all", serde_json::json!({})).await }

    #[tool(description = "Read a specific register by name (rax, rbx, rip, rflags, etc)")]
    async fn registers_get(&self, #[tool(param)] name: String) -> String {
        g(&self.client, "/api/registers/get", serde_json::json!({"name": name})).await
    }

    #[tool(description = "Set a register value")]
    async fn registers_set(&self, #[tool(param)] name: String, #[tool(param)] value: String) -> String {
        p(&self.client, "/api/registers/set", serde_json::json!({"name": name, "value": value})).await
    }

    #[tool(description = "Read CPU flags (ZF, CF, SF, OF, etc)")]
    async fn registers_flags(&self) -> String { g(&self.client, "/api/registers/flags", serde_json::json!({})).await }

    #[tool(description = "Read XMM/AVX registers")]
    async fn registers_avx512(&self) -> String { g(&self.client, "/api/registers/avx512", serde_json::json!({})).await }

    // =========================================================================
    // Memory
    // =========================================================================

    #[tool(description = "Read memory bytes at address (returns hex)")]
    async fn memory_read(&self, #[tool(param)] address: String, #[tool(param)] size: Option<String>) -> String {
        g(&self.client, "/api/memory/read", serde_json::json!({"address": address, "size": size.unwrap_or("256".into())})).await
    }

    #[tool(description = "Write hex bytes to memory")]
    async fn memory_write(&self, #[tool(param)] address: String, #[tool(param)] hex: String) -> String {
        p(&self.client, "/api/memory/write", serde_json::json!({"address": address, "hex": hex})).await
    }

    #[tool(description = "Check if memory address is valid/readable")]
    async fn memory_is_valid(&self, #[tool(param)] address: String) -> String {
        g(&self.client, "/api/memory/is_valid", serde_json::json!({"address": address})).await
    }

    #[tool(description = "Get full memory map of the debugged process")]
    async fn memory_map(&self) -> String { g(&self.client, "/api/memory/map", serde_json::json!({})).await }

    #[tool(description = "Allocate memory in the debugged process")]
    async fn memory_allocate(&self, #[tool(param)] size: i64) -> String {
        p(&self.client, "/api/memory/allocate", serde_json::json!({"size": size})).await
    }

    #[tool(description = "Free allocated memory")]
    async fn memory_free(&self, #[tool(param)] address: String) -> String {
        p(&self.client, "/api/memory/free", serde_json::json!({"address": address})).await
    }

    #[tool(description = "Change memory page protection")]
    async fn memory_protect(&self, #[tool(param)] address: String, #[tool(param)] rights: String) -> String {
        p(&self.client, "/api/memory/protect", serde_json::json!({"address": address, "rights": rights})).await
    }

    #[tool(description = "Check if address is in code section")]
    async fn memory_is_code(&self, #[tool(param)] address: String) -> String {
        g(&self.client, "/api/memory/is_code", serde_json::json!({"address": address})).await
    }

    // =========================================================================
    // Disassembly
    // =========================================================================

    #[tool(description = "Disassemble instructions at address. Returns instruction text, size, branch/call info.")]
    async fn disasm_at(&self, #[tool(param)] address: String, #[tool(param)] count: Option<i64>) -> String {
        let c = count.unwrap_or(20);
        g(&self.client, "/api/disasm/at", serde_json::json!({"address": address, "count": c.to_string()})).await
    }

    #[tool(description = "Get single instruction info at address")]
    async fn disasm_basic(&self, #[tool(param)] address: String) -> String {
        g(&self.client, "/api/disasm/basic", serde_json::json!({"address": address})).await
    }

    #[tool(description = "Disassemble entire function containing address")]
    async fn disasm_function(&self, #[tool(param)] address: String) -> String {
        g(&self.client, "/api/disasm/function", serde_json::json!({"address": address})).await
    }

    #[tool(description = "Assemble instruction at address")]
    async fn disasm_assemble(&self, #[tool(param)] address: String, #[tool(param)] instruction: String) -> String {
        p(&self.client, "/api/disasm/assemble", serde_json::json!({"address": address, "instruction": instruction})).await
    }

    // =========================================================================
    // Breakpoints
    // =========================================================================

    #[tool(description = "List all breakpoints")]
    async fn breakpoints_list(&self) -> String { g(&self.client, "/api/breakpoints/list", serde_json::json!({})).await }

    #[tool(description = "Set software breakpoint at address")]
    async fn breakpoints_set(&self, #[tool(param)] address: String) -> String {
        p(&self.client, "/api/breakpoints/set", serde_json::json!({"address": address})).await
    }

    #[tool(description = "Delete breakpoint at address")]
    async fn breakpoints_delete(&self, #[tool(param)] address: String, #[tool(param)] r#type: Option<String>) -> String {
        let mut j = serde_json::json!({"address": address});
        if let Some(t) = r#type { j["type"] = t.into(); }
        p(&self.client, "/api/breakpoints/delete", j).await
    }

    #[tool(description = "Enable breakpoint")]
    async fn breakpoints_enable(&self, #[tool(param)] address: String) -> String {
        p(&self.client, "/api/breakpoints/enable", serde_json::json!({"address": address})).await
    }

    #[tool(description = "Disable breakpoint")]
    async fn breakpoints_disable(&self, #[tool(param)] address: String) -> String {
        p(&self.client, "/api/breakpoints/disable", serde_json::json!({"address": address})).await
    }

    #[tool(description = "Set hardware breakpoint (type: r/w/x)")]
    async fn breakpoints_set_hardware(&self, #[tool(param)] address: String, #[tool(param)] hw_type: Option<String>) -> String {
        p(&self.client, "/api/breakpoints/set_hardware", serde_json::json!({"address": address, "hw_type": hw_type.unwrap_or("x".into())})).await
    }

    #[tool(description = "Set memory breakpoint")]
    async fn breakpoints_set_memory(&self, #[tool(param)] address: String) -> String {
        p(&self.client, "/api/breakpoints/set_memory", serde_json::json!({"address": address})).await
    }

    #[tool(description = "Set breakpoint condition")]
    async fn breakpoints_set_condition(&self, #[tool(param)] address: String, #[tool(param)] condition: String) -> String {
        p(&self.client, "/api/breakpoints/set_condition", serde_json::json!({"address": address, "condition": condition})).await
    }

    #[tool(description = "Configure breakpoint (enable, condition, log, command)")]
    async fn breakpoints_configure(&self, #[tool(param)] address: String, #[tool(param)] enabled: Option<bool>, #[tool(param)] condition: Option<String>, #[tool(param)] log: Option<String>) -> String {
        let mut j = serde_json::json!({"address": address});
        if let Some(e) = enabled { j["enabled"] = e.into(); }
        if let Some(c) = condition { j["condition"] = c.into(); }
        if let Some(l) = log { j["log"] = l.into(); }
        p(&self.client, "/api/breakpoints/configure", j).await
    }

    // =========================================================================
    // Threads
    // =========================================================================

    #[tool(description = "List all threads with CIP, name, suspend count")]
    async fn threads_list(&self) -> String { g(&self.client, "/api/threads/list", serde_json::json!({})).await }

    #[tool(description = "Get current thread info")]
    async fn threads_current(&self) -> String { g(&self.client, "/api/threads/current", serde_json::json!({})).await }

    #[tool(description = "Switch to thread by TID")]
    async fn threads_switch(&self, #[tool(param)] tid: i64) -> String {
        p(&self.client, "/api/threads/switch", serde_json::json!({"tid": tid})).await
    }

    #[tool(description = "Suspend a thread")]
    async fn threads_suspend(&self, #[tool(param)] tid: i64) -> String {
        p(&self.client, "/api/threads/suspend", serde_json::json!({"tid": tid})).await
    }

    #[tool(description = "Resume a thread")]
    async fn threads_resume(&self, #[tool(param)] tid: i64) -> String {
        p(&self.client, "/api/threads/resume", serde_json::json!({"tid": tid})).await
    }

    // =========================================================================
    // Modules
    // =========================================================================

    #[tool(description = "List all loaded modules/DLLs")]
    async fn modules_list(&self) -> String { g(&self.client, "/api/modules/list", serde_json::json!({})).await }

    #[tool(description = "Get module info at address")]
    async fn modules_get(&self, #[tool(param)] address: String) -> String {
        g(&self.client, "/api/modules/get", serde_json::json!({"address": address})).await
    }

    #[tool(description = "Get module base address by name")]
    async fn modules_base(&self, #[tool(param)] name: String) -> String {
        g(&self.client, "/api/modules/base", serde_json::json!({"name": name})).await
    }

    // =========================================================================
    // Stack
    // =========================================================================

    #[tool(description = "Get call stack / backtrace")]
    async fn stack_trace(&self) -> String { g(&self.client, "/api/stack/trace", serde_json::json!({})).await }

    #[tool(description = "Read stack values (RSP region)")]
    async fn stack_read(&self, #[tool(param)] count: Option<i64>) -> String {
        g(&self.client, "/api/stack/read", serde_json::json!({"count": count.unwrap_or(16).to_string()})).await
    }

    #[tool(description = "Get RSP, RBP, return address")]
    async fn stack_pointers(&self) -> String { g(&self.client, "/api/stack/pointers", serde_json::json!({})).await }

    #[tool(description = "Get SEH exception handler chain")]
    async fn stack_seh_chain(&self) -> String { g(&self.client, "/api/stack/seh_chain", serde_json::json!({})).await }

    // =========================================================================
    // Symbols & Labels
    // =========================================================================

    #[tool(description = "Get symbol name at address")]
    async fn symbols_at(&self, #[tool(param)] address: String) -> String {
        g(&self.client, "/api/symbols/at", serde_json::json!({"address": address})).await
    }

    #[tool(description = "Resolve symbol name to address")]
    async fn symbols_resolve(&self, #[tool(param)] name: String) -> String {
        g(&self.client, "/api/symbols/resolve", serde_json::json!({"name": name})).await
    }

    #[tool(description = "Set label at address")]
    async fn labels_set(&self, #[tool(param)] address: String, #[tool(param)] text: String) -> String {
        p(&self.client, "/api/labels/set", serde_json::json!({"address": address, "text": text})).await
    }

    #[tool(description = "Set comment at address")]
    async fn comments_set(&self, #[tool(param)] address: String, #[tool(param)] text: String) -> String {
        p(&self.client, "/api/comments/set", serde_json::json!({"address": address, "text": text})).await
    }

    #[tool(description = "Set/clear bookmark at address")]
    async fn bookmarks_set(&self, #[tool(param)] address: String, #[tool(param)] enabled: Option<bool>) -> String {
        p(&self.client, "/api/bookmarks/set", serde_json::json!({"address": address, "enabled": enabled.unwrap_or(true)})).await
    }

    // =========================================================================
    // Search
    // =========================================================================

    #[tool(description = "Search for byte pattern (e.g. '48 89 5C ?? 08')")]
    async fn search_pattern(&self, #[tool(param)] pattern: String, #[tool(param)] limit: Option<i64>) -> String {
        p(&self.client, "/api/search/pattern", serde_json::json!({"pattern": pattern, "limit": limit.unwrap_or(10)})).await
    }

    #[tool(description = "Get string at address")]
    async fn search_string_at(&self, #[tool(param)] address: String) -> String {
        g(&self.client, "/api/search/string_at", serde_json::json!({"address": address})).await
    }

    // =========================================================================
    // Analysis
    // =========================================================================

    #[tool(description = "Get function boundaries at address")]
    async fn analysis_function(&self, #[tool(param)] address: String) -> String {
        g(&self.client, "/api/analysis/function", serde_json::json!({"address": address})).await
    }

    #[tool(description = "Get cross-references to address (who calls this?)")]
    async fn analysis_xrefs_to(&self, #[tool(param)] address: String) -> String {
        g(&self.client, "/api/analysis/xrefs_to", serde_json::json!({"address": address})).await
    }

    #[tool(description = "Get basic block analysis for function")]
    async fn analysis_basic_blocks(&self, #[tool(param)] address: String) -> String {
        g(&self.client, "/api/analysis/basic_blocks", serde_json::json!({"address": address})).await
    }

    #[tool(description = "Get brief description of x86 mnemonic")]
    async fn analysis_mnemonic_brief(&self, #[tool(param)] mnemonic: String) -> String {
        g(&self.client, "/api/analysis/mnemonic_brief", serde_json::json!({"mnemonic": mnemonic})).await
    }

    #[tool(description = "List known constants")]
    async fn analysis_constants(&self) -> String { g(&self.client, "/api/analysis/constants", serde_json::json!({})).await }

    #[tool(description = "List known error codes")]
    async fn analysis_error_codes(&self) -> String { g(&self.client, "/api/analysis/error_codes", serde_json::json!({})).await }

    // =========================================================================
    // Patches
    // =========================================================================

    #[tool(description = "List all current byte patches")]
    async fn patches_list(&self) -> String { g(&self.client, "/api/patches/list", serde_json::json!({})).await }

    #[tool(description = "Apply byte patch at address")]
    async fn patches_apply(&self, #[tool(param)] address: String, #[tool(param)] hex: String) -> String {
        p(&self.client, "/api/patches/apply", serde_json::json!({"address": address, "hex": hex})).await
    }

    #[tool(description = "Restore original bytes at address")]
    async fn patches_restore(&self, #[tool(param)] address: String) -> String {
        p(&self.client, "/api/patches/restore", serde_json::json!({"address": address})).await
    }

    // =========================================================================
    // Tracing
    // =========================================================================

    #[tool(description = "Trace into (conditional trace, follows calls)")]
    async fn trace_into(&self, #[tool(param)] condition: Option<String>) -> String {
        p(&self.client, "/api/trace/into", serde_json::json!({"condition": condition.unwrap_or("0".into())})).await
    }

    #[tool(description = "Trace over (conditional trace, skips calls)")]
    async fn trace_over(&self, #[tool(param)] condition: Option<String>) -> String {
        p(&self.client, "/api/trace/over", serde_json::json!({"condition": condition.unwrap_or("0".into())})).await
    }

    #[tool(description = "Stop tracing")]
    async fn trace_stop(&self) -> String { p(&self.client, "/api/trace/stop", serde_json::json!({})).await }

    #[tool(description = "Get trace record hit count at address")]
    async fn trace_hitcount(&self, #[tool(param)] address: String) -> String {
        g(&self.client, "/api/trace/hitcount", serde_json::json!({"address": address})).await
    }

    // =========================================================================
    // Exceptions
    // =========================================================================

    #[tool(description = "List known exception codes")]
    async fn exceptions_list_codes(&self) -> String { g(&self.client, "/api/exceptions/list_codes", serde_json::json!({})).await }

    #[tool(description = "Set exception breakpoint by code")]
    async fn exceptions_set_bp(&self, #[tool(param)] code: i64) -> String {
        p(&self.client, "/api/exceptions/set_bp", serde_json::json!({"code": code})).await
    }

    // =========================================================================
    // Handles
    // =========================================================================

    #[tool(description = "List process handles")]
    async fn handles_list(&self) -> String { g(&self.client, "/api/handles/list", serde_json::json!({})).await }

    #[tool(description = "List TCP connections")]
    async fn handles_tcp(&self) -> String { g(&self.client, "/api/handles/tcp", serde_json::json!({})).await }

    #[tool(description = "List process windows")]
    async fn handles_windows(&self) -> String { g(&self.client, "/api/handles/windows", serde_json::json!({})).await }

    #[tool(description = "List process heaps")]
    async fn handles_heaps(&self) -> String { g(&self.client, "/api/handles/heaps", serde_json::json!({})).await }

    // =========================================================================
    // Anti-debug
    // =========================================================================

    #[tool(description = "Read PEB anti-debug fields (BeingDebugged, NtGlobalFlag, HeapFlags)")]
    async fn antidebug_peb(&self) -> String { g(&self.client, "/api/antidebug/peb", serde_json::json!({})).await }

    #[tool(description = "Read TEB address")]
    async fn antidebug_teb(&self) -> String { g(&self.client, "/api/antidebug/teb", serde_json::json!({})).await }

    #[tool(description = "Hide debugger from PEB-based detection")]
    async fn antidebug_hide(&self) -> String { p(&self.client, "/api/antidebug/hide_debugger", serde_json::json!({})).await }

    #[tool(description = "Check DEP status")]
    async fn antidebug_dep(&self) -> String { g(&self.client, "/api/antidebug/dep", serde_json::json!({})).await }

    // =========================================================================
    // Control Flow
    // =========================================================================

    #[tool(description = "Get branch destination and whether jump will be taken")]
    async fn cfg_branch_dest(&self, #[tool(param)] address: String) -> String {
        g(&self.client, "/api/cfg/branch_dest", serde_json::json!({"address": address})).await
    }

    #[tool(description = "Get function type at address (begin/middle/end/single)")]
    async fn cfg_func_type(&self, #[tool(param)] address: String) -> String {
        g(&self.client, "/api/cfg/func_type", serde_json::json!({"address": address})).await
    }

    #[tool(description = "Get loop info at address")]
    async fn cfg_loops(&self, #[tool(param)] address: String) -> String {
        g(&self.client, "/api/cfg/loops", serde_json::json!({"address": address})).await
    }

    // =========================================================================
    // Command Execution
    // =========================================================================

    #[tool(description = "Execute x64dbg command (e.g. 'bp 0x401000', 'run', 'StepInto')")]
    async fn command_exec(&self, #[tool(param)] command: String) -> String {
        p(&self.client, "/api/command/exec", serde_json::json!({"command": command})).await
    }

    #[tool(description = "Evaluate x64dbg expression (e.g. 'rax+rbx', 'mod.main()', '[rsp]')")]
    async fn command_eval(&self, #[tool(param)] expression: String) -> String {
        p(&self.client, "/api/command/eval", serde_json::json!({"expression": expression})).await
    }

    #[tool(description = "Execute batch of x64dbg commands")]
    async fn command_script(&self, #[tool(param)] commands: Vec<String>) -> String {
        p(&self.client, "/api/command/script", serde_json::json!({"commands": commands})).await
    }

    #[tool(description = "Format string with x64dbg expressions (e.g. '{cip} {rax}')")]
    async fn command_format(&self, #[tool(param)] format: String) -> String {
        p(&self.client, "/api/command/format", serde_json::json!({"format": format})).await
    }

    // =========================================================================
    // Process
    // =========================================================================

    #[tool(description = "Get process info (PID, module, entry, PEB, cmdline)")]
    async fn process_info(&self) -> String { g(&self.client, "/api/process/info", serde_json::json!({})).await }

    #[tool(description = "Get detailed process info")]
    async fn process_details(&self) -> String { g(&self.client, "/api/process/details", serde_json::json!({})).await }

    // =========================================================================
    // PE Dumping
    // =========================================================================

    #[tool(description = "Parse PE header from memory at module base")]
    async fn dump_pe_header(&self, #[tool(param)] address: String) -> String {
        g(&self.client, "/api/dump/pe_header", serde_json::json!({"address": address})).await
    }

    #[tool(description = "List PE sections from memory")]
    async fn dump_sections(&self, #[tool(param)] address: String) -> String {
        g(&self.client, "/api/dump/sections", serde_json::json!({"address": address})).await
    }

    #[tool(description = "Get PE entry point")]
    async fn dump_entry_point(&self, #[tool(param)] address: String) -> String {
        g(&self.client, "/api/dump/entry_point", serde_json::json!({"address": address})).await
    }

    #[tool(description = "Get PE relocations")]
    async fn dump_relocations(&self, #[tool(param)] address: String) -> String {
        g(&self.client, "/api/dump/relocations", serde_json::json!({"address": address})).await
    }

    // =========================================================================
    // Health
    // =========================================================================

    #[tool(description = "Check plugin connection and debugger status")]
    async fn health(&self) -> String { g(&self.client, "/api/health", serde_json::json!({})).await }
}

#[tool(tool_box)]
impl ServerHandler for X64dbgMcpServer {
    fn get_info(&self) -> ServerInfo {
        ServerInfo {
            server_info: Implementation {
                name: "x64dbg-hive".into(),
                version: env!("CARGO_PKG_VERSION").into(),
            },
            capabilities: ServerCapabilities::builder().enable_tools().build(),
            instructions: Some(
                "x64dbg MCP server. Controls the x64dbg debugger via plugin. \
                 Provides disassembly, breakpoints, memory, registers, stepping, \
                 anti-debug bypass, PE analysis, and more. \
                 Requires x64dbg running with x64dbg-hive plugin loaded."
                    .into(),
            ),
            ..Default::default()
        }
    }
}
