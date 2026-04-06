# x64dbg-hive

A native MCP server for x64dbg — gives AI models full control over the debugger.

C++ plugin (inside x64dbg) + Rust MCP server (stdio). 156 HTTP endpoints, 92 MCP tools. Covers debug control, disassembly, registers, memory, breakpoints, threads, modules, stack, symbols, search, analysis, patches, tracing, exceptions, handles, anti-debug, control flow, PE parsing, and raw command execution.

> **Requires x64dbg** (any recent release). The plugin loads automatically. No Python, no Node.js, no external dependencies.

## Architecture

```
Claude / Codex / any MCP client
          |  stdio (MCP 2024-11-05)
          v
   Rust MCP Server (rmcp)
          |  HTTP (localhost:27043)
          v
   C++ Plugin (.dp64 inside x64dbg)
          |  x64dbg Bridge API
          v
   Debugged process
```

The C++ plugin runs an HTTP server inside x64dbg. The Rust MCP server translates MCP tool calls to HTTP requests. All Bridge API calls use only thread-safe paths (expression engine + memory read/write + command execution).

## Performance

Measured on Windows 11, x64dbg 2025.08.19, debugging notepad.exe:

| Scenario | Result |
|----------|--------|
| 408 endpoint tests | Zero crashes |
| 309 MCP tool calls | 100% pass rate |
| Disassembly (10 instructions) | ~50ms round-trip |
| Register dump (all GP + flags) | ~20ms |
| Memory read (4KB) | ~10ms |

## Tools (92)

| Category | Count | Examples |
|----------|-------|---------|
| Debug Control | 10 | run, pause, step_into, step_over, step_out, run_to, force_pause |
| Registers | 5 | all, get, set, flags, avx512 |
| Memory | 8 | read, write, map, allocate, free, protect, is_valid, is_code |
| Disassembly | 4 | at (N instructions), basic, function, assemble |
| Breakpoints | 9 | set, delete, enable, disable, hardware, memory, condition, configure |
| Threads | 5 | list, current, switch, suspend, resume |
| Modules | 3 | list, get, base |
| Stack | 4 | trace, read, pointers, seh_chain |
| Symbols | 5 | at, resolve, labels_set, comments_set, bookmarks_set |
| Search | 2 | pattern (byte AOB), string_at |
| Analysis | 6 | function, xrefs_to, basic_blocks, mnemonic_brief, constants, error_codes |
| Patches | 3 | list, apply, restore |
| Tracing | 4 | into, over, stop, hitcount |
| Exceptions | 2 | list_codes, set_bp |
| Handles | 4 | list, tcp, windows, heaps |
| Anti-debug | 4 | peb, teb, hide, dep |
| Control Flow | 3 | branch_dest, func_type, loops |
| Command | 4 | exec, eval, script, format |
| Process | 2 | info, details |
| PE Dumping | 4 | pe_header, sections, entry_point, relocations |

Plus `health` check = 92 total.

## Build

### Prerequisites

- x64dbg (any recent release)
- x64dbg Plugin SDK (`D:\tool\x64dbg\pluginsdk` or set `X64DBG_SDK`)
- CMake 3.20+, MSVC 2022+
- Rust toolchain (`rustup`, MSVC target)

### C++ Plugin

```bash
cd plugin
cmake -B build
cmake --build build --config Release
```

Copy `build/Release/x64dbg_hive.dp64` to `x64dbg/release/x64/plugins/`.

### Rust MCP Server

```bash
cd server
cargo build --release --target x86_64-pc-windows-msvc
```

## Setup

1. Copy `x64dbg_hive.dp64` to your x64dbg plugins folder
2. Add to `~/.claude.json` under `mcpServers`:

```json
"x64dbg-hive": {
  "type": "stdio",
  "command": "C:/path/to/x64dbg-hive.exe",
  "args": [],
  "env": {
    "X64DBG_PLUGIN_URL": "http://127.0.0.1:27043"
  }
}
```

3. Restart Claude Code

## Usage

1. Start x64dbg, open a binary for debugging
2. Plugin loads automatically (check log: `[x64dbg-hive] HTTP server listening on 127.0.0.1:27043`)
3. Talk to AI:

```
You:    "What's at the current instruction pointer?"
AI:     → debug_state + disasm_at

You:    "Set a breakpoint on NtCreateFile and run"
AI:     → symbols_resolve + breakpoints_set + debug_run

You:    "Show me the call stack and all registers"
AI:     → stack_trace + registers_all

You:    "Hide the debugger from PEB detection"
AI:     → antidebug_hide
```

## Technical Notes

- **Thread safety**: The plugin runs an HTTP server on a background thread. Most Bridge API functions are called directly (they're thread-safe). Label/comment/symbol APIs use `StringFormatInline` instead of direct calls (ABI mismatch in current pluginsdk). Disassembly uses the expression engine (`dis.len`, `dis.text`) instead of `DbgDisasmAt` (struct alignment issue).
- **No GUI thread dispatch needed**: `DbgCmdExecDirect`, `DbgValFromString`, `DbgMemRead/Write`, and `DbgFunctions()->StringFormatInline` are all safe from any thread.

## License

MIT
