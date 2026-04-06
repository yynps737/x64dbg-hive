// plugin_main.cpp - x64dbg-hive plugin entry point
//
// Registers HTTP server on localhost:27043 with all handler routes.
// The Rust MCP server connects to this HTTP endpoint.

#include "common.h"
#include "http/http_server.h"
#include "bridge/bridge_executor.h"

// Handler registration declarations
void register_debug_routes(HttpServer& s);
void register_register_routes(HttpServer& s);
void register_memory_routes(HttpServer& s);
void register_disasm_routes(HttpServer& s);
void register_breakpoint_routes(HttpServer& s);
void register_thread_routes(HttpServer& s);
void register_module_routes(HttpServer& s);
void register_stack_routes(HttpServer& s);
void register_symbol_routes(HttpServer& s);
void register_search_routes(HttpServer& s);
void register_analysis_routes(HttpServer& s);
void register_patch_routes(HttpServer& s);
void register_tracing_routes(HttpServer& s);
void register_exception_routes(HttpServer& s);
void register_handle_routes(HttpServer& s);
void register_antidebug_routes(HttpServer& s);
void register_controlflow_routes(HttpServer& s);
void register_command_routes(HttpServer& s);
void register_process_routes(HttpServer& s);
void register_dumping_routes(HttpServer& s);

static int g_pluginHandle;
static const int PLUGIN_PORT = 27043;

// ============================================================
// x64dbg plugin exports
// ============================================================

extern "C" __declspec(dllexport) bool pluginit(PLUG_INITSTRUCT* initStruct)
{
    initStruct->sdkVersion = PLUG_SDKVERSION;
    initStruct->pluginVersion = 1;
    strcpy_s(initStruct->pluginName, "x64dbg-hive");
    g_pluginHandle = initStruct->pluginHandle;

    // Health check endpoint
    auto& server = get_server();
    server.get("/api/health", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        return HttpResponse::ok({
            {"plugin", "x64dbg-hive"},
            {"version", "0.1.0"},
            {"debugging", b.is_debugging()},
            {"running", b.is_running()},
            {"pid", b.is_debugging() ? (int)b.get_pid() : 0},
        });
    });

    // Register all handler routes
    register_debug_routes(server);
    register_register_routes(server);
    register_memory_routes(server);
    register_disasm_routes(server);
    register_breakpoint_routes(server);
    register_thread_routes(server);
    register_module_routes(server);
    register_stack_routes(server);
    register_symbol_routes(server);
    register_search_routes(server);
    register_analysis_routes(server);
    register_patch_routes(server);
    register_tracing_routes(server);
    register_exception_routes(server);
    register_handle_routes(server);
    register_antidebug_routes(server);
    register_controlflow_routes(server);
    register_command_routes(server);
    register_process_routes(server);
    register_dumping_routes(server);

    _plugin_logprintf("[x64dbg-hive] %d routes registered\n", server.route_count());
    return true;
}

extern "C" __declspec(dllexport) void plugsetup(PLUG_SETUPSTRUCT* setupStruct)
{
    auto& server = get_server();
    if (server.start("127.0.0.1", PLUGIN_PORT))
    {
        _plugin_logprintf("[x64dbg-hive] HTTP server listening on 127.0.0.1:%d\n", PLUGIN_PORT);
    }
    else
    {
        _plugin_logprintf("[x64dbg-hive] ERROR: Failed to start HTTP server on port %d\n", PLUGIN_PORT);
    }
}

extern "C" __declspec(dllexport) bool plugstop()
{
    get_server().stop();
    _plugin_logprintf("[x64dbg-hive] Stopped\n");
    return true;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved)
{
    return TRUE;
}
