// antidebug_handler.cpp - Anti-debug bypass helpers
#include "../common.h"
#include "../http/http_server.h"
#include "../bridge/bridge_executor.h"

void register_antidebug_routes(HttpServer& s)
{
    s.get("/api/antidebug/peb", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.is_debugging()) return HttpResponse::error("Not debugging");
        duint peb = b.get_peb(b.get_pid());
        // Read key PEB fields
        uint8_t being_debugged = 0;
        uint32_t nt_global_flag = 0;
        duint process_heap = 0;
        b.mem_read(peb + 2, &being_debugged, 1);       // PEB.BeingDebugged
        b.mem_read(peb + 0xBC, &nt_global_flag, 4);    // PEB.NtGlobalFlag (x64 offset)
        b.mem_read(peb + 0x30, &process_heap, 8);      // PEB.ProcessHeap (x64)
        uint32_t heap_flags = 0;
        b.mem_read(process_heap + 0x70, &heap_flags, 4); // ProcessHeap.Flags

        return HttpResponse::ok({
            {"peb", addr_hex(peb)},
            {"being_debugged", being_debugged},
            {"nt_global_flag", addr_hex(nt_global_flag)},
            {"process_heap", addr_hex(process_heap)},
            {"heap_flags", addr_hex(heap_flags)},
        });
    });

    s.get("/api/antidebug/teb", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.is_debugging()) return HttpResponse::error("Not debugging");
        duint teb = b.get_teb(b.get_tid());
        return HttpResponse::ok({{"teb", addr_hex(teb)}, {"tid", b.get_tid()}});
    });

    s.post("/api/antidebug/hide_debugger", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.is_debugging()) return HttpResponse::error("Not debugging");
        // Clear PEB.BeingDebugged
        duint peb = b.get_peb(b.get_pid());
        uint8_t zero = 0;
        b.mem_write(peb + 2, &zero, 1);
        // Clear NtGlobalFlag
        uint32_t flag = 0;
        b.mem_write(peb + 0xBC, &flag, 4);
        return HttpResponse::ok({{"hidden", true}, {"peb", addr_hex(peb)}});
    });

    s.get("/api/antidebug/dep", [](const HttpRequest&) -> HttpResponse {
        auto funcs = DbgFunctions();
        bool dep = funcs ? funcs->IsDepEnabled() : false;
        return HttpResponse::ok({{"dep_enabled", dep}});
    });
}
