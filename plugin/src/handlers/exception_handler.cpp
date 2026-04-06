// exception_handler.cpp - Exception breakpoint management
#include "../common.h"
#include "../http/http_server.h"
#include "../bridge/bridge_executor.h"

void register_exception_routes(HttpServer& s)
{
    s.post("/api/exceptions/set_bp", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        unsigned int code = body.at("code").get<unsigned int>();
        char hex[16]; snprintf(hex, sizeof(hex), "%08X", code);
        get_bridge().exec_cmd(std::string("bpexception ") + hex);
        return HttpResponse::ok({{"code", code}});
    });

    s.post("/api/exceptions/delete_bp", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        unsigned int code = body.at("code").get<unsigned int>();
        char hex[16]; snprintf(hex, sizeof(hex), "%08X", code);
        get_bridge().exec_cmd(std::string("bpexceptiondel ") + hex);
        return HttpResponse::ok({{"deleted", code}});
    });

    s.post("/api/exceptions/skip", [](const HttpRequest&) -> HttpResponse {
        get_bridge().exec_cmd("skip");
        return HttpResponse::ok({{"skipped", true}});
    });

    s.get("/api/exceptions/list_bps", [](const HttpRequest&) -> HttpResponse {
        BPMAP bpmap{};
        int count = DbgGetBpList(bp_exception, &bpmap);
        json bps = json::array();
        for (int i = 0; i < count; i++)
            bps.push_back({{"address", addr_hex(bpmap.bp[i].addr)}, {"name", bpmap.bp[i].name}, {"enabled", bpmap.bp[i].enabled}});
        if (bpmap.bp) BridgeFree(bpmap.bp);
        return HttpResponse::ok({{"breakpoints", bps}});
    });

    s.get("/api/exceptions/list_codes", [](const HttpRequest&) -> HttpResponse {
        // Return common exception codes
        return HttpResponse::ok({{"codes", json::array({
            {{"code", 0xC0000005}, {"name", "ACCESS_VIOLATION"}},
            {{"code", 0xC0000094}, {"name", "INT_DIVIDE_BY_ZERO"}},
            {{"code", 0xC00000FD}, {"name", "STACK_OVERFLOW"}},
            {{"code", 0x80000001}, {"name", "GUARD_PAGE_VIOLATION"}},
            {{"code", 0x80000003}, {"name", "BREAKPOINT"}},
            {{"code", 0x80000004}, {"name", "SINGLE_STEP"}},
            {{"code", 0xC000001D}, {"name", "ILLEGAL_INSTRUCTION"}},
            {{"code", 0xC0000096}, {"name", "PRIVILEGED_INSTRUCTION"}},
        })}});
    });
}
