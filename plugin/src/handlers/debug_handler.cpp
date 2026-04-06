// debug_handler.cpp - Debug control: run, pause, step, state, stop
#include "../common.h"
#include "../http/http_server.h"
#include "../bridge/bridge_executor.h"

void register_debug_routes(HttpServer& s)
{
    s.get("/api/debug/state", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        json state = {
            {"debugging", b.is_debugging()},
            {"running", b.is_running()},
        };
        if (b.require_paused()) {
            state["cip"] = addr_hex(b.eval("cip"));
            state["csp"] = addr_hex(b.eval("csp"));
            char mod[256] = {};
            if (b.get_module(b.eval("cip"), mod)) state["module"] = mod;
        }
        return HttpResponse::ok(state);
    });

    s.post("/api/debug/run", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.is_debugging()) return HttpResponse::error("Not debugging");
        b.exec_cmd("run");
        return HttpResponse::ok({{"action", "run"}});
    });

    s.post("/api/debug/pause", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.is_debugging()) return HttpResponse::error("Not debugging");
        b.exec_cmd("pause");
        return HttpResponse::ok({{"action", "pause"}});
    });

    s.post("/api/debug/step_into", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.require_paused()) return HttpResponse::error("Must be paused");
        b.exec_cmd("StepInto");
        for (int i = 0; i < 100 && b.is_running(); i++) Sleep(10);
        return HttpResponse::ok({{"action", "step_into"}, {"cip", addr_hex(b.eval("cip"))}});
    });

    s.post("/api/debug/step_over", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.require_paused()) return HttpResponse::error("Must be paused");
        b.exec_cmd("StepOver");
        for (int i = 0; i < 100 && b.is_running(); i++) Sleep(10);
        return HttpResponse::ok({{"action", "step_over"}, {"cip", addr_hex(b.eval("cip"))}});
    });

    s.post("/api/debug/step_out", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.require_paused()) return HttpResponse::error("Must be paused");
        b.exec_cmd("StepOut");
        for (int i = 0; i < 500 && b.is_running(); i++) Sleep(10);
        return HttpResponse::ok({{"action", "step_out"}, {"cip", addr_hex(b.eval("cip"))}});
    });

    s.post("/api/debug/stop", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.is_debugging()) return HttpResponse::error("Not debugging");
        b.exec_cmd("stop");
        return HttpResponse::ok({{"action", "stop"}});
    });

    s.post("/api/debug/restart", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        b.exec_cmd("restartdebug");
        return HttpResponse::ok({{"action", "restart"}});
    });

    s.post("/api/debug/run_to", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.is_debugging()) return HttpResponse::error("Not debugging");
        auto body = json::parse(req.body);
        duint addr = parse_addr(body.at("address").get<std::string>());
        std::string cmd = "bp " + addr_hex(addr) + ", ss";
        b.exec_cmd(cmd);
        b.exec_cmd("run");
        return HttpResponse::ok({{"action", "run_to"}, {"address", addr_hex(addr)}});
    });

    s.post("/api/debug/force_pause", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.is_debugging()) return HttpResponse::error("Not debugging");
        b.exec_cmd("pause");
        for (int i = 0; i < 200 && b.is_running(); i++) Sleep(10);
        return HttpResponse::ok({{"action", "force_pause"}, {"paused", !b.is_running()}});
    });
}
