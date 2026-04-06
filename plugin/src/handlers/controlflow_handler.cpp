// controlflow_handler.cpp - Control flow analysis, function definition
#include "../common.h"
#include "../http/http_server.h"
#include "../bridge/bridge_executor.h"

void register_controlflow_routes(HttpServer& s)
{
    s.get("/api/cfg/branch_dest", [](const HttpRequest& req) -> HttpResponse {
        duint addr = parse_addr(req.params.at("address"));
        duint dest = DbgGetBranchDestination(addr);
        bool will_execute = DbgIsJumpGoingToExecute(addr);
        return HttpResponse::ok({
            {"address", addr_hex(addr)}, {"destination", addr_hex(dest)},
            {"will_execute", will_execute},
        });
    });

    s.post("/api/cfg/add_function", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        duint start = parse_addr(body.at("start"));
        duint end = body.contains("end") ? parse_addr(body["end"]) : 0;
        bool ok = DbgFunctionAdd(start, end);
        return ok ? HttpResponse::ok({{"start", addr_hex(start)}})
                  : HttpResponse::error("Failed to add function");
    });

    s.post("/api/cfg/delete_function", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        duint addr = parse_addr(body.at("address"));
        bool ok = DbgFunctionDel(addr);
        return ok ? HttpResponse::ok({{"deleted", addr_hex(addr)}})
                  : HttpResponse::error("Failed to delete function");
    });

    s.get("/api/cfg/func_type", [](const HttpRequest& req) -> HttpResponse {
        duint addr = parse_addr(req.params.at("address"));
        FUNCTYPE type = DbgGetFunctionTypeAt(addr);
        const char* name = "unknown";
        switch(type) {
            case FUNC_NONE: name = "none"; break;
            case FUNC_BEGIN: name = "begin"; break;
            case FUNC_MIDDLE: name = "middle"; break;
            case FUNC_END: name = "end"; break;
            case FUNC_SINGLE: name = "single"; break;
        }
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"type", name}});
    });

    s.get("/api/cfg/loops", [](const HttpRequest& req) -> HttpResponse {
        duint addr = parse_addr(req.params.at("address"));
        json loops = json::array();
        for (int depth = 0; depth < 10; depth++) {
            duint start = 0, end = 0;
            if (DbgLoopGet(depth, addr, &start, &end))
                loops.push_back({{"depth", depth}, {"start", addr_hex(start)}, {"end", addr_hex(end)}});
            else break;
        }
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"loops", loops}});
    });

    s.get("/api/cfg/function", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        duint addr = parse_addr(req.params.at("address"));
        BridgeCFGraphList graph{};
        if (!DbgAnalyzeFunction(addr, &graph))
            return HttpResponse::error("Analysis failed");
        json result = {{"entry", addr_hex(graph.entryPoint)}};
        if (graph.userdata) BridgeFree(graph.userdata);
        return HttpResponse::ok(result);
    });

    s.get("/api/cfg/is_jump_taken", [](const HttpRequest& req) -> HttpResponse {
        duint addr = parse_addr(req.params.at("address"));
        bool taken = DbgIsJumpGoingToExecute(addr);
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"taken", taken}});
    });
}
