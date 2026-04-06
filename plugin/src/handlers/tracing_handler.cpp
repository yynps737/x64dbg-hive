// tracing_handler.cpp - Trace control
#include "../common.h"
#include "../http/http_server.h"
#include "../bridge/bridge_executor.h"

void register_tracing_routes(HttpServer& s)
{
    s.post("/api/trace/into", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        std::string condition = body.value("condition", std::string("0"));
        get_bridge().exec_cmd("TraceIntoConditional " + condition);
        return HttpResponse::ok({{"action", "trace_into"}, {"condition", condition}});
    });

    s.post("/api/trace/over", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        std::string condition = body.value("condition", std::string("0"));
        get_bridge().exec_cmd("TraceOverConditional " + condition);
        return HttpResponse::ok({{"action", "trace_over"}, {"condition", condition}});
    });

    s.post("/api/trace/run_to_user", [](const HttpRequest&) -> HttpResponse {
        get_bridge().exec_cmd("RunToUserCode");
        return HttpResponse::ok({{"action", "run_to_user_code"}});
    });

    s.post("/api/trace/stop", [](const HttpRequest&) -> HttpResponse {
        get_bridge().exec_cmd("stoptrace");
        return HttpResponse::ok({{"action", "stop_trace"}});
    });

    s.post("/api/trace/animate", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        std::string cmd = body.value("command", std::string("StepInto"));
        auto funcs = DbgFunctions();
        if (funcs) funcs->AnimateCommand(cmd.c_str());
        return HttpResponse::ok({{"animate", cmd}});
    });

    s.get("/api/trace/hitcount", [](const HttpRequest& req) -> HttpResponse {
        auto funcs = DbgFunctions();
        duint addr = parse_addr(req.params.at("address"));
        unsigned int count = funcs->GetTraceRecordHitCount(addr);
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"hitcount", count}});
    });

    s.post("/api/trace/run", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        b.exec_cmd("RunToUserCode");
        return HttpResponse::ok({{"action", "run_to_user"}});
    });

    s.post("/api/trace/conditional_run", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        std::string condition = body.value("condition", std::string("0"));
        std::string type = body.value("type", std::string("into"));
        auto& b = get_bridge();
        if (type == "over")
            b.exec_cmd("TraceOverConditional " + condition);
        else
            b.exec_cmd("TraceIntoConditional " + condition);
        return HttpResponse::ok({{"type", type}, {"condition", condition}});
    });

    s.post("/api/trace/log", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        auto& b = get_bridge();
        if (body.contains("file"))
            b.exec_cmd("TraceSetLogFile " + body["file"].get<std::string>());
        if (body.contains("text"))
            b.exec_cmd("TraceSetLog \"" + body["text"].get<std::string>() + "\"");
        return HttpResponse::ok({{"configured", true}});
    });

    s.get("/api/trace/record/hitcount", [](const HttpRequest& req) -> HttpResponse {
        auto funcs = DbgFunctions();
        duint addr = parse_addr(req.params.at("address"));
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"hitcount", funcs->GetTraceRecordHitCount(addr)}});
    });

    s.get("/api/trace/record/type", [](const HttpRequest& req) -> HttpResponse {
        auto funcs = DbgFunctions();
        duint addr = parse_addr(req.params.at("address"));
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"type", (int)funcs->GetTraceRecordType(addr)}});
    });

    s.post("/api/trace/record/set_type", [](const HttpRequest& req) -> HttpResponse {
        auto funcs = DbgFunctions();
        auto body = json::parse(req.body);
        duint addr = parse_addr(body.at("address"));
        int type = body.value("type", 0);
        bool ok = funcs->SetTraceRecordType(addr, (TRACERECORDTYPE)type);
        return ok ? HttpResponse::ok({{"address", addr_hex(addr)}, {"type", type}})
                  : HttpResponse::error("Failed to set trace record type");
    });
}
