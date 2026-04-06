// command_handler.cpp - Raw command execution, expression eval
#include "../common.h"
#include "../http/http_server.h"
#include "../bridge/bridge_executor.h"

void register_command_routes(HttpServer& s)
{
    s.post("/api/command/exec", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        std::string cmd = body.at("command");
        bool ok = get_bridge().exec_cmd(cmd);
        duint result = get_bridge().eval("$result");
        return HttpResponse::ok({
            {"command", cmd}, {"success", ok}, {"result", addr_hex(result)},
        });
    });

    s.post("/api/command/eval", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        std::string expr = body.at("expression");
        auto& b = get_bridge();
        if (!b.is_valid_expr(expr))
            return HttpResponse::error("Invalid expression: " + expr);
        duint val = b.eval(expr);
        return HttpResponse::ok({
            {"expression", expr},
            {"value", val},
            {"hex", addr_hex(val)},
            {"signed", (int64_t)(dsint)val},
        });
    });

    s.post("/api/command/script", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        auto commands = body.at("commands");
        json results = json::array();
        auto& b = get_bridge();
        for (auto& cmd : commands) {
            std::string c = cmd.get<std::string>();
            bool ok = b.exec_cmd(c);
            results.push_back({{"command", c}, {"success", ok}});
        }
        return HttpResponse::ok({{"results", results}});
    });

    s.get("/api/command/events", [](const HttpRequest&) -> HttpResponse {
        auto funcs = DbgFunctions();
        duint events = funcs ? funcs->GetDbgEvents() : 0;
        return HttpResponse::ok({{"events", events}});
    });

    s.get("/api/command/hash", [](const HttpRequest&) -> HttpResponse {
        auto funcs = DbgFunctions();
        duint hash = funcs ? funcs->DbGetHash() : 0;
        return HttpResponse::ok({{"hash", addr_hex(hash)}});
    });

    s.post("/api/command/format", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        std::string fmt = body.at("format");
        auto funcs = DbgFunctions();
        if (!funcs || !funcs->StringFormatInline) return HttpResponse::error("Not available");
        char result[2048] = {};
        funcs->StringFormatInline(fmt.c_str(), sizeof(result), result);
        return HttpResponse::ok({{"format", fmt}, {"result", result}});
    });

    s.post("/api/command/init_script", [](const HttpRequest& req) -> HttpResponse {
        auto funcs = DbgFunctions();
        if (!funcs) return HttpResponse::error("No DbgFunctions");
        auto body = json::parse(req.body);
        if (body.contains("file")) {
            funcs->DbgSetDebuggeeInitScript(body["file"].get<std::string>().c_str());
            return HttpResponse::ok({{"set", body["file"]}});
        }
        return HttpResponse::ok({{"script", funcs->DbgGetDebuggeeInitScript()}});
    });

    s.get("/api/command/init_script", [](const HttpRequest&) -> HttpResponse {
        auto funcs = DbgFunctions();
        return HttpResponse::ok({{"script", funcs ? funcs->DbgGetDebuggeeInitScript() : ""}});
    });
}
