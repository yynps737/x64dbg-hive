// breakpoint_handler.cpp - Breakpoint management
#include "../common.h"
#include "../http/http_server.h"
#include "../bridge/bridge_executor.h"

void register_breakpoint_routes(HttpServer& s)
{
    s.get("/api/breakpoints/list", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        json bps = json::array();
        BPXTYPE types[] = {bp_normal, bp_hardware, bp_memory};
        const char* names[] = {"software", "hardware", "memory"};
        for (int t = 0; t < 3; t++) {
            BPMAP bpmap{};
            int count = DbgGetBpList(types[t], &bpmap);
            for (int i = 0; i < count; i++) {
                auto& bp = bpmap.bp[i];
                bps.push_back({
                    {"address", addr_hex(bp.addr)}, {"type", names[t]},
                    {"enabled", bp.enabled}, {"active", bp.active},
                    {"name", bp.name}, {"module", bp.mod},
                    {"singleshoot", bp.singleshoot}, {"hitCount", bp.hitCount},
                    {"breakCondition", bp.breakCondition},
                    {"logText", bp.logText},
                });
            }
            if (bpmap.bp) BridgeFree(bpmap.bp);
        }
        return HttpResponse::ok({{"breakpoints", bps}});
    });

    s.post("/api/breakpoints/set", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        duint addr = parse_addr(body.at("address"));
        std::string cmd = "bp " + addr_hex(addr);
        if (body.contains("singleshoot") && body["singleshoot"].get<bool>())
            cmd += ", ss";
        bool ok = get_bridge().exec_cmd(cmd);
        return ok ? HttpResponse::ok({{"address", addr_hex(addr)}})
                  : HttpResponse::error("Failed to set breakpoint");
    });

    s.post("/api/breakpoints/set_hardware", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        duint addr = parse_addr(body.at("address"));
        std::string type = body.value("hw_type", "x"); // r/w/x
        std::string cmd = "bph " + addr_hex(addr) + ", " + type;
        bool ok = get_bridge().exec_cmd(cmd);
        return ok ? HttpResponse::ok({{"address", addr_hex(addr)}, {"hw_type", type}})
                  : HttpResponse::error("Failed to set hardware breakpoint");
    });

    s.post("/api/breakpoints/set_memory", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        duint addr = parse_addr(body.at("address"));
        std::string type = body.value("mem_type", "a"); // r/w/a
        std::string cmd = "bpm " + addr_hex(addr) + ", 0, " + type;
        bool ok = get_bridge().exec_cmd(cmd);
        return ok ? HttpResponse::ok({{"address", addr_hex(addr)}})
                  : HttpResponse::error("Failed to set memory breakpoint");
    });

    s.post("/api/breakpoints/delete", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        duint addr = parse_addr(body.at("address"));
        std::string type = body.value("type", "software");
        std::string cmd = (type == "hardware") ? "bphc " : (type == "memory") ? "bpmc " : "bc ";
        cmd += addr_hex(addr);
        get_bridge().exec_cmd(cmd);
        return HttpResponse::ok({{"deleted", addr_hex(addr)}});
    });

    s.post("/api/breakpoints/enable", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        duint addr = parse_addr(body.at("address"));
        get_bridge().exec_cmd("be " + addr_hex(addr));
        return HttpResponse::ok({{"enabled", addr_hex(addr)}});
    });

    s.post("/api/breakpoints/disable", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        duint addr = parse_addr(body.at("address"));
        get_bridge().exec_cmd("bd " + addr_hex(addr));
        return HttpResponse::ok({{"disabled", addr_hex(addr)}});
    });

    s.post("/api/breakpoints/set_condition", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        duint addr = parse_addr(body.at("address"));
        std::string condition = body.at("condition");
        get_bridge().exec_cmd("bpcond " + addr_hex(addr) + ", \"" + condition + "\"");
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"condition", condition}});
    });

    s.post("/api/breakpoints/set_log", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        duint addr = parse_addr(body.at("address"));
        std::string text = body.at("text");
        get_bridge().exec_cmd("bplog " + addr_hex(addr) + ", \"" + text + "\"");
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"log", text}});
    });

    s.post("/api/breakpoints/toggle", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        duint addr = parse_addr(body.at("address"));
        get_bridge().exec_cmd("bptoggle " + addr_hex(addr));
        return HttpResponse::ok({{"toggled", addr_hex(addr)}});
    });

    s.get("/api/breakpoints/get", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        duint addr = parse_addr(req.params.at("address"));
        BPXTYPE type = DbgGetBpxTypeAt(addr);
        bool disabled = DbgIsBpDisabled(addr);
        return HttpResponse::ok({
            {"address", addr_hex(addr)}, {"type", (int)type},
            {"has_bp", type != bp_none}, {"disabled", disabled},
        });
    });

    s.post("/api/breakpoints/reset_hit_count", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        duint addr = parse_addr(body.at("address"));
        get_bridge().exec_cmd("ResetBreakpointHitCount " + addr_hex(addr));
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"reset", true}});
    });

    s.post("/api/breakpoints/configure", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        auto& b = get_bridge();
        duint addr = parse_addr(body.at("address"));
        if (body.contains("enabled")) {
            b.exec_cmd((body["enabled"].get<bool>() ? "be " : "bd ") + addr_hex(addr));
        }
        if (body.contains("condition")) {
            b.exec_cmd("bpcond " + addr_hex(addr) + ", \"" + body["condition"].get<std::string>() + "\"");
        }
        if (body.contains("log")) {
            b.exec_cmd("bplog " + addr_hex(addr) + ", \"" + body["log"].get<std::string>() + "\"");
        }
        if (body.contains("command")) {
            b.exec_cmd("bpcmd " + addr_hex(addr) + ", \"" + body["command"].get<std::string>() + "\"");
        }
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"configured", true}});
    });

    s.post("/api/breakpoints/configure_batch", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        auto items = body.at("breakpoints");
        auto& b = get_bridge();
        json results = json::array();
        for (auto& item : items) {
            duint addr = parse_addr(item.at("address"));
            if (item.contains("condition"))
                b.exec_cmd("bpcond " + addr_hex(addr) + ", \"" + item["condition"].get<std::string>() + "\"");
            if (item.contains("log"))
                b.exec_cmd("bplog " + addr_hex(addr) + ", \"" + item["log"].get<std::string>() + "\"");
            results.push_back({{"address", addr_hex(addr)}, {"ok", true}});
        }
        return HttpResponse::ok({{"results", results}});
    });
}
