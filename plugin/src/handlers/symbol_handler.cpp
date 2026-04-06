// symbol_handler.cpp - Symbols, labels, comments, bookmarks
#include "../common.h"
#include "../http/http_server.h"
#include "../bridge/bridge_executor.h"

void register_symbol_routes(HttpServer& s)
{
    s.get("/api/symbols/at", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        duint addr = parse_addr(req.params.at("address"));
        std::string sym = b.get_symbol_str(addr);
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"symbol", sym.empty() ? nullptr : json(sym)}});
    });

    s.get("/api/symbols/resolve", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        std::string name = req.params.at("name");
        duint addr = b.eval(name);
        return HttpResponse::ok({{"name", name}, {"address", addr_hex(addr)}});
    });

    s.get("/api/labels/get", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        duint addr = parse_addr(req.params.at("address"));
        char label[256] = {};
        b.get_label(addr, label);
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"label", label}});
    });

    s.post("/api/labels/set", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        auto body = json::parse(req.body);
        duint addr = parse_addr(body.at("address"));
        std::string text = body.at("text");
        bool ok = b.set_label(addr, text.c_str());
        return ok ? HttpResponse::ok({{"address", addr_hex(addr)}, {"label", text}})
                  : HttpResponse::error("Failed to set label");
    });

    s.get("/api/comments/get", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        duint addr = parse_addr(req.params.at("address"));
        char comment[256] = {};
        b.get_comment(addr, comment);
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"comment", comment}});
    });

    s.post("/api/comments/set", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        auto body = json::parse(req.body);
        duint addr = parse_addr(body.at("address"));
        std::string text = body.at("text");
        bool ok = b.set_comment(addr, text.c_str());
        return ok ? HttpResponse::ok({{"address", addr_hex(addr)}, {"comment", text}})
                  : HttpResponse::error("Failed to set comment");
    });

    s.post("/api/bookmarks/set", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        duint addr = parse_addr(body.at("address"));
        bool enabled = body.value("enabled", true);
        DbgSetBookmarkAt(addr, enabled);
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"bookmarked", enabled}});
    });

    s.get("/api/symbols/search", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        std::string pattern = req.params.at("pattern");
        b.exec_cmd("symfollow " + pattern);
        return HttpResponse::ok({{"pattern", pattern}, {"note", "Symbol search executed"}});
    });

    s.get("/api/symbols/list", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        std::string mod = req.params.count("module") ? req.params.at("module") : "";
        if (!mod.empty()) b.exec_cmd("symfollow " + mod);
        return HttpResponse::ok({{"module", mod}, {"note", "Symbol list populated in symbol view"}});
    });
}
