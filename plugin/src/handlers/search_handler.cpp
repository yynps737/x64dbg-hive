// search_handler.cpp - Pattern search, string search
#include "../common.h"
#include "../http/http_server.h"
#include "../bridge/bridge_executor.h"

void register_search_routes(HttpServer& s)
{
    s.post("/api/search/pattern", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.is_debugging()) return HttpResponse::error("Not debugging");
        auto body = json::parse(req.body);
        std::string pattern = body.at("pattern"); // "48 89 5C ?? 08"
        duint start = body.contains("start") ? parse_addr(body["start"]) : b.eval("mod.main()");
        duint size = body.contains("size") ? body["size"].get<duint>() : b.eval("mod.size(mod.main())");
        int limit = body.value("limit", 10);

        // Use findall command and collect results
        json matches = json::array();
        duint addr = start;
        for (int i = 0; i < limit; i++) {
            std::string cmd = "find " + addr_hex(addr) + ", " + pattern + ", " + std::to_string(size);
            b.exec_cmd(cmd);
            duint result = b.eval("$result");
            if (result == 0 || result == (duint)-1) break;
            matches.push_back({{"address", addr_hex(result)}});
            addr = result + 1;
            size = (start + size) - addr;
            if (size == 0) break;
        }
        return HttpResponse::ok({{"matches", matches}, {"count", matches.size()}});
    });

    s.get("/api/search/string_at", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        duint addr = parse_addr(req.params.at("address"));
        char str[1024] = {};
        if (b.get_string(addr, str))
            return HttpResponse::ok({{"address", addr_hex(addr)}, {"string", str}});
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"string", nullptr}});
    });

    s.post("/api/search/auto_complete", [](const HttpRequest& req) -> HttpResponse {
        auto funcs = DbgFunctions();
        if (!funcs) return HttpResponse::error("No DbgFunctions");
        auto body = json::parse(req.body);
        std::string search = body.at("text");
        int max = body.value("max", 20);

        char* buffer = nullptr;
        int count = funcs->SymAutoComplete(search.c_str(), &buffer, max);
        json results = json::array();
        if (buffer && count > 0) {
            // Results are null-separated strings
            const char* ptr = buffer;
            for (int i = 0; i < count; i++) {
                results.push_back(ptr);
                ptr += strlen(ptr) + 1;
            }
            BridgeFree(buffer);
        }
        return HttpResponse::ok({{"results", results}, {"count", count}});
    });

    s.post("/api/search/string", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        auto body = json::parse(req.body);
        std::string text = body.at("text");
        b.exec_cmd("refstr cur, \"" + text + "\"");
        return HttpResponse::ok({{"text", text}, {"note", "String search results in reference view"}});
    });

    s.get("/api/search/encode_type", [](const HttpRequest& req) -> HttpResponse {
        duint addr = parse_addr(req.params.at("address"));
        duint size = DbgGetEncodeSizeAt(addr, 1);
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"encode_size", size}});
    });
}
