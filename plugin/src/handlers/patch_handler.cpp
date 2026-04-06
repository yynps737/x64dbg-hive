// patch_handler.cpp - Patch management
#include "../common.h"
#include "../http/http_server.h"
#include "../bridge/bridge_executor.h"

void register_patch_routes(HttpServer& s)
{
    s.get("/api/patches/list", [](const HttpRequest&) -> HttpResponse {
        auto funcs = DbgFunctions();
        if (!funcs) return HttpResponse::error("No DbgFunctions");
        DBGPATCHINFO* patches = nullptr;
        size_t count = 0;
        funcs->PatchEnum(nullptr, &count); // get count
        if (count == 0) return HttpResponse::ok({{"patches", json::array()}});
        patches = (DBGPATCHINFO*)BridgeAlloc(count * sizeof(DBGPATCHINFO));
        funcs->PatchEnum(patches, &count);
        json result = json::array();
        for (size_t i = 0; i < count; i++) {
            result.push_back({
                {"address", addr_hex(patches[i].addr)},
                {"old_byte", patches[i].oldbyte},
                {"new_byte", patches[i].newbyte},
                {"module", patches[i].mod},
            });
        }
        BridgeFree(patches);
        return HttpResponse::ok({{"patches", result}, {"count", count}});
    });

    s.post("/api/patches/apply", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        duint addr = parse_addr(body.at("address"));
        std::string hex = body.at("hex");
        std::vector<uint8_t> buf(hex.size() / 2);
        for (size_t i = 0; i < buf.size(); i++)
            buf[i] = (uint8_t)strtoul(hex.substr(i*2, 2).c_str(), nullptr, 16);
        auto funcs = DbgFunctions();
        bool ok = funcs->MemPatch((duint)addr, buf.data(), buf.size());
        return ok ? HttpResponse::ok({{"address", addr_hex(addr)}, {"size", buf.size()}})
                  : HttpResponse::error("Patch failed");
    });

    s.post("/api/patches/restore", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        duint addr = parse_addr(body.at("address"));
        auto funcs = DbgFunctions();
        bool ok = funcs->PatchRestore(addr);
        return ok ? HttpResponse::ok({{"restored", addr_hex(addr)}})
                  : HttpResponse::error("Restore failed");
    });

    s.post("/api/patches/export", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        auto body = json::parse(req.body);
        std::string file = body.at("file");
        b.exec_cmd("savedata \"" + file + "\"");
        return HttpResponse::ok({{"file", file}});
    });

    s.post("/api/patches/export_file", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        std::string file = body.at("file");
        get_bridge().exec_cmd("savedata \"" + file + "\"");
        return HttpResponse::ok({{"exported", file}});
    });
}
