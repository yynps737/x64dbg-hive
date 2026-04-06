// module_handler.cpp - Module/DLL information
#include "../common.h"
#include "../http/http_server.h"
#include "../bridge/bridge_executor.h"

void register_module_routes(HttpServer& s)
{
    s.get("/api/modules/list", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.is_debugging()) return HttpResponse::error("Not debugging");
        auto funcs = DbgFunctions();
        if (!funcs) return HttpResponse::error("No DbgFunctions");

        // Use memory map to find modules
        MEMMAP memmap{};
        if (!DbgMemMap(&memmap)) return HttpResponse::error("Failed to get memory map");

        json modules = json::array();
        std::unordered_map<std::string, bool> seen;
        for (int i = 0; i < memmap.count; i++) {
            char modname[256] = {};
            if (funcs->ModNameFromAddr((duint)memmap.page[i].mbi.BaseAddress, modname, true)) {
                if (seen.count(modname)) continue;
                seen[modname] = true;
                duint base = funcs->ModBaseFromName(modname);
                duint size = funcs->ModSizeFromAddr(base);
                char path[512] = {};
                funcs->ModPathFromName(modname, path, sizeof(path));
                modules.push_back({
                    {"name", modname}, {"base", addr_hex(base)},
                    {"size", size}, {"path", path},
                });
            }
        }
        if (memmap.page) BridgeFree(memmap.page);
        return HttpResponse::ok({{"modules", modules}});
    });

    s.get("/api/modules/get", [](const HttpRequest& req) -> HttpResponse {
        auto funcs = DbgFunctions();
        if (!funcs) return HttpResponse::error("No DbgFunctions");
        duint addr = parse_addr(req.params.at("address"));
        char name[256] = {}, section[256] = {}, path[512] = {};
        funcs->ModNameFromAddr(addr, name, true);
        funcs->SectionFromAddr(addr, section);
        duint base = funcs->ModBaseFromAddr(addr);
        duint size = funcs->ModSizeFromAddr(addr);
        funcs->ModPathFromAddr(addr, path, sizeof(path));
        return HttpResponse::ok({
            {"name", name}, {"base", addr_hex(base)}, {"size", size},
            {"section", section}, {"path", path},
        });
    });

    s.get("/api/modules/base", [](const HttpRequest& req) -> HttpResponse {
        auto funcs = DbgFunctions();
        std::string name = req.params.at("name");
        duint base = funcs->ModBaseFromName(name.c_str());
        return HttpResponse::ok({{"name", name}, {"base", addr_hex(base)}});
    });

    s.get("/api/modules/section", [](const HttpRequest& req) -> HttpResponse {
        auto funcs = DbgFunctions();
        duint addr = parse_addr(req.params.at("address"));
        char section[256] = {};
        if (funcs) funcs->SectionFromAddr(addr, section);
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"section", section}});
    });

    s.get("/api/modules/party", [](const HttpRequest& req) -> HttpResponse {
        auto funcs = DbgFunctions();
        duint addr = parse_addr(req.params.at("address"));
        duint base = funcs ? funcs->ModBaseFromAddr(addr) : 0;
        int party = funcs ? (int)funcs->ModGetParty(base) : -1;
        const char* name = party == 0 ? "user" : party == 1 ? "system" : "unknown";
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"party", name}, {"party_id", party}});
    });
}
