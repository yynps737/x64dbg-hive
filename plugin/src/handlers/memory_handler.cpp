// memory_handler.cpp - Memory read/write/map/allocate/protect
#include "../common.h"
#include "../http/http_server.h"
#include "../bridge/bridge_executor.h"

void register_memory_routes(HttpServer& s)
{
    s.get("/api/memory/read", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.is_debugging()) return HttpResponse::error("Not debugging");
        duint addr = parse_addr(req.params.at("address"));
        int size = req.params.count("size") ? atoi(req.params.at("size").c_str()) : 256;
        if (size > 0x10000) return HttpResponse::error("Max 64KB");

        std::vector<uint8_t> buf(size);
        if (!b.mem_read(addr, buf.data(), size))
            return HttpResponse::error("Read failed");

        std::string hex;
        for (int i = 0; i < size; i++) { char h[4]; snprintf(h, 4, "%02X", buf[i]); hex += h; }

        return HttpResponse::ok({{"address", addr_hex(addr)}, {"hex", hex}, {"size", size}});
    });

    s.post("/api/memory/write", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.is_debugging()) return HttpResponse::error("Not debugging");
        auto body = json::parse(req.body);
        duint addr = parse_addr(body.at("address"));
        std::string hex = body.at("hex");
        if (hex.size() % 2 != 0) return HttpResponse::error("Hex must be even length");
        std::vector<uint8_t> buf(hex.size() / 2);
        for (size_t i = 0; i < buf.size(); i++)
            buf[i] = (uint8_t)strtoul(hex.substr(i*2, 2).c_str(), nullptr, 16);
        bool ok = b.mem_write(addr, buf.data(), buf.size());
        return ok ? HttpResponse::ok({{"address", addr_hex(addr)}, {"written", buf.size()}})
                  : HttpResponse::error("Write failed");
    });

    s.get("/api/memory/is_valid", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        duint addr = parse_addr(req.params.at("address"));
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"valid", b.mem_is_valid(addr)}});
    });

    s.get("/api/memory/map", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.is_debugging()) return HttpResponse::error("Not debugging");
        MEMMAP memmap{};
        if (!DbgMemMap(&memmap)) return HttpResponse::error("Failed to get memory map");

        json pages = json::array();
        for (int i = 0; i < memmap.count; i++) {
            auto& p = memmap.page[i];
            pages.push_back({
                {"base", addr_hex((duint)p.mbi.BaseAddress)},
                {"size", (size_t)p.mbi.RegionSize},
                {"protect", (int)p.mbi.Protect},
                {"state", (int)p.mbi.State},
                {"type", (int)p.mbi.Type},
                {"info", p.info},
            });
        }
        if (memmap.page) BridgeFree(memmap.page);
        return HttpResponse::ok({{"pages", pages}, {"count", memmap.count}});
    });

    s.post("/api/memory/allocate", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.is_debugging()) return HttpResponse::error("Not debugging");
        auto body = json::parse(req.body);
        duint size = body.at("size").get<duint>();
        std::string cmd = "alloc " + std::to_string(size);
        b.exec_cmd(cmd);
        // Result is in $result
        duint addr = b.eval("$result");
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"size", size}});
    });

    s.post("/api/memory/free", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        auto body = json::parse(req.body);
        duint addr = parse_addr(body.at("address"));
        std::string cmd = "free " + addr_hex(addr);
        bool ok = b.exec_cmd(cmd);
        return ok ? HttpResponse::ok({{"freed", addr_hex(addr)}})
                  : HttpResponse::error("Free failed");
    });

    s.post("/api/memory/protect", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        auto body = json::parse(req.body);
        duint addr = parse_addr(body.at("address"));
        std::string rights = body.at("rights");
        std::string cmd = "setpagerights " + addr_hex(addr) + ", " + rights;
        bool ok = b.exec_cmd(cmd);
        return ok ? HttpResponse::ok({{"address", addr_hex(addr)}, {"rights", rights}})
                  : HttpResponse::error("Failed to set protection");
    });

    s.get("/api/memory/page_info", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        duint addr = parse_addr(req.params.at("address"));
        duint size = 0;
        duint base = DbgMemFindBaseAddr(addr, &size);
        duint page_size = DbgMemGetPageSize(addr);
        return HttpResponse::ok({
            {"address", addr_hex(addr)}, {"base", addr_hex(base)},
            {"region_size", size}, {"page_size", page_size},
        });
    });

    s.post("/api/memory/update_map", [](const HttpRequest&) -> HttpResponse {
        auto funcs = DbgFunctions();
        if (funcs) funcs->MemUpdateMap();
        return HttpResponse::ok({{"updated", true}});
    });

    s.get("/api/memory/is_code", [](const HttpRequest& req) -> HttpResponse {
        auto funcs = DbgFunctions();
        duint addr = parse_addr(req.params.at("address"));
        bool is_code = funcs ? funcs->MemIsCodePage(addr, false) : false;
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"is_code", is_code}});
    });

    s.get("/api/memmap/list", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        MEMMAP memmap{};
        if (!DbgMemMap(&memmap)) return HttpResponse::error("Failed");
        json pages = json::array();
        for (int i = 0; i < memmap.count; i++) {
            auto& p = memmap.page[i];
            pages.push_back({{"base", addr_hex((duint)p.mbi.BaseAddress)}, {"size", (size_t)p.mbi.RegionSize}, {"info", p.info}});
        }
        if (memmap.page) BridgeFree(memmap.page);
        return HttpResponse::ok({{"pages", pages}, {"count", memmap.count}});
    });

    s.get("/api/memmap/at", [](const HttpRequest& req) -> HttpResponse {
        duint addr = parse_addr(req.params.at("address"));
        duint size = 0;
        duint base = DbgMemFindBaseAddr(addr, &size);
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"base", addr_hex(base)}, {"size", size}});
    });
}
