// dumping_handler.cpp - PE header, sections, imports, exports, relocations, dumping
#include "../common.h"
#include "../http/http_server.h"
#include "../bridge/bridge_executor.h"

// Note: These are listed in plugin_main but not registered via a function call.
// We need a register function. Adding it here.
void register_dumping_routes(HttpServer& s)
{
    s.get("/api/dump/pe_header", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.is_debugging()) return HttpResponse::error("Not debugging");
        duint base = parse_addr(req.params.at("address"));

        // Read DOS header
        uint8_t dos[64] = {};
        b.mem_read(base, dos, 64);
        if (dos[0] != 'M' || dos[1] != 'Z') return HttpResponse::error("Not a PE at this address");

        uint32_t pe_offset = *(uint32_t*)(dos + 0x3C);
        uint8_t pe[264] = {}; // IMAGE_NT_HEADERS64 is ~264 bytes
        b.mem_read(base + pe_offset, pe, sizeof(pe));

        uint16_t machine = *(uint16_t*)(pe + 4);
        uint16_t sections = *(uint16_t*)(pe + 6);
        uint32_t timestamp = *(uint32_t*)(pe + 8);
        uint16_t opt_size = *(uint16_t*)(pe + 20);
        duint entry_rva = *(uint32_t*)(pe + 40);
        duint image_base = *(uint64_t*)(pe + 48);
        uint32_t image_size = *(uint32_t*)(pe + 80);

        return HttpResponse::ok({
            {"base", addr_hex(base)}, {"pe_offset", pe_offset},
            {"machine", machine}, {"sections", sections},
            {"timestamp", timestamp}, {"entry_rva", addr_hex(entry_rva)},
            {"image_base", addr_hex(image_base)}, {"image_size", image_size},
        });
    });

    s.get("/api/dump/sections", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        duint base = parse_addr(req.params.at("address"));

        uint8_t dos[64] = {};
        b.mem_read(base, dos, 64);
        uint32_t pe_off = *(uint32_t*)(dos + 0x3C);

        uint8_t pe[24] = {};
        b.mem_read(base + pe_off, pe, 24);
        uint16_t num_sections = *(uint16_t*)(pe + 6);
        uint16_t opt_size = *(uint16_t*)(pe + 20);
        duint section_off = pe_off + 24 + opt_size;

        json secs = json::array();
        for (int i = 0; i < num_sections; i++) {
            uint8_t sec[40] = {};
            b.mem_read(base + section_off + i * 40, sec, 40);
            char name[9] = {};
            memcpy(name, sec, 8);
            uint32_t vsize = *(uint32_t*)(sec + 8);
            uint32_t rva = *(uint32_t*)(sec + 12);
            uint32_t rawsize = *(uint32_t*)(sec + 16);
            uint32_t chars = *(uint32_t*)(sec + 36);
            secs.push_back({
                {"name", name}, {"virtual_size", vsize}, {"rva", addr_hex(rva)},
                {"raw_size", rawsize}, {"characteristics", addr_hex(chars)},
                {"va", addr_hex(base + rva)},
            });
        }
        return HttpResponse::ok({{"base", addr_hex(base)}, {"sections", secs}});
    });

    s.get("/api/dump/imports", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        // Use command to list imports
        duint addr = parse_addr(req.params.at("address"));
        b.exec_cmd("imageinfo " + addr_hex(addr));
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"note", "Import info populated in log"}});
    });

    s.get("/api/dump/exports", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        duint addr = parse_addr(req.params.at("address"));
        b.exec_cmd("imageinfo " + addr_hex(addr));
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"note", "Export info populated in log"}});
    });

    s.get("/api/dump/entry_point", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        duint base = parse_addr(req.params.at("address"));
        uint8_t dos[64] = {};
        b.mem_read(base, dos, 64);
        uint32_t pe_off = *(uint32_t*)(dos + 0x3C);
        uint8_t pe[264] = {};
        b.mem_read(base + pe_off, pe, sizeof(pe));
        duint entry_rva = *(uint32_t*)(pe + 40);
        return HttpResponse::ok({{"base", addr_hex(base)}, {"entry", addr_hex(base + entry_rva)}, {"entry_rva", addr_hex(entry_rva)}});
    });

    s.get("/api/dump/relocations", [](const HttpRequest& req) -> HttpResponse {
        auto funcs = DbgFunctions();
        duint addr = parse_addr(req.params.at("address"));
        ListInfo relocs{};
        if (funcs && funcs->ModRelocationsFromAddr(addr, &relocs)) {
            json result = json::array();
            auto* data = (DBGRELOCATIONINFO*)relocs.data;
            for (int i = 0; i < relocs.count && i < 500; i++)
                result.push_back({{"rva", addr_hex(data[i].rva)}, {"type", data[i].type}, {"size", data[i].size}});
            if (relocs.data) BridgeFree(relocs.data);
            return HttpResponse::ok({{"relocations", result}, {"count", relocs.count}});
        }
        return HttpResponse::ok({{"relocations", json::array()}, {"count", 0}});
    });

    s.post("/api/dump/module", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        std::string file = body.at("file");
        duint addr = body.contains("address") ? parse_addr(body["address"]) : 0;
        get_bridge().exec_cmd("savedata " + addr_hex(addr) + ", \"" + file + "\"");
        return HttpResponse::ok({{"file", file}});
    });

    s.post("/api/dump/fix_iat", [](const HttpRequest&) -> HttpResponse {
        get_bridge().exec_cmd("StartScylla");
        return HttpResponse::ok({{"note", "Scylla launched for IAT fix"}});
    });
}
