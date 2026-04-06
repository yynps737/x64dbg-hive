// analysis_handler.cpp - Function analysis, xrefs, CFG, strings
#include "../common.h"
#include "../http/http_server.h"
#include "../bridge/bridge_executor.h"

void register_analysis_routes(HttpServer& s)
{
    s.get("/api/analysis/function", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        duint addr = parse_addr(req.params.at("address"));
        duint start = 0, end = 0;
        if (!b.get_function(addr, &start, &end))
            return HttpResponse::error("No function at address");
        char label[256] = {};
        b.get_label(start, label);
        return HttpResponse::ok({
            {"start", addr_hex(start)}, {"end", addr_hex(end)},
            {"size", end - start}, {"label", label},
        });
    });

    s.get("/api/analysis/xrefs_to", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        duint addr = parse_addr(req.params.at("address"));
        XREF_INFO xrefs{};
        if (!DbgXrefGet(addr, &xrefs))
            return HttpResponse::ok({{"address", addr_hex(addr)}, {"xrefs", json::array()}});
        json refs = json::array();
        for (duint i = 0; i < xrefs.refcount; i++) {
            char label[256] = {};
            b.get_label(xrefs.references[i].addr, label);
            refs.push_back({
                {"from", addr_hex(xrefs.references[i].addr)},
                {"type", xrefs.references[i].type == 0 ? "call" : "jmp"},
                {"label", label[0] ? label : nullptr},
            });
        }
        if (xrefs.references) BridgeFree(xrefs.references);
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"xrefs", refs}});
    });

    s.get("/api/analysis/basic_blocks", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        duint addr = parse_addr(req.params.at("address"));
        BridgeCFGraphList graph{};
        if (!DbgAnalyzeFunction(addr, &graph))
            return HttpResponse::error("Analysis failed");

        // Parse graph nodes from ListInfo
        json blocks = json::array();
        // Note: BridgeCFGraphList nodes is a ListInfo with BridgeCFNodeList entries
        // For simplicity, return entry point and node count
        blocks.push_back({{"entry", addr_hex(graph.entryPoint)}});

        if (graph.userdata) BridgeFree(graph.userdata);
        return HttpResponse::ok({{"entry", addr_hex(graph.entryPoint)}, {"blocks", blocks}});
    });

    s.get("/api/analysis/mnemonic_brief", [](const HttpRequest& req) -> HttpResponse {
        auto funcs = DbgFunctions();
        if (!funcs) return HttpResponse::error("No DbgFunctions");
        std::string mnem = req.params.at("mnemonic");
        char brief[512] = {};
        funcs->GetMnemonicBrief(mnem.c_str(), sizeof(brief), brief);
        return HttpResponse::ok({{"mnemonic", mnem}, {"brief", brief}});
    });

    s.get("/api/analysis/va_to_file", [](const HttpRequest& req) -> HttpResponse {
        auto funcs = DbgFunctions();
        duint va = parse_addr(req.params.at("address"));
        duint offset = funcs->VaToFileOffset(va);
        return HttpResponse::ok({{"va", addr_hex(va)}, {"file_offset", addr_hex(offset)}});
    });

    s.get("/api/analysis/file_to_va", [](const HttpRequest& req) -> HttpResponse {
        auto funcs = DbgFunctions();
        std::string mod = req.params.at("module");
        duint offset = parse_addr(req.params.at("offset"));
        duint va = funcs->FileOffsetToVa(mod.c_str(), offset);
        return HttpResponse::ok({{"module", mod}, {"file_offset", addr_hex(offset)}, {"va", addr_hex(va)}});
    });

    // NEW: xrefs_from
    s.get("/api/analysis/xrefs_from", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        duint addr = parse_addr(req.params.at("address"));
        // Use command to find references from this address
        b.exec_cmd("reffind " + addr_hex(addr));
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"note", "Check reference view in x64dbg"}});
    });

    // NEW: constants
    s.get("/api/analysis/constants", [](const HttpRequest&) -> HttpResponse {
        auto funcs = DbgFunctions();
        if (!funcs) return HttpResponse::error("No DbgFunctions");
        ListInfo list{};
        funcs->EnumConstants(&list);
        json constants = json::array();
        auto* data = (CONSTANTINFO*)list.data;
        for (int i = 0; i < list.count && i < 200; i++)
            constants.push_back({{"name", data[i].name}, {"value", addr_hex(data[i].value)}});
        if (list.data) BridgeFree(list.data);
        return HttpResponse::ok({{"constants", constants}, {"count", list.count}});
    });

    // NEW: error_codes
    s.get("/api/analysis/error_codes", [](const HttpRequest&) -> HttpResponse {
        auto funcs = DbgFunctions();
        if (!funcs) return HttpResponse::error("No DbgFunctions");
        ListInfo list{};
        funcs->EnumErrorCodes(&list);
        json codes = json::array();
        auto* data = (CONSTANTINFO*)list.data;
        for (int i = 0; i < list.count && i < 200; i++)
            codes.push_back({{"name", data[i].name}, {"value", addr_hex(data[i].value)}});
        if (list.data) BridgeFree(list.data);
        return HttpResponse::ok({{"error_codes", codes}, {"count", list.count}});
    });

    // NEW: structs
    s.get("/api/analysis/structs", [](const HttpRequest&) -> HttpResponse {
        auto funcs = DbgFunctions();
        if (!funcs) return HttpResponse::error("No DbgFunctions");
        json structs = json::array();
        funcs->EnumStructs([](const char* name, void* ud) {
            auto* arr = (json*)ud;
            arr->push_back(name);
        }, &structs);
        return HttpResponse::ok({{"structs", structs}});
    });

    // NEW: strings (via command)
    s.get("/api/analysis/strings", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        std::string mod = req.params.count("module") ? req.params.at("module") : "";
        if (mod.empty()) {
            b.exec_cmd("refstr");
        } else {
            b.exec_cmd("refstr " + mod);
        }
        return HttpResponse::ok({{"note", "String references populated in reference view"}});
    });

    // NEW: source
    s.get("/api/analysis/source", [](const HttpRequest& req) -> HttpResponse {
        auto funcs = DbgFunctions();
        if (!funcs) return HttpResponse::error("No DbgFunctions");
        duint addr = parse_addr(req.params.at("address"));
        char srcFile[512] = {};
        int line = 0;
        if (funcs->GetSourceFromAddr(addr, srcFile, &line))
            return HttpResponse::ok({{"address", addr_hex(addr)}, {"file", srcFile}, {"line", line}});
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"file", nullptr}, {"line", 0}});
    });

    // NEW: watch
    s.get("/api/analysis/watch", [](const HttpRequest& req) -> HttpResponse {
        auto funcs = DbgFunctions();
        if (!funcs) return HttpResponse::error("No DbgFunctions");
        unsigned int id = req.params.count("id") ? (unsigned int)atoi(req.params.at("id").c_str()) : 0;
        bool triggered = funcs->WatchIsWatchdogTriggered(id);
        return HttpResponse::ok({{"id", id}, {"triggered", triggered}});
    });
}
