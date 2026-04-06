// disasm_handler.cpp - Disassembly via x64dbg expression engine
// Uses: DbgMemRead (safe) + DbgValFromString("dis.len/iscall/isbranch")
//       + DbgFunctions()->StringFormatInline for instruction text
// NO struct-based disasm APIs (DbgDisasmAt/DbgDisasmFastAt crash due to ABI mismatch)
#include "../common.h"
#include "../http/http_server.h"
#include "../bridge/bridge_executor.h"

static std::string format_inline(const std::string& fmt)
{
    auto funcs = DbgFunctions();
    if (!funcs || !funcs->StringFormatInline) return "";
    char result[1024] = {};
    funcs->StringFormatInline(fmt.c_str(), sizeof(result), result);
    return result;
}

static json disasm_one_at(BridgeExecutor& b, duint addr)
{
    std::string addr_str = addr_hex(addr);

    // Get instruction length
    duint len = b.eval("dis.len(" + addr_str + ")");
    if (len == 0 || len > 15) len = 1;

    // Get instruction text via StringFormatInline
    std::string text = format_inline("{dis.text(" + addr_str + ")}");

    // Get metadata
    bool is_call = b.eval("dis.iscall(" + addr_str + ")") != 0;
    bool is_branch = b.eval("dis.isbranch(" + addr_str + ")") != 0;
    bool is_ret = b.eval("dis.isret(" + addr_str + ")") != 0;

    // Read raw bytes
    uint8_t raw[16] = {};
    b.mem_read(addr, raw, (duint)len);
    std::string hex;
    for (duint i = 0; i < len; i++) { char h[4]; snprintf(h, 4, "%02X", raw[i]); hex += h; if (i < len - 1) hex += " "; }

    return {
        {"address", addr_str},
        {"instruction", text},
        {"bytes", hex},
        {"size", (int)len},
        {"call", is_call},
        {"branch", is_branch},
        {"ret", is_ret},
    };
}

void register_disasm_routes(HttpServer& s)
{
    s.get("/api/disasm/at", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.require_paused()) return HttpResponse::error("Must be paused");
        duint addr = parse_addr(req.params.at("address"));
        if (!b.mem_is_valid(addr)) return HttpResponse::error("Invalid address");
        int count = req.params.count("count") ? atoi(req.params.at("count").c_str()) : 20;
        if (count > 200) count = 200;

        json instrs = json::array();
        duint cur = addr;
        for (int i = 0; i < count; i++)
        {
            if (!b.mem_is_valid(cur)) break;
            json instr = disasm_one_at(b, cur);
            instrs.push_back(instr);
            cur += instr["size"].get<int>();
        }
        return HttpResponse::ok({{"instructions", instrs}, {"count", instrs.size()}});
    });

    s.get("/api/disasm/function", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.require_paused()) return HttpResponse::error("Must be paused");
        duint addr = parse_addr(req.params.at("address"));
        duint fs = 0, fe = 0;
        if (!b.get_function(addr, &fs, &fe))
            return HttpResponse::error("No function at address");

        json instrs = json::array();
        duint cur = fs;
        while (cur < fe && instrs.size() < 5000)
        {
            if (!b.mem_is_valid(cur)) break;
            json instr = disasm_one_at(b, cur);
            instrs.push_back(instr);
            cur += instr["size"].get<int>();
        }
        return HttpResponse::ok({
            {"start", addr_hex(fs)}, {"end", addr_hex(fe)},
            {"instructions", instrs}, {"count", instrs.size()},
        });
    });

    s.get("/api/disasm/basic", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.require_paused()) return HttpResponse::error("Must be paused");
        duint addr = parse_addr(req.params.at("address"));
        if (!b.mem_is_valid(addr)) return HttpResponse::error("Invalid address");
        return HttpResponse::ok(disasm_one_at(b, addr));
    });

    s.post("/api/disasm/assemble", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.require_paused()) return HttpResponse::error("Must be paused");
        auto body = json::parse(req.body);
        duint addr = parse_addr(body.at("address"));
        std::string cmd = "asm " + addr_hex(addr) + ", " + body.at("instruction").get<std::string>();
        bool ok = b.exec_cmd(cmd);
        return ok ? HttpResponse::ok({{"address", addr_hex(addr)}, {"success", true}})
                  : HttpResponse::error("Assembly failed");
    });
}
