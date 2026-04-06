// stack_handler.cpp - Stack inspection
#include "../common.h"
#include "../http/http_server.h"
#include "../bridge/bridge_executor.h"

void register_stack_routes(HttpServer& s)
{
    s.get("/api/stack/trace", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.require_paused()) return HttpResponse::error("Must be paused");
        auto funcs = DbgFunctions();
        if (!funcs) return HttpResponse::error("No DbgFunctions");

        DBGCALLSTACK cs{};
        funcs->GetCallStack(&cs);
        json frames = json::array();
        for (int i = 0; i < cs.total; i++) {
            auto& f = cs.entries[i];
            char label[256] = {};
            b.get_label(f.addr, label);
            frames.push_back({
                {"address", addr_hex(f.addr)}, {"from", addr_hex(f.from)},
                {"to", addr_hex(f.to)}, {"label", label},
                {"comment", f.comment},
            });
        }
        if (cs.entries) BridgeFree(cs.entries);
        return HttpResponse::ok({{"frames", frames}, {"count", cs.total}});
    });

    s.get("/api/stack/read", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.require_paused()) return HttpResponse::error("Must be paused");
        int count = req.params.count("count") ? atoi(req.params.at("count").c_str()) : 16;
        duint sp = b.eval("csp");

        json entries = json::array();
        for (int i = 0; i < count; i++) {
            duint addr = sp + i * sizeof(duint);
            duint value = 0;
            b.mem_read(addr, &value, sizeof(duint));
            char label[256] = {};
            b.get_label(value, label);
            entries.push_back({
                {"address", addr_hex(addr)}, {"value", addr_hex(value)},
                {"label", label[0] ? label : nullptr},
            });
        }
        return HttpResponse::ok({{"stack", entries}, {"rsp", addr_hex(sp)}});
    });

    s.get("/api/stack/pointers", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.require_paused()) return HttpResponse::error("Must be paused");
        return HttpResponse::ok({
            {"rsp", addr_hex(b.eval("rsp"))}, {"rbp", addr_hex(b.eval("rbp"))},
            {"return_address", addr_hex(b.eval("[rsp]"))},
        });
    });

    s.get("/api/stack/seh_chain", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.require_paused()) return HttpResponse::error("Must be paused");
        auto funcs = DbgFunctions();
        DBGSEHCHAIN seh{};
        funcs->GetSEHChain(&seh);
        json chain = json::array();
        for (duint i = 0; i < seh.total; i++)
            chain.push_back({{"address", addr_hex(seh.records[i].addr)}, {"handler", addr_hex(seh.records[i].handler)}});
        if (seh.records) BridgeFree(seh.records);
        return HttpResponse::ok({{"seh_chain", chain}});
    });

    s.get("/api/stack/comment", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.require_paused()) return HttpResponse::error("Must be paused");
        duint addr = parse_addr(req.params.at("address"));
        STACK_COMMENT sc{};
        DbgStackCommentGet(addr, &sc);
        return HttpResponse::ok({{"address", addr_hex(addr)}, {"comment", sc.comment}, {"color", sc.color}});
    });

    s.get("/api/stack/return_address", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.require_paused()) return HttpResponse::error("Must be paused");
        duint sp = b.eval("csp");
        duint ret = 0;
        b.mem_read(sp, &ret, sizeof(duint));
        return HttpResponse::ok({{"rsp", addr_hex(sp)}, {"return_address", addr_hex(ret)}});
    });

    s.get("/api/stack/callstack_thread", [](const HttpRequest& req) -> HttpResponse {
        auto funcs = DbgFunctions();
        if (!funcs) return HttpResponse::error("No DbgFunctions");
        DWORD tid = (DWORD)atoi(req.params.at("tid").c_str());
        // Get thread handle
        THREADLIST tl{};
        DbgGetThreadList(&tl);
        HANDLE hThread = NULL;
        for (int i = 0; i < tl.count; i++) {
            if (tl.list[i].BasicInfo.ThreadId == tid) { hThread = tl.list[i].BasicInfo.Handle; break; }
        }
        if (tl.list) BridgeFree(tl.list);
        if (!hThread) return HttpResponse::error("Thread not found");

        DBGCALLSTACK cs{};
        funcs->GetCallStackByThread(hThread, &cs);
        json frames = json::array();
        for (int i = 0; i < cs.total; i++)
            frames.push_back({{"address", addr_hex(cs.entries[i].addr)}, {"from", addr_hex(cs.entries[i].from)}});
        if (cs.entries) BridgeFree(cs.entries);
        return HttpResponse::ok({{"tid", tid}, {"frames", frames}});
    });
}
