// thread_handler.cpp - Thread management
#include "../common.h"
#include "../http/http_server.h"
#include "../bridge/bridge_executor.h"

void register_thread_routes(HttpServer& s)
{
    s.get("/api/threads/list", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.is_debugging()) return HttpResponse::error("Not debugging");
        THREADLIST tl{};
        DbgGetThreadList(&tl);
        json threads = json::array();
        for (int i = 0; i < tl.count; i++) {
            auto& t = tl.list[i];
            threads.push_back({
                {"id", t.BasicInfo.ThreadId}, {"number", t.BasicInfo.ThreadNumber},
                {"name", t.BasicInfo.threadName},
                {"cip", addr_hex(t.ThreadCip)},
                {"start", addr_hex(t.BasicInfo.ThreadStartAddress)},
                {"teb", addr_hex(t.BasicInfo.ThreadLocalBase)},
                {"suspend_count", t.SuspendCount}, {"priority", (int)t.Priority},
                {"current", (i == tl.CurrentThread)},
            });
        }
        if (tl.list) BridgeFree(tl.list);
        return HttpResponse::ok({{"threads", threads}, {"current", tl.CurrentThread}});
    });

    s.get("/api/threads/current", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        return HttpResponse::ok({{"tid", b.get_tid()}, {"pid", b.get_pid()}});
    });

    s.post("/api/threads/switch", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        DWORD tid = body.at("tid").get<DWORD>();
        get_bridge().exec_cmd("switchthread " + std::to_string(tid));
        return HttpResponse::ok({{"switched_to", tid}});
    });

    s.post("/api/threads/suspend", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        DWORD tid = body.at("tid").get<DWORD>();
        get_bridge().exec_cmd("suspendthread " + std::to_string(tid));
        return HttpResponse::ok({{"suspended", tid}});
    });

    s.post("/api/threads/resume", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        DWORD tid = body.at("tid").get<DWORD>();
        get_bridge().exec_cmd("resumethread " + std::to_string(tid));
        return HttpResponse::ok({{"resumed", tid}});
    });

    s.get("/api/threads/teb", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        DWORD tid = req.params.count("tid") ? (DWORD)atoi(req.params.at("tid").c_str()) : b.get_tid();
        return HttpResponse::ok({{"tid", tid}, {"teb", addr_hex(b.get_teb(tid))}});
    });

    s.get("/api/threads/count", [](const HttpRequest&) -> HttpResponse {
        THREADLIST tl{};
        DbgGetThreadList(&tl);
        int count = tl.count;
        if (tl.list) BridgeFree(tl.list);
        return HttpResponse::ok({{"count", count}});
    });

    s.get("/api/threads/get", [](const HttpRequest& req) -> HttpResponse {
        DWORD tid = (DWORD)atoi(req.params.at("tid").c_str());
        THREADLIST tl{};
        DbgGetThreadList(&tl);
        json result;
        for (int i = 0; i < tl.count; i++) {
            if (tl.list[i].BasicInfo.ThreadId == tid) {
                result = {{"tid", tid}, {"cip", addr_hex(tl.list[i].ThreadCip)},
                    {"start", addr_hex(tl.list[i].BasicInfo.ThreadStartAddress)},
                    {"suspend_count", tl.list[i].SuspendCount}, {"name", tl.list[i].BasicInfo.threadName}};
                break;
            }
        }
        if (tl.list) BridgeFree(tl.list);
        return result.is_null() ? HttpResponse::error("Thread not found") : HttpResponse::ok(result);
    });

    s.get("/api/threads/name", [](const HttpRequest& req) -> HttpResponse {
        auto funcs = DbgFunctions();
        DWORD tid = (DWORD)atoi(req.params.at("tid").c_str());
        char name[256] = {};
        if (funcs) funcs->ThreadGetName(tid, name);
        return HttpResponse::ok({{"tid", tid}, {"name", name}});
    });
}
