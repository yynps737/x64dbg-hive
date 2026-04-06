// process_handler.cpp - Process info, command line
#include "../common.h"
#include "../http/http_server.h"
#include "../bridge/bridge_executor.h"

void register_process_routes(HttpServer& s)
{
    s.get("/api/process/info", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        auto funcs = DbgFunctions();
        json info = {
            {"debugging", b.is_debugging()},
            {"running", b.is_running()},
            {"pid", b.is_debugging() ? (int)b.get_pid() : 0},
            {"tid", b.is_debugging() ? (int)b.get_tid() : 0},
        };
        if (funcs) {
            info["elevated"] = funcs->IsProcessElevated();
            info["dep_enabled"] = funcs->IsDepEnabled();

            char cmdline[4096] = {};
            size_t sz = sizeof(cmdline);
            if (funcs->GetCmdline(cmdline, &sz))
                info["cmdline"] = cmdline;
        }
        if (b.is_debugging()) {
            info["peb"] = addr_hex(b.get_peb(b.get_pid()));
            info["entry"] = addr_hex(b.eval("mod.entry(mod.main())"));
            char modname[256] = {};
            b.get_module(b.eval("mod.main()"), modname);
            info["module"] = modname;
        }
        return HttpResponse::ok(info);
    });

    s.get("/api/process/cmdline", [](const HttpRequest&) -> HttpResponse {
        auto funcs = DbgFunctions();
        if (!funcs) return HttpResponse::error("No DbgFunctions");
        char cmdline[4096] = {};
        size_t sz = sizeof(cmdline);
        funcs->GetCmdline(cmdline, &sz);
        return HttpResponse::ok({{"cmdline", cmdline}});
    });

    s.post("/api/process/set_cmdline", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        std::string cmdline = body.at("cmdline");
        auto funcs = DbgFunctions();
        bool ok = funcs && funcs->SetCmdline(cmdline.c_str());
        return ok ? HttpResponse::ok({{"cmdline", cmdline}})
                  : HttpResponse::error("Failed to set command line");
    });

    s.get("/api/process/version", [](const HttpRequest&) -> HttpResponse {
        int ver = BridgeGetDbgVersion();
        return HttpResponse::ok({{"version", ver}});
    });

    s.get("/api/process/elevated", [](const HttpRequest&) -> HttpResponse {
        auto funcs = DbgFunctions();
        return HttpResponse::ok({{"elevated", funcs ? funcs->IsProcessElevated() : false}});
    });

    s.get("/api/process/details", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        auto funcs = DbgFunctions();
        json info = {{"debugging", b.is_debugging()}, {"pid", b.is_debugging() ? (int)b.get_pid() : 0}};
        if (b.is_debugging()) {
            info["peb"] = addr_hex(b.get_peb(b.get_pid()));
            info["entry"] = addr_hex(b.eval("mod.entry(mod.main())"));
            info["base"] = addr_hex(b.eval("mod.main()"));
            char mod[256] = {};
            b.get_module(b.eval("mod.main()"), mod);
            info["module"] = mod;
        }
        if (funcs) {
            info["elevated"] = funcs->IsProcessElevated();
            info["dep"] = funcs->IsDepEnabled();
            char cmdline[4096] = {};
            size_t sz = sizeof(cmdline);
            if (funcs->GetCmdline(cmdline, &sz)) info["cmdline"] = cmdline;
        }
        return HttpResponse::ok(info);
    });

    s.get("/api/process/dbversion", [](const HttpRequest&) -> HttpResponse {
        return HttpResponse::ok({{"version", BridgeGetDbgVersion()}});
    });
}
