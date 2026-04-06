// register_handler.cpp - Register read/write: all, specific, flags, set
#include "../common.h"
#include "../http/http_server.h"
#include "../bridge/bridge_executor.h"

void register_register_routes(HttpServer& s)
{
    s.get("/api/registers/all", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.require_paused()) return HttpResponse::error("Must be paused");

        json regs;
        const char* gp[] = {"rax","rbx","rcx","rdx","rsi","rdi","rsp","rbp",
                            "r8","r9","r10","r11","r12","r13","r14","r15","rip"};
        for (auto r : gp) regs[r] = addr_hex(b.eval(r));

        // Flags
        regs["rflags"] = addr_hex(b.eval("rflags"));
        regs["zf"] = (int)b.eval("zf");
        regs["cf"] = (int)b.eval("cf");
        regs["sf"] = (int)b.eval("sf");
        regs["of"] = (int)b.eval("of");
        regs["pf"] = (int)b.eval("pf");
        regs["af"] = (int)b.eval("af");
        regs["df"] = (int)b.eval("df");
        regs["tf"] = (int)b.eval("tf");

        // Segment
        const char* seg[] = {"gs","fs","es","ds","cs","ss"};
        for (auto r : seg) regs[r] = addr_hex(b.eval(r));

        return HttpResponse::ok(regs);
    });

    s.get("/api/registers/get", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.require_paused()) return HttpResponse::error("Must be paused");
        std::string name = req.params.count("name") ? req.params.at("name") : "rip";
        if (!b.is_valid_expr(name)) return HttpResponse::error("Invalid register: " + name);
        return HttpResponse::ok({{"name", name}, {"value", addr_hex(b.eval(name))}});
    });

    s.post("/api/registers/set", [](const HttpRequest& req) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.require_paused()) return HttpResponse::error("Must be paused");
        auto body = json::parse(req.body);
        std::string name = body.at("name");
        std::string value = body.at("value");
        std::string cmd = name + "=" + value;
        bool ok = b.exec_cmd(cmd);
        return ok ? HttpResponse::ok({{"name", name}, {"value", addr_hex(b.eval(name))}})
                  : HttpResponse::error("Failed to set register");
    });

    s.get("/api/registers/flags", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.require_paused()) return HttpResponse::error("Must be paused");
        return HttpResponse::ok({
            {"zf", (int)b.eval("zf")}, {"cf", (int)b.eval("cf")},
            {"sf", (int)b.eval("sf")}, {"of", (int)b.eval("of")},
            {"pf", (int)b.eval("pf")}, {"af", (int)b.eval("af")},
            {"df", (int)b.eval("df")}, {"tf", (int)b.eval("tf")},
            {"if", (int)b.eval("if_")},
        });
    });

    s.get("/api/registers/avx512", [](const HttpRequest&) -> HttpResponse {
        auto& b = get_bridge();
        if (!b.require_paused()) return HttpResponse::error("Must be paused");
        json xmm = json::object();
        for (int i = 0; i < 16; i++) {
            std::string name = "xmm" + std::to_string(i);
            xmm[name] = addr_hex(b.eval(name));
        }
        return HttpResponse::ok({{"xmm", xmm}});
    });
}
