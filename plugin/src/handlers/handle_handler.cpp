// handle_handler.cpp - OS handle/TCP/window/heap enumeration
#include "../common.h"
#include "../http/http_server.h"
#include "../bridge/bridge_executor.h"

void register_handle_routes(HttpServer& s)
{
    s.get("/api/handles/list", [](const HttpRequest&) -> HttpResponse {
        auto funcs = DbgFunctions();
        if (!funcs) return HttpResponse::error("No DbgFunctions");
        ListInfo handles{};
        if (!funcs->EnumHandles(&handles))
            return HttpResponse::ok({{"handles", json::array()}});
        json result = json::array();
        auto* data = (HANDLEINFO*)handles.data;
        for (int i = 0; i < handles.count && i < 500; i++) {
            char name[256] = {}, type[256] = {};
            funcs->GetHandleName(data[i].Handle, name, sizeof(name), type, sizeof(type));
            result.push_back({
                {"handle", addr_hex(data[i].Handle)},
                {"type_number", data[i].TypeNumber},
                {"granted_access", data[i].GrantedAccess},
                {"name", name}, {"type", type},
            });
        }
        if (handles.data) BridgeFree(handles.data);
        return HttpResponse::ok({{"handles", result}, {"count", handles.count}});
    });

    s.get("/api/handles/tcp", [](const HttpRequest&) -> HttpResponse {
        auto funcs = DbgFunctions();
        if (!funcs) return HttpResponse::error("No DbgFunctions");
        ListInfo conns{};
        if (!funcs->EnumTcpConnections(&conns))
            return HttpResponse::ok({{"connections", json::array()}});
        json result = json::array();
        auto* data = (TCPCONNECTIONINFO*)conns.data;
        for (int i = 0; i < conns.count; i++) {
            result.push_back({
                {"local_address", data[i].LocalAddress}, {"local_port", data[i].LocalPort},
                {"remote_address", data[i].RemoteAddress}, {"remote_port", data[i].RemotePort},
                {"state", data[i].StateText},
            });
        }
        if (conns.data) BridgeFree(conns.data);
        return HttpResponse::ok({{"connections", result}});
    });

    s.get("/api/handles/windows", [](const HttpRequest&) -> HttpResponse {
        auto funcs = DbgFunctions();
        if (!funcs) return HttpResponse::error("No DbgFunctions");
        ListInfo windows{};
        if (!funcs->EnumWindows(&windows))
            return HttpResponse::ok({{"windows", json::array()}});
        json result = json::array();
        auto* data = (WINDOW_INFO*)windows.data;
        for (int i = 0; i < windows.count && i < 100; i++) {
            result.push_back({
                {"handle", addr_hex((duint)data[i].handle)},
                {"title", data[i].windowTitle},
                {"class", data[i].windowClass},
                {"enabled", (bool)data[i].enabled},
                {"style", data[i].style},
            });
        }
        if (windows.data) BridgeFree(windows.data);
        return HttpResponse::ok({{"windows", result}});
    });

    s.get("/api/handles/heaps", [](const HttpRequest&) -> HttpResponse {
        auto funcs = DbgFunctions();
        if (!funcs) return HttpResponse::error("No DbgFunctions");
        ListInfo heaps{};
        if (!funcs->EnumHeaps(&heaps))
            return HttpResponse::ok({{"heaps", json::array()}});
        json result = json::array();
        auto* data = (HEAPINFO*)heaps.data;
        for (int i = 0; i < heaps.count; i++) {
            result.push_back({
                {"address", addr_hex(data[i].addr)},
                {"size", data[i].size},
                {"flags", data[i].flags},
            });
        }
        if (heaps.data) BridgeFree(heaps.data);
        return HttpResponse::ok({{"heaps", result}});
    });

    s.get("/api/handles/get", [](const HttpRequest& req) -> HttpResponse {
        auto funcs = DbgFunctions();
        if (!funcs) return HttpResponse::error("No DbgFunctions");
        duint handle = parse_addr(req.params.at("handle"));
        char name[256] = {}, type[256] = {};
        funcs->GetHandleName(handle, name, sizeof(name), type, sizeof(type));
        return HttpResponse::ok({{"handle", addr_hex(handle)}, {"name", name}, {"type", type}});
    });

    s.post("/api/handles/close", [](const HttpRequest& req) -> HttpResponse {
        auto body = json::parse(req.body);
        duint handle = parse_addr(body.at("handle"));
        std::string cmd = "handleclose " + addr_hex(handle);
        get_bridge().exec_cmd(cmd);
        return HttpResponse::ok({{"closed", addr_hex(handle)}});
    });
}
