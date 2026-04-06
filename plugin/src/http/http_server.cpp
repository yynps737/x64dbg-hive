// http_server.cpp - Lightweight HTTP server
#include "http_server.h"
#include "../bridge/gui_thread.h"  // needs bridgemain.h from common.h (via http_server.h)
#include <thread>

#pragma comment(lib, "ws2_32.lib")

static HttpServer g_server;
HttpServer& get_server() { return g_server; }

void HttpServer::get(const std::string& path, RouteHandler handler)
{
    std::lock_guard<std::mutex> lock(routes_mutex_);
    routes_.push_back({"GET", path, std::move(handler)});
}

void HttpServer::post(const std::string& path, RouteHandler handler)
{
    std::lock_guard<std::mutex> lock(routes_mutex_);
    routes_.push_back({"POST", path, std::move(handler)});
}

bool HttpServer::start(const std::string& host, int port)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return false;

    listen_socket_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_socket_ == INVALID_SOCKET) return false;

    // Allow reuse
    int opt = 1;
    setsockopt(listen_socket_, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((u_short)port);
    addr.sin_addr.s_addr = inet_addr(host.c_str());

    if (bind(listen_socket_, (sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR)
    {
        closesocket(listen_socket_);
        return false;
    }

    if (listen(listen_socket_, SOMAXCONN) == SOCKET_ERROR)
    {
        closesocket(listen_socket_);
        return false;
    }

    port_ = port;
    running_ = true;

    std::thread([this]() { server_thread(); }).detach();
    return true;
}

void HttpServer::stop()
{
    running_ = false;
    if (listen_socket_ != INVALID_SOCKET)
    {
        closesocket(listen_socket_);
        listen_socket_ = INVALID_SOCKET;
    }
}

void HttpServer::server_thread()
{
    while (running_)
    {
        // Set timeout so we can check running_ periodically
        fd_set readfds;
        FD_ZERO(&readfds);
        FD_SET(listen_socket_, &readfds);
        timeval tv = {1, 0}; // 1 second timeout

        int sel = select(0, &readfds, nullptr, nullptr, &tv);
        if (sel <= 0) continue;

        SOCKET client = accept(listen_socket_, nullptr, nullptr);
        if (client == INVALID_SOCKET) continue;

        // Handle in thread
        std::thread([this, client]() { handle_connection(client); }).detach();
    }
}

void HttpServer::handle_connection(SOCKET client)
{
    // Read request (max 1MB)
    std::string raw;
    char buf[8192];
    int total = 0;

    // Read headers first
    while (true)
    {
        int n = recv(client, buf, sizeof(buf) - 1, 0);
        if (n <= 0) break;
        buf[n] = 0;
        raw += buf;
        total += n;

        // Check if we have complete headers
        auto header_end = raw.find("\r\n\r\n");
        if (header_end != std::string::npos)
        {
            // Check Content-Length for body
            auto cl_pos = raw.find("Content-Length: ");
            if (cl_pos != std::string::npos)
            {
                int content_len = atoi(raw.c_str() + cl_pos + 16);
                int body_received = (int)raw.size() - (int)header_end - 4;
                while (body_received < content_len && total < 1048576)
                {
                    n = recv(client, buf, sizeof(buf) - 1, 0);
                    if (n <= 0) break;
                    buf[n] = 0;
                    raw += buf;
                    total += n;
                    body_received += n;
                }
            }
            break;
        }

        if (total > 1048576) break; // 1MB limit
    }

    // Parse and dispatch
    try
    {
        HttpRequest req = parse_request(raw);
        HttpResponse resp = dispatch(req);
        std::string response_str = build_response(resp);
        send(client, response_str.c_str(), (int)response_str.size(), 0);
    }
    catch (...)
    {
        _plugin_logprintf("[x64dbg-hive] Exception in connection handler\n");
        const char* err = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n";
        send(client, err, (int)strlen(err), 0);
    }
    closesocket(client);
}

HttpRequest HttpServer::parse_request(const std::string& raw)
{
    HttpRequest req;
    if (raw.empty()) return req;

    // Parse first line: "GET /path?query HTTP/1.1"
    auto first_line_end = raw.find("\r\n");
    std::string first_line = raw.substr(0, first_line_end);

    auto sp1 = first_line.find(' ');
    auto sp2 = first_line.find(' ', sp1 + 1);

    req.method = first_line.substr(0, sp1);
    std::string full_path = first_line.substr(sp1 + 1, sp2 - sp1 - 1);

    // Split path and query
    auto qpos = full_path.find('?');
    if (qpos != std::string::npos)
    {
        req.path = full_path.substr(0, qpos);
        std::string query = full_path.substr(qpos + 1);
        // Parse query params
        std::istringstream qs(query);
        std::string param;
        while (std::getline(qs, param, '&'))
        {
            auto eq = param.find('=');
            if (eq != std::string::npos)
                req.params[param.substr(0, eq)] = param.substr(eq + 1);
        }
    }
    else
    {
        req.path = full_path;
    }

    // Extract body
    auto body_start = raw.find("\r\n\r\n");
    if (body_start != std::string::npos)
        req.body = raw.substr(body_start + 4);

    return req;
}

HttpResponse HttpServer::dispatch(const HttpRequest& req)
{
    std::lock_guard<std::mutex> lock(routes_mutex_);

    for (auto& route : routes_)
    {
        if (route.method == req.method && route.path == req.path)
        {
            _plugin_logprintf("[x64dbg-hive] %s %s\n", req.method.c_str(), req.path.c_str());
            try
            {
                return route.handler(req);
            }
            catch (const json::exception& e)
            {
                return HttpResponse::error(std::string("JSON error: ") + e.what(), 400);
            }
            catch (const std::exception& e)
            {
                return HttpResponse::error(e.what(), 500);
            }
            catch (...)
            {
                return HttpResponse::error("Unknown exception in handler", 500);
            }
        }
    }

    return HttpResponse::error("Not found: " + req.method + " " + req.path, 404);
}

std::string HttpServer::build_response(const HttpResponse& resp)
{
    std::string body = resp.data.dump();

    std::string response;
    response += "HTTP/1.1 " + std::to_string(resp.status) + " OK\r\n";
    response += "Content-Type: application/json\r\n";
    response += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    response += "Access-Control-Allow-Origin: *\r\n";
    response += "Connection: close\r\n";
    response += "\r\n";
    response += body;
    return response;
}
