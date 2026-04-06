// http_server.h - Lightweight HTTP server for MCP plugin communication
#pragma once

#include "../common.h"

struct HttpRequest
{
    std::string method;  // GET or POST
    std::string path;    // /api/debug/state
    std::string body;    // JSON body for POST
    std::unordered_map<std::string, std::string> params; // query params
};

struct HttpResponse
{
    int status = 200;
    json data;

    static HttpResponse ok(json d) { return {200, {{"success", true}, {"data", d}}}; }
    static HttpResponse error(const std::string& msg, int code = 400) {
        return {code, {{"success", false}, {"error", msg}}};
    }
};

using RouteHandler = std::function<HttpResponse(const HttpRequest&)>;

class HttpServer
{
public:
    void get(const std::string& path, RouteHandler handler);
    void post(const std::string& path, RouteHandler handler);

    bool start(const std::string& host, int port);
    void stop();

    int get_port() const { return port_; }
    int route_count() const { return (int)routes_.size(); }

private:
    void server_thread();
    void handle_connection(SOCKET client);
    HttpRequest parse_request(const std::string& raw);
    HttpResponse dispatch(const HttpRequest& req);
    std::string build_response(const HttpResponse& resp);

    struct Route { std::string method; std::string path; RouteHandler handler; };
    std::vector<Route> routes_;
    SOCKET listen_socket_ = INVALID_SOCKET;
    int port_ = 0;
    bool running_ = false;
    std::mutex routes_mutex_;
};

// Global server instance
HttpServer& get_server();
