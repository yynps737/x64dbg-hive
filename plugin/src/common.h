// common.h - Shared includes and types for x64dbg-hive plugin
#pragma once

// CRITICAL ORDER:
// 1. winsock2 MUST come before windows.h (which bridgemain.h includes)
// 2. nlohmann/json after standard headers

#include <winsock2.h>
#include <ws2tcpip.h>

// Standard library
#include <string>
#include <vector>
#include <functional>
#include <unordered_map>
#include <mutex>
#include <cstdint>
#include <sstream>

// nlohmann/json
#include <nlohmann/json.hpp>
using json = nlohmann::json;

// x64dbg SDK (bridgemain.h will include Windows.h internally)
#include <bridgemain.h>
#include <_plugins.h>

// Utility: format address as hex string
inline std::string addr_hex(duint addr)
{
    char buf[32];
    snprintf(buf, sizeof(buf), "0x%llX", (unsigned long long)addr);
    return buf;
}

// Utility: parse address from string
inline duint parse_addr(const std::string& s)
{
    return (duint)strtoull(s.c_str(), nullptr, 0);
}
