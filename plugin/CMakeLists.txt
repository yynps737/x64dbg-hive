cmake_minimum_required(VERSION 3.20)
project(x64dbg_hive VERSION 0.1.0)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# x64dbg Plugin SDK path — set X64DBG_SDK or use default
if(NOT DEFINED X64DBG_SDK)
    # Try to find from x64dbg source
    if(DEFINED ENV{X64DBG_SDK})
        set(X64DBG_SDK "$ENV{X64DBG_SDK}")
    else()
        set(X64DBG_SDK "D:/tool/x64dbg/pluginsdk")
    endif()
endif()

message(STATUS "x64dbg SDK: ${X64DBG_SDK}")

# nlohmann/json
include(FetchContent)
FetchContent_Declare(json URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz)
FetchContent_MakeAvailable(json)

# Plugin sources
set(PLUGIN_SOURCES
    src/plugin_main.cpp
    src/http/http_server.cpp
    src/bridge/bridge_executor.cpp
    src/handlers/debug_handler.cpp
    src/handlers/register_handler.cpp
    src/handlers/memory_handler.cpp
    src/handlers/disasm_handler.cpp
    src/handlers/breakpoint_handler.cpp
    src/handlers/thread_handler.cpp
    src/handlers/module_handler.cpp
    src/handlers/stack_handler.cpp
    src/handlers/symbol_handler.cpp
    src/handlers/search_handler.cpp
    src/handlers/analysis_handler.cpp
    src/handlers/patch_handler.cpp
    src/handlers/tracing_handler.cpp
    src/handlers/exception_handler.cpp
    src/handlers/handle_handler.cpp
    src/handlers/antidebug_handler.cpp
    src/handlers/controlflow_handler.cpp
    src/handlers/command_handler.cpp
    src/handlers/process_handler.cpp
    src/handlers/dumping_handler.cpp
)

# 64-bit plugin
add_library(x64dbg_hive SHARED ${PLUGIN_SOURCES})
target_include_directories(x64dbg_hive PRIVATE
    ${X64DBG_SDK}
    ${X64DBG_SDK}/..
)
target_link_libraries(x64dbg_hive PRIVATE
    nlohmann_json::nlohmann_json
    ws2_32
)
target_compile_definitions(x64dbg_hive PRIVATE _WIN64)

# Link x64dbg import libs
target_link_libraries(x64dbg_hive PRIVATE
    "${X64DBG_SDK}/x64bridge.lib"
    "${X64DBG_SDK}/x64dbg.lib"
)
message(STATUS "Linking x64dbg libs from ${X64DBG_SDK}")

# Output as .dp64
set_target_properties(x64dbg_hive PROPERTIES
    SUFFIX ".dp64"
    PREFIX ""
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
)
