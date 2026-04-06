// bridge_executor.cpp
#include "bridge_executor.h"

static BridgeExecutor g_bridge;

BridgeExecutor& get_bridge()
{
    return g_bridge;
}
