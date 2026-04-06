// gui_thread.h - Execute ANY code on x64dbg's GUI/main thread safely
//
// MUST be included AFTER common.h (needs bridgemain.h for GuiExecuteOnGuiThreadEx)

#pragma once

#include <functional>
#include <mutex>
#include <condition_variable>

// bridgemain.h must already be included (via common.h)
// It provides: GuiExecuteOnGuiThreadEx, GUICALLBACKEX

namespace detail {

struct ExecContext
{
    std::function<void()> fn;
    std::mutex mtx;
    std::condition_variable cv;
    bool done = false;
};

inline void __cdecl gui_exec_callback(void* userdata)
{
    auto* ctx = (ExecContext*)userdata;
    ctx->fn();
    {
        std::lock_guard<std::mutex> lock(ctx->mtx);
        ctx->done = true;
    }
    ctx->cv.notify_one();
}

} // namespace detail

// Execute a function on the GUI thread and wait for result.
template<typename T, typename Fn>
T gui_exec(Fn&& fn)
{
    T result{};
    detail::ExecContext ctx;
    ctx.fn = [&]() { result = fn(); };

    GuiExecuteOnGuiThreadEx(detail::gui_exec_callback, &ctx);

    std::unique_lock<std::mutex> lock(ctx.mtx);
    ctx.cv.wait(lock, [&]() { return ctx.done; });

    return result;
}

// Specialization for void return type
template<typename Fn>
void gui_exec_void(Fn&& fn)
{
    detail::ExecContext ctx;
    ctx.fn = [&]() { fn(); };

    GuiExecuteOnGuiThreadEx(detail::gui_exec_callback, &ctx);

    std::unique_lock<std::mutex> lock(ctx.mtx);
    ctx.cv.wait(lock, [&]() { return ctx.done; });
}
