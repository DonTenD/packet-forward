#pragma once
#include <android/log.h>
#include <cstdarg>
#include <cstdio>

namespace pf {
inline void logf(int prio, const char* fmt, ...) {
    char buf[1024];
    va_list ap; va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    __android_log_print(prio, "PF", "%s", buf);
}
}  // namespace pf

#define LOGI(...) ::pf::logf(ANDROID_LOG_INFO,  __VA_ARGS__)
#define LOGW(...) ::pf::logf(ANDROID_LOG_WARN,  __VA_ARGS__)
#define LOGE(...) ::pf::logf(ANDROID_LOG_ERROR, __VA_ARGS__)
