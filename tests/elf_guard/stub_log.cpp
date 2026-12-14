// Phase B.3 测试替身：__android_log_print 的主机实现（默认静默，PF_STUB_LOG=1 时打到 stderr）
#include <android/log.h>

#include <cstdarg>
#include <cstdio>
#include <cstdlib>

extern "C" int __android_log_print(int /*prio*/, const char* tag, const char* fmt, ...) {
    if (const char* on = getenv("PF_STUB_LOG")) {
        if (on[0] == '1') {
            va_list ap;
            va_start(ap, fmt);
            fprintf(stderr, "[stub:%s] ", tag ? tag : "?");
            vfprintf(stderr, fmt, ap);
            va_end(ap);
            fputc('\n', stderr);
        }
    }
    return 0;
}
