// packet-forward · x86_64 引导入口（0.1.3，安全模式）
//
// 背景（0.1.2 的教训）：
//   · 0.1.1 只做过普通 dlopen（被 bionic 以 ABI 不匹配拒绝），引导入口本身是好的；
//   · 0.1.2 在 postAppSpecialize 里直接调 NativeBridgeLoadLibraryExt / android_dlopen_ext
//     去加载 arm64 payload，**破坏了本进程的 native bridge 命名空间状态**，导致随后游戏
//     加载 ACE 的 libtersafe2.so 时报
//       UnsatisfiedLinkError: library "liblog.so" not found ... in namespace clns-7
//     游戏每次启动必崩。
//
// 0.1.3 的原则：
//   1) **绝不直接调用 native bridge**（不碰 loadLibrary / android_dlopen_ext / namespace）；
//   2) 启动路径上什么都不做（不加载、不 hook、不碰 linker），保证游戏能正常起来；
//   3) 延迟 20 秒（此时 ACE / il2cpp 都已经加载完）后，用 **ART 自己的加载入口**
//      java.lang.Runtime.load0(appClass, path) 试加载 payload —— 这条路径就是游戏加载
//      自己的 arm64 .so 的路径，命名空间由 ART 管理，失败只会抛异常，不会污染 linker 状态；
//   4) 失败只打印异常信息并放弃（不重试、不换路径死循环）。
//
// payload 侧（arm64 libpf.so）：构造函数看到 PF_PKG 就自启动，不依赖任何 trampoline。
#include "zygisk.hpp"

#include <android/log.h>
#include <jni.h>
#include <pthread.h>
#include <unistd.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#define BLOGI(...) __android_log_print(ANDROID_LOG_INFO, "PFBOOT", __VA_ARGS__)
#define BLOGW(...) __android_log_print(ANDROID_LOG_WARN, "PFBOOT", __VA_ARGS__)
#define BLOGE(...) __android_log_print(ANDROID_LOG_ERROR, "PFBOOT", __VA_ARGS__)

using zygisk::AppSpecializeArgs;

namespace {

const char* kPackages[] = {"com.bilibili.umamusu"};

// 候选路径：第 2 个是“旧版原生库目录”，部分 ROM 会把它放进 classloader 命名空间白名单
const char* kPayloadPaths[] = {
    "/data/data/%s/arm64-v8a.so",
    "/data/data/%s/lib/arm64/arm64-v8a.so",
};

char g_pkg[128] = {0};
JavaVM* g_vm = nullptr;
bool g_started = false;
int g_delay_s = 20;

// 打印并清掉当前线程挂起的 Java 异常（不抛出，不影响游戏）
void log_and_clear_exception(JNIEnv* env, const char* what) {
    if (!env->ExceptionCheck()) return;
    jthrowable ex = env->ExceptionOccurred();
    env->ExceptionClear();
    jclass cls = env->GetObjectClass(ex);
    jmethodID to_string = env->GetMethodID(cls, "toString", "()Ljava/lang/String;");
    jstring msg = to_string ? static_cast<jstring>(env->CallObjectMethod(ex, to_string)) : nullptr;
    const char* cmsg = msg ? env->GetStringUTFChars(msg, nullptr) : nullptr;
    BLOGE("%s failed: %s", what, cmsg ? cmsg : "(no message)");
    if (cmsg) env->ReleaseStringUTFChars(msg, cmsg);
    if (msg) env->DeleteLocalRef(msg);
    env->DeleteLocalRef(cls);
    env->DeleteLocalRef(ex);
}

// 用 ART 的入口加载：Runtime.load0(appClass, path)
// appClass 用 ActivityThread.currentApplication().getClass()，这样 ART 会使用
// 应用自己的 ClassLoader（也就是 clns-* 命名空间），与游戏加载 libil2cpp 完全同一条路。
bool try_load_with_art(JNIEnv* env, const char* path) {
    jclass at_cls = env->FindClass("android/app/ActivityThread");
    if (!at_cls) { log_and_clear_exception(env, "FindClass(ActivityThread)"); return false; }
    jmethodID current_app = env->GetStaticMethodID(at_cls, "currentApplication",
                                                   "()Landroid/app/Application;");
    if (!current_app) { log_and_clear_exception(env, "GetStaticMethodID(currentApplication)"); return false; }
    jobject app = env->CallStaticObjectMethod(at_cls, current_app);
    if (env->ExceptionCheck() || !app) {
        log_and_clear_exception(env, "currentApplication()");
        BLOGW("no Application object yet; skip ART load");
        return false;
    }
    jclass app_cls = env->GetObjectClass(app);

    jclass rt_cls = env->FindClass("java/lang/Runtime");
    jmethodID get_runtime = env->GetStaticMethodID(rt_cls, "getRuntime", "()Ljava/lang/Runtime;");
    jobject runtime = env->CallStaticObjectMethod(rt_cls, get_runtime);
    jmethodID load0 = env->GetMethodID(rt_cls, "load0", "(Ljava/lang/Class;Ljava/lang/String;)V");
    if (!load0) {
        log_and_clear_exception(env, "GetMethodID(Runtime.load0)");
        return false;
    }

    jstring jpath = env->NewStringUTF(path);
    BLOGI("ART load0(appClass=%p, %s)", app_cls, path);
    env->CallVoidMethod(runtime, load0, app_cls, jpath);
    bool ok = !env->ExceptionCheck();
    if (!ok) log_and_clear_exception(env, "Runtime.load0");
    env->DeleteLocalRef(jpath);
    env->DeleteLocalRef(app_cls);
    env->DeleteLocalRef(app);
    env->DeleteLocalRef(rt_cls);
    env->DeleteLocalRef(runtime);
    env->DeleteLocalRef(at_cls);
    return ok;
}

void* loader_thread(void*) {
    if (g_delay_s > 0) sleep(static_cast<unsigned>(g_delay_s));

    JavaVM* vm = g_vm;
    if (!vm) { BLOGE("no JavaVM (onLoad not called?)"); return nullptr; }
    JNIEnv* env = nullptr;
    bool attached = false;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        if (vm->AttachCurrentThread(&env, nullptr) != JNI_OK) {
            BLOGE("AttachCurrentThread failed");
            return nullptr;
        }
        attached = true;
    }

    char path[256];
    for (const char* fmt : kPayloadPaths) {
        snprintf(path, sizeof(path), fmt, g_pkg);
        if (access(path, R_OK) != 0) {
            BLOGW("payload not readable: %s", path);
            continue;
        }
        if (try_load_with_art(env, path)) {
            BLOGI("payload loaded via ART: %s", path);
            break;
        }
    }

    if (attached) vm->DetachCurrentThread();
    return nullptr;
}

class Boot : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api* /*api*/, JNIEnv* env) override {
        env_ = env;
        if (env) env->GetJavaVM(&g_vm);   // VM 指针进程内长期有效
    }

    void preAppSpecialize(AppSpecializeArgs* args) override {
        if (!args || !args->nice_name || !env_) return;
        const char* name = env_->GetStringUTFChars(args->nice_name, nullptr);
        if (!name) return;
        for (const char* p : kPackages) {
            if (strcmp(name, p) == 0) {
                snprintf(g_pkg, sizeof(g_pkg), "%s", p);
                matched_ = true;
                break;
            }
        }
        env_->ReleaseStringUTFChars(args->nice_name, name);
        if (matched_) BLOGI("detect package: %s", g_pkg);
    }

    void postAppSpecialize(const AppSpecializeArgs*) override {
        if (!matched_ || g_started) return;
        g_started = true;
        // 把包名带给 arm64 payload（它的构造函数看到 PF_PKG 就会自启动）。
        // 注意：只设环境变量，不做任何加载/linker 操作。
        setenv("PF_PKG", g_pkg, 1);
        BLOGI("safe mode: 不触碰 native bridge；%d s 后尝试 ART 加载", g_delay_s);
        pthread_t t;
        if (pthread_create(&t, nullptr, loader_thread, nullptr) == 0) {
            pthread_detach(t);
        } else {
            BLOGE("pthread_create failed");
        }
    }

private:
    JNIEnv* env_ = nullptr;
    bool matched_ = false;
};

}  // namespace

REGISTER_ZYGISK_MODULE(Boot)
