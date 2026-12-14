LOCAL_PATH := $(call my-dir)

# ---------------------------------------------------------------------------
# 生产模块：arm64-v8a（真机由 Zygisk 直接加载；模拟器上它同时充当 payload，
# 由 service.sh 拷到 /data/data/<pkg>/arm64-v8a.so，再由 x86_64 引导入口 dlopen）
# ---------------------------------------------------------------------------
ifeq ($(TARGET_ARCH_ABI),arm64-v8a)

include $(CLEAR_VARS)
LOCAL_MODULE    := pf
LOCAL_SRC_FILES := main_zygisk.cpp il2cpp_api.cpp resolve.cpp hook_engine.cpp elf_sym.cpp \
                   base_diag.cpp forward/http.cpp
LOCAL_C_INCLUDES := $(LOCAL_PATH) $(LOCAL_PATH)/forward
LOCAL_LDLIBS    := -llog -landroid
LOCAL_LDFLAGS   := -Wl,-z,max-page-size=16384
# A2 运行时映射诊断（P1.9.2.8）：默认关闭。
#   打开：ndk-build PF_DIAG=1  （仅用于取证构建，不得进发布包）
#   关闭时 base_diag.cpp 为空 TU，ARM64 代码尺寸与行为与未引入时一致。
ifdef PF_DIAG
LOCAL_CPPFLAGS  += -DPF_DIAG_BASE_SELECT=1
endif
include $(BUILD_SHARED_LIBRARY)

endif  # arm64-v8a

# ---------------------------------------------------------------------------
# x86_64 引导入口：只构建 zygisk/x86_64.so。它不解析 il2cpp、不 hook，
# 只负责把 arm64 payload 装进（x86_64 宿主 + arm64 游戏的）进程并调 pf_start()。
# ---------------------------------------------------------------------------
ifeq ($(TARGET_ARCH_ABI),x86_64)

include $(CLEAR_VARS)
LOCAL_MODULE    := pf_boot
LOCAL_SRC_FILES := boot_x86_64.cpp
LOCAL_C_INCLUDES := $(LOCAL_PATH)
LOCAL_CPPFLAGS  := -std=c++17 -O2 -Wall -Wextra -Wno-unused-parameter -fvisibility=hidden
LOCAL_LDLIBS    := -llog -ldl
LOCAL_LDFLAGS   := -Wl,-z,max-page-size=16384
include $(BUILD_SHARED_LIBRARY)

endif  # x86_64
