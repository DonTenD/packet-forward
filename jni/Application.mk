APP_ABI := arm64-v8a x86_64
APP_PLATFORM := android-24
APP_STL := c++_static
APP_CPPFLAGS := -std=c++17 -fno-exceptions -fno-rtti -fvisibility=hidden -O2 -Wall -Wextra -Wno-unused-parameter
APP_LDFLAGS := -Wl,--gc-sections
