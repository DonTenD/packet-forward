#pragma once
// Phase B.4 测试替身：struct timeval（winsock2）+ clock_gettime（MinGW 需显式 <time.h>）
#include <time.h>
#include <winsock2.h>
#ifndef PF_STUB_SUSECONDS_T
typedef long suseconds_t;
#define PF_STUB_SUSECONDS_T 1
#endif
