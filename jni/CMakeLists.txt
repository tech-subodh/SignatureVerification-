cmake_minimum_required(VERSION 3.18.1)
project(sigguard LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(sigguard SHARED
    native-lib.cpp
)

target_compile_options(sigguard PRIVATE
    -O3
    -fvisibility=hidden
    -fvisibility-inlines-hidden
    -ffunction-sections
    -fdata-sections
    -fno-rtti
    -Wall
    -Wextra
)

target_link_options(sigguard PRIVATE
    -Wl,-z,max-page-size=16384
    -Wl,--gc-sections
    -Wl,-s
    -Wl,--exclude-libs,ALL
)
