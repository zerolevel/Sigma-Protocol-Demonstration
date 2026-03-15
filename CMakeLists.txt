cmake_minimum_required(VERSION 3.16)
project(sigma_protocol_demo LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(demo
    src/main.cpp
)

target_compile_options(demo PRIVATE
    -Wall
    -Wextra
    -Wpedantic
)
