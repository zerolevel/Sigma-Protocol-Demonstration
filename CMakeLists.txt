cmake_minimum_required(VERSION 3.16)
project(sigma_protocol_demo LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

enable_testing()

add_library(sigma_protocol
    src/sigma_protocol.cpp
)

target_include_directories(sigma_protocol PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_compile_options(sigma_protocol PRIVATE
    -Wall
    -Wextra
    -Wpedantic
)

add_executable(demo
    src/main.cpp
)

target_link_libraries(demo PRIVATE sigma_protocol)

target_compile_options(demo PRIVATE
    -Wall
    -Wextra
    -Wpedantic
)

add_executable(test_sigma
    tests/test_sigma.cpp
)

target_link_libraries(test_sigma PRIVATE sigma_protocol)

target_compile_options(test_sigma PRIVATE
    -Wall
    -Wextra
    -Wpedantic
)

add_test(NAME sigma_protocol_tests COMMAND test_sigma)
