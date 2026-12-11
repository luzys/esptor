cmake_minimum_required(VERSION 3.16)

# wolfSSL membutuhkan flag ini agar menggunakan user_settings.h
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -DWOLFSSL_USER_SETTINGS")

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(esptor)
