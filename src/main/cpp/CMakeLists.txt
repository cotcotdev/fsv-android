cmake_minimum_required(VERSION 3.18)
project(fsv_auth C)
add_library(fsv-auth SHARED fsv_auth.c)
target_link_libraries(fsv-auth dl)
