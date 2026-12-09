cmake_minimum_required(VERSION 3.24)
project(EquipmentNative VERSION 1.3.0 LANGUAGES C CXX)
include(FetchContent)
# json for config files
FetchContent_Declare(json
  GIT_REPOSITORY https://github.com/nlohmann/json.git
  GIT_TAG v3.11.2)
FetchContent_Declare(
  spdlog
  URL https://github.com/gabime/spdlog/archive/refs/tags/v1.12.0.zip
)
CPMAddPackage("gh:fmtlib/fmt#10.1.1")
find_package(OpenSSL 3.0 REQUIRED)
find_package(Threads REQUIRED)
