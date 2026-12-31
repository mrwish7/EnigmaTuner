cmake_minimum_required(VERSION 3.20)
project(EnigmaTuner LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

include(FetchContent)
FetchContent_Declare(imgui
  GIT_REPOSITORY https://github.com/ocornut/imgui.git
  GIT_TAG v1.92.9b
  GIT_SHALLOW TRUE)
FetchContent_MakeAvailable(imgui)

find_package(OpenGL REQUIRED)
find_package(Threads REQUIRED)

if(WIN32)
  # Everything is linked statically so EnigmaTuner.exe runs on its own (MSYS2 UCRT64:
  # pacman -S mingw-w64-ucrt-x86_64-{gcc,cmake,ninja,SDL2,libssh2,openssl,zlib}).
  find_package(SDL2 REQUIRED CONFIG)
  set(SDL2_TARGET SDL2::SDL2-static)
  find_library(SSH2_LIB NAMES libssh2.a REQUIRED)
  find_library(SSL_LIB NAMES libssl.a REQUIRED)
  find_library(CRYPTO_LIB NAMES libcrypto.a REQUIRED)
  find_library(Z_LIB NAMES libz.a REQUIRED)
  find_path(SSH2_INCLUDE libssh2.h REQUIRED)
  add_library(ssh2_static INTERFACE)
  target_include_directories(ssh2_static INTERFACE ${SSH2_INCLUDE})
  target_link_libraries(ssh2_static INTERFACE ${SSH2_LIB} ${SSL_LIB} ${CRYPTO_LIB} ${Z_LIB} ws2_32 gdi32 crypt32 bcrypt)
  set(SSH2_TARGET ssh2_static)
else()
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(SDL2 REQUIRED IMPORTED_TARGET sdl2)
  pkg_check_modules(SSH2 REQUIRED IMPORTED_TARGET libssh2)
  set(SDL2_TARGET PkgConfig::SDL2)
  set(SSH2_TARGET PkgConfig::SSH2)
  set(OpenGL_GL_PREFERENCE GLVND)
endif()

add_library(imgui STATIC
  ${imgui_SOURCE_DIR}/imgui.cpp
  ${imgui_SOURCE_DIR}/imgui_draw.cpp
  ${imgui_SOURCE_DIR}/imgui_tables.cpp
  ${imgui_SOURCE_DIR}/imgui_widgets.cpp
  ${imgui_SOURCE_DIR}/backends/imgui_impl_sdl2.cpp
  ${imgui_SOURCE_DIR}/backends/imgui_impl_opengl3.cpp)
target_include_directories(imgui PUBLIC ${imgui_SOURCE_DIR} ${imgui_SOURCE_DIR}/backends)
target_link_libraries(imgui PUBLIC ${SDL2_TARGET} OpenGL::GL ${CMAKE_DL_LIBS})

# The receiver-side helper is compiled into the exe and copied to the box on connect
set(E2TUNE_PY ${CMAKE_SOURCE_DIR}/box/e2tune.py)
set(E2TUNE_H ${CMAKE_BINARY_DIR}/generated/e2tune_py.h)
add_custom_command(OUTPUT ${E2TUNE_H}
  COMMAND ${CMAKE_COMMAND} -DIN=${E2TUNE_PY} -DOUT=${E2TUNE_H} -P ${CMAKE_SOURCE_DIR}/cmake/embed.cmake
  DEPENDS ${E2TUNE_PY} ${CMAKE_SOURCE_DIR}/cmake/embed.cmake
  COMMENT "Embedding box/e2tune.py")

set(SOURCES
  src/main.cpp
  src/cli.cpp
  src/app/config.cpp
  src/app/app.cpp
  src/net/sock.cpp
  src/net/udp_out.cpp
  src/net/tcp_server.cpp
  src/ssh/ssh_channel.cpp
  src/box/receiver.cpp
  src/ts/section.cpp
  src/ts/psi.cpp
  src/ts/mpe.cpp
  src/ts/sniff.cpp
  src/ip/rtp.cpp
  src/ip/ip_streams.cpp
  src/dab/na2ni.cpp
  src/dab/v11.cpp
  src/dab/eti.cpp
  src/dab/edi.cpp
  src/dab/eti_output.cpp
  src/core/mux.cpp
  src/ui/theme.cpp
  src/ui/widgets.cpp
  src/ui/panels.cpp
  ${E2TUNE_H})

# Version shown in the window title and the exe's properties; release builds pass the git tag
# (-DENIGMATUNER_VERSION=1.2.3). 1 and 1.2 are accepted (missing parts are 0), as are suffixes
# such as 1.2.3-beta.
set(ENIGMATUNER_VERSION "0.1.0" CACHE STRING "EnigmaTuner version (x, x.y or x.y.z)")
string(REGEX MATCH "^([0-9]+)(\\.([0-9]+))?(\\.([0-9]+))?" _ver_ok "${ENIGMATUNER_VERSION}")
if(_ver_ok)
  set(VER_MAJOR ${CMAKE_MATCH_1})
  set(VER_MINOR 0)
  set(VER_PATCH 0)
  if(CMAKE_MATCH_3)
    set(VER_MINOR ${CMAKE_MATCH_3})
  endif()
  if(CMAKE_MATCH_5)
    set(VER_PATCH ${CMAKE_MATCH_5})
  endif()
else()
  message(FATAL_ERROR "ENIGMATUNER_VERSION must start with a number (x, x.y or x.y.z), got '${ENIGMATUNER_VERSION}'")
endif()

if(WIN32)
  enable_language(RC)
  set(ICON_PATH ${CMAKE_SOURCE_DIR}/assets/icon.ico)
  configure_file(assets/EnigmaTuner.rc.in ${CMAKE_BINARY_DIR}/generated/EnigmaTuner.rc @ONLY)
  list(APPEND SOURCES ${CMAKE_BINARY_DIR}/generated/EnigmaTuner.rc) # icon + version info
endif()
add_executable(EnigmaTuner ${SOURCES})
target_include_directories(EnigmaTuner PRIVATE src ${CMAKE_BINARY_DIR}/generated)
target_compile_definitions(EnigmaTuner PRIVATE ENIGMATUNER_VERSION="${ENIGMATUNER_VERSION}")
target_compile_options(EnigmaTuner PRIVATE -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers)
target_link_libraries(EnigmaTuner PRIVATE imgui ${SDL2_TARGET} ${SSH2_TARGET} OpenGL::GL Threads::Threads)

if(WIN32)
  target_compile_definitions(EnigmaTuner PRIVATE SDL_MAIN_HANDLED WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00)
  target_link_libraries(EnigmaTuner PRIVATE ws2_32 iphlpapi -static -static-libgcc -static-libstdc++)
  # GUI app: no console window (the CLI test modes attach to the parent console if there is one)
  target_link_options(EnigmaTuner PRIVATE -mwindows $<$<CONFIG:Release>:-s>)
endif()
