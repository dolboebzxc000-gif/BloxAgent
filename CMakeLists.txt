cmake_minimum_required(VERSION 3.20)
cmake_policy(SET CMP0091 NEW)
project(BloxAgent VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded")

# MSVC injects /EHsc into CMAKE_CXX_FLAGS; the payload must compile with
# /EHs-c- and the injector adds /EHsc itself, so the default only produces
# "overriding /EHs with /EHs-" noise.
string(REPLACE "/EHsc" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

set(BLOX_OUT_DIR "${CMAKE_BINARY_DIR}/bin")

# ---------------------------------------------------------------- injector
add_executable(blox-inject
  injector/main.cpp
  injector/jsonw.cpp
  injector/proc.cpp
  injector/inject.cpp
  injector/manualmap.cpp
  injector/pipecli.cpp
  injector/payloadsig.cpp
  injector/selfsig.cpp
)
target_link_libraries(blox-inject PRIVATE bcrypt)
target_include_directories(blox-inject PRIVATE injector)
target_compile_definitions(blox-inject PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(blox-inject PRIVATE /MT /W4 /permissive- /EHsc /O2 /GS)
target_link_options(blox-inject PRIVATE /INCREMENTAL:NO)
set_target_properties(blox-inject PROPERTIES
  OUTPUT_NAME "blox-inject"
  RUNTIME_OUTPUT_DIRECTORY "${BLOX_OUT_DIR}"
  RUNTIME_OUTPUT_DIRECTORY_RELEASE "${BLOX_OUT_DIR}"
  RUNTIME_OUTPUT_DIRECTORY_DEBUG "${BLOX_OUT_DIR}"
)

# ---------------------------------------------------------------- payload
add_library(bloxagent SHARED
  payload/dllmain.cpp
  payload/util.cpp
  payload/json.cpp
  payload/log.cpp
  payload/pipe.cpp
  payload/executor.cpp
)
target_include_directories(bloxagent PRIVATE payload)
target_compile_definitions(bloxagent PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
# /MT      - static CRT (nothing to import at runtime)
# /EHs-c-  - no C++ exceptions at all, no unwind tables
# /GS-     - no stack cookie: manual map never runs CRT init, and the cookie
#            lives in .data which we do not seed
# /GR-     - no RTTI
target_compile_options(bloxagent PRIVATE /MT /EHs-c- /GS- /GR- /W4 /permissive- /O2 /Gy /Gw)
target_link_options(bloxagent PRIVATE
  /ENTRY:DllMain
  /INCREMENTAL:NO
  /NODEFAULTLIB:libcmt.lib
  /NODEFAULTLIB:libvcruntime.lib
  /NODEFAULTLIB:libucrt.lib
  /NODEFAULTLIB:oldnames.lib
  /OPT:REF /OPT:ICF
)
set_target_properties(bloxagent PROPERTIES
  PREFIX ""
  OUTPUT_NAME "bloxagent"
  ARCHIVE_OUTPUT_DIRECTORY "${BLOX_OUT_DIR}"
  RUNTIME_OUTPUT_DIRECTORY "${BLOX_OUT_DIR}"
  LIBRARY_OUTPUT_DIRECTORY "${BLOX_OUT_DIR}"
  LIBRARY_OUTPUT_DIRECTORY_RELEASE "${BLOX_OUT_DIR}"
  RUNTIME_OUTPUT_DIRECTORY_RELEASE "${BLOX_OUT_DIR}"
)

# ---------------------------------------------------------------- probe payload
# Same build model as the real payload (no CRT, DllMain entry) so a probe run measures
# exactly the mapping+thread-hijack cost and nothing else.
add_library(probe SHARED tools/probe_dll.cpp)
target_compile_definitions(probe PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(probe PRIVATE /MT /EHs-c- /GS- /GR- /W4 /permissive- /O2 /Gy /Gw)
target_link_options(probe PRIVATE
  /ENTRY:DllMain /INCREMENTAL:NO
  /NODEFAULTLIB:libcmt.lib /NODEFAULTLIB:libvcruntime.lib
  /NODEFAULTLIB:libucrt.lib /NODEFAULTLIB:oldnames.lib
  /OPT:REF /OPT:ICF
)
set_target_properties(probe PROPERTIES
  PREFIX ""
  OUTPUT_NAME "probe"
  ARCHIVE_OUTPUT_DIRECTORY "${BLOX_OUT_DIR}"
  RUNTIME_OUTPUT_DIRECTORY "${BLOX_OUT_DIR}"
  LIBRARY_OUTPUT_DIRECTORY "${BLOX_OUT_DIR}"
)

# ---------------------------------------------------------------- tools
add_executable(pipeprobe tools/pipeprobe.cpp injector/jsonw.cpp injector/pipecli.cpp)
target_include_directories(pipeprobe PRIVATE injector)
target_compile_definitions(pipeprobe PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(pipeprobe PRIVATE /MT /W4 /permissive- /EHsc /O2)
set_target_properties(pipeprobe PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${BLOX_OUT_DIR}"
  RUNTIME_OUTPUT_DIRECTORY_RELEASE "${BLOX_OUT_DIR}"
)
