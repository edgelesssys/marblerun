cmake_minimum_required(VERSION 3.11)

project(marblerun VERSION 1.9.5)

if (NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Debug)
endif ()
if (NOT CMAKE_BUILD_TYPE STREQUAL Debug)
  set(TRIMPATH -trimpath)
endif ()

#
# Cross-compile CLI for Mac
#

add_custom_target(cli-mac
  COMMAND
  ${CMAKE_COMMAND} -E env
  GOOS=darwin GOARCH=arm64 CGO_ENABLED=1 CC=oa64-clang
  "CGO_CFLAGS=-O2 -mmacosx-version-min=13.0"
  "CGO_LDFLAGS=-O2 -mmacosx-version-min=13.0"
  ${CMAKE_COMMAND} -P ${CMAKE_SOURCE_DIR}/build_with_version.cmake
  "go" "${PROJECT_VERSION}" "${CMAKE_BINARY_DIR}/marblerun-darwin-arm64"
  "github.com/edgelesssys/marblerun/cli/internal/cmd"
  "${TRIMPATH}" "ego_mock_eclient"
  WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/cli
  VERBATIM
)

option(CLI_MAC_ONLY "Skip OpenEnclave setup and only build Mac CLI" OFF)
if(CLI_MAC_ONLY)
  return()
endif()

find_package(OpenEnclave CONFIG REQUIRED)

# Generate key
add_custom_command(
  OUTPUT private.pem public.pem
  COMMAND openssl genrsa -out private.pem -3 3072
  COMMAND openssl rsa -in private.pem -pubout -out public.pem)

add_custom_target(
  signing-key
  DEPENDS private.pem)

#
# Build coordinator
#

add_custom_target(coordinator-noenclave ALL
  COMMAND
  ${CMAKE_COMMAND} -P ${CMAKE_SOURCE_DIR}/build_with_version.cmake
  "go" ${PROJECT_VERSION} "${CMAKE_BINARY_DIR}/coordinator-noenclave"
  "main"
  "${TRIMPATH}" "simulation"
  WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/cmd/coordinator
  VERBATIM
)

configure_file(${ERT_SYMCRYPT_SO} . COPYONLY)

# Configure coordinator.conf
set(COORDINATORCONF_DEBUG 1)
if(PRODUCTION)
  set(COORDINATORCONF_DEBUG 0)
endif()
configure_file(enclave/coordinator.conf coordinator.conf)

# Build and sign separate hardware and simulation enclaves.
foreach(COORDINATOR_SUFFIX IN ITEMS "" "-simulation")
  set(COORDINATOR_BUILD_TAGS "")
  if(COORDINATOR_SUFFIX STREQUAL "-simulation")
    set(COORDINATOR_BUILD_TAGS simulation)
  endif()

  add_custom_target(coordinatorlib${COORDINATOR_SUFFIX}
    COMMAND
    ${CMAKE_COMMAND} -P ${CMAKE_SOURCE_DIR}/build_with_version.cmake
    "ertgo" ${PROJECT_VERSION} "${CMAKE_BINARY_DIR}/libcoordinator${COORDINATOR_SUFFIX}.a"
    "main"
    "${TRIMPATH}" "${COORDINATOR_BUILD_TAGS}"
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/cmd/coordinator
    VERBATIM
  )

  add_executable(coordinator-enclave${COORDINATOR_SUFFIX} enclave/main.c)
  add_dependencies(coordinator-enclave${COORDINATOR_SUFFIX} coordinatorlib${COORDINATOR_SUFFIX})

  target_link_libraries(coordinator-enclave${COORDINATOR_SUFFIX}
    openenclave::oeenclave
    openenclave::oesymcryptprovider
    openenclave::ertmeshentry
    ${CMAKE_BINARY_DIR}/libcoordinator${COORDINATOR_SUFFIX}.a
    -Wl,-Bdynamic ${CMAKE_BINARY_DIR}/libsymcrypt.so.103 -Wl,-Bstatic
   )

  add_custom_command(
    OUTPUT coordinator-enclave${COORDINATOR_SUFFIX}.signed
    DEPENDS coordinator-enclave${COORDINATOR_SUFFIX} ${CMAKE_BINARY_DIR}/coordinator.conf signing-key
    # Add fips140 verification checksum, which is usually added by the Go linker, which is not used with -buildmode=c-archive
    COMMAND go run github.com/edgelesssys/goelffips@latest $<TARGET_FILE:coordinator-enclave${COORDINATOR_SUFFIX}>
    # Sign enclave
    COMMAND openenclave::oesign sign -e $<TARGET_FILE:coordinator-enclave${COORDINATOR_SUFFIX}> -c
            ${CMAKE_BINARY_DIR}/coordinator.conf -k private.pem)

  # Create config for remote attestation
  add_custom_command(
    OUTPUT coordinator-config${COORDINATOR_SUFFIX}.json
    DEPENDS coordinator-enclave${COORDINATOR_SUFFIX}.signed
    COMMAND openenclave::oesign eradump -e coordinator-enclave${COORDINATOR_SUFFIX}.signed > coordinator-config${COORDINATOR_SUFFIX}.json
  )

  add_custom_target(sign-coordinator${COORDINATOR_SUFFIX} ALL DEPENDS coordinator-enclave${COORDINATOR_SUFFIX}.signed coordinator-config${COORDINATOR_SUFFIX}.json)
endforeach()

#
# Build marble-injector
#

add_custom_target(marble-injector ALL
  COMMAND
  CGO_ENABLED=0
  ${CMAKE_COMMAND} -P ${CMAKE_SOURCE_DIR}/build_with_version.cmake
  "go" "${PROJECT_VERSION}" "${CMAKE_BINARY_DIR}/marble-injector"
  "main"
  ${TRIMPATH}
  WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/cmd/marble-injector
)

#
# Build CLI
#

add_custom_target(cli ALL
  COMMAND
  ${CMAKE_COMMAND} -P ${CMAKE_SOURCE_DIR}/build_with_version.cmake
  "go" "${PROJECT_VERSION}" "${CMAKE_BINARY_DIR}/marblerun"
  "github.com/edgelesssys/marblerun/cli/internal/cmd"
  ${TRIMPATH}
  WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/cli
)

#
# Build marble-test
#

add_custom_target(marbletestlib
  ertgo build ${TRIMPATH} -buildmode=c-archive
  -tags enclave,marblerun_ego_enclave -o ${CMAKE_BINARY_DIR}/libmarbletest.a
  -buildvcs=false
  WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/cmd/marble-test
)

add_custom_target(marble-test-noenclave ALL
  go build ${TRIMPATH}
  -tags marblerun_ego_enclave -o ${CMAKE_BINARY_DIR}/marble-test-noenclave
  -buildvcs=false
  WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/cmd/marble-test)

add_executable(marble-test-enclave enclave/main_test.c)
add_dependencies(marble-test-enclave marbletestlib)

target_link_libraries(marble-test-enclave
  openenclave::oeenclave
  openenclave::ertmeshentry
  ${CMAKE_BINARY_DIR}/libmarbletest.a
 )

# Sign enclave
add_custom_command(
  OUTPUT marble-test-enclave.signed
  DEPENDS marble-test-enclave enclave/marble-test.conf signing-key
  COMMAND openenclave::oesign sign -e $<TARGET_FILE:marble-test-enclave> -c
          ${CMAKE_SOURCE_DIR}/enclave/marble-test.conf -k private.pem)

# Create config for remote attestation
add_custom_command(
  OUTPUT marble-test-config.json
  DEPENDS marble-test-enclave.signed
  COMMAND openenclave::oesign eradump -e marble-test-enclave.signed > marble-test-config.json
)

add_custom_target(sign-marble-test ALL DEPENDS marble-test-enclave.signed marble-test-config.json)

#
# Build premain-libos
#

add_custom_target(
  premain-libos ALL
  ertgo build ${TRIMPATH}
  -buildmode=pie
  -buildvcs=false
  -o ${CMAKE_BINARY_DIR}
  WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/cmd/premain-libos)
