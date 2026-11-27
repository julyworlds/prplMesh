# Logging
configure_file(
	"${CMAKE_CURRENT_SOURCE_DIR}/framework_logging.conf.in"
	"${CMAKE_CURRENT_BINARY_DIR}/framework_logging.conf"
)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/framework_logging.conf" DESTINATION config)
file(COPY "${CMAKE_CURRENT_BINARY_DIR}/framework_logging.conf" DESTINATION "${CMAKE_MULTIAP_OUTPUT_DIRECTORY}/config/")

# mapfcommon sources
set(sources logger.cpp encryption.cpp utils.cpp hmac_wrapper.cpp)

# mbed TLS (libmbedcrypto) is used for data encryption
find_path(MBEDTLS_INCLUDE_DIR mbedtls/aes.h REQUIRED)
find_library(MBEDCRYPTO_LIBRARY mbedcrypto REQUIRED)

# Create a single common library
add_library(mapfcommon ${sources})
set_target_properties(mapfcommon PROPERTIES VERSION ${prplmesh_VERSION} SOVERSION ${prplmesh_VERSION_MAJOR})
target_link_libraries(mapfcommon
	PRIVATE 
		elpp
		json-c 
		${MBEDCRYPTO_LIBRARY}
)
target_include_directories(mapfcommon
	PUBLIC 
		${PLATFORM_INCLUDE_DIR}
	PRIVATE
		${MBEDTLS_INCLUDE_DIR}
)

configure_file(
	"${CMAKE_CURRENT_SOURCE_DIR}/mapf_config.h.in"
	"${CMAKE_CURRENT_BINARY_DIR}/include/mapf/common/config.h"
)

target_include_directories(mapfcommon
		PUBLIC
				$<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/include>
				$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
		PRIVATE
				$<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/>
		)

install(TARGETS mapfcommon EXPORT mapfCommon
    ARCHIVE  DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY  DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME  DESTINATION ${CMAKE_INSTALL_BINDIR})

install(EXPORT mapfCommon NAMESPACE mapf:: DESTINATION lib/cmake/mapfCommon)
add_subdirectory(test)
