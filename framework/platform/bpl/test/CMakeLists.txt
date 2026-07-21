add_executable(bpl_test bpl_test.cpp)
target_link_libraries(bpl_test dl bpl mapfcommon elpp bcl)
target_include_directories(bpl_test PUBLIC
	$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
	$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../common/include>
	$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../include>
	)

add_executable(bpl_cfg_wifi_utils_test bpl_cfg_wifi_utils_test.cpp)
target_link_libraries(bpl_cfg_wifi_utils_test gtest_main bcl)
target_include_directories(bpl_cfg_wifi_utils_test PRIVATE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../common/beerocks/bcl/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../cfg/uci>
)
add_test(NAME bpl_cfg_wifi_utils_test COMMAND $<TARGET_FILE:bpl_cfg_wifi_utils_test>)
