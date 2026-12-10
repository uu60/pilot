file(GLOB_RECURSE PILOT_RUNTIME_SOURCES CONFIGURE_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/comm/src/*.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/conf/src/*.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/intermediate/src/*.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/parallel/src/*.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/system/src/*.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/utils/src/*.cpp")
add_library(pilot_runtime STATIC ${PILOT_RUNTIME_SOURCES})
target_include_directories(pilot_runtime PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/comm/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/conf/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/intermediate/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/parallel/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/system/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/utils/include")
target_link_libraries(pilot_runtime PUBLIC MPI::MPI_CXX OpenSSL::Crypto)

if(BUILD_TESTING)
    add_executable(pilot_bmt_crypto_test test/BmtCryptoTest.cpp)
    target_link_libraries(pilot_bmt_crypto_test PRIVATE pilot_runtime)
    add_test(NAME pilot_bmt_crypto_test COMMAND pilot_bmt_crypto_test)

    add_executable(pilot_bmt_key_provisioning_test test/BmtKeyProvisioningTest.cpp)
    target_link_libraries(pilot_bmt_key_provisioning_test PRIVATE pilot_runtime)
    add_test(NAME pilot_bmt_key_provisioning_test COMMAND pilot_bmt_key_provisioning_test)

    add_executable(pilot_in_path_protocol_test test/InPathProtocolTest.cpp)
    target_link_libraries(pilot_in_path_protocol_test PRIVATE pilot_runtime)
    add_test(NAME pilot_in_path_protocol_test COMMAND pilot_in_path_protocol_test)

    add_executable(pilot_math_random_test test/MathRandomTest.cpp)
    target_link_libraries(pilot_math_random_test PRIVATE pilot_runtime)
    add_test(NAME pilot_math_random_test COMMAND pilot_math_random_test)

    add_executable(pilot_wire_codec_test test/WireCodecTest.cpp)
    target_link_libraries(pilot_wire_codec_test PRIVATE pilot_runtime)
    add_test(NAME pilot_wire_codec_test COMMAND pilot_wire_codec_test)
endif()
