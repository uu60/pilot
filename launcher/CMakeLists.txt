add_executable(pilot_routed_launcher main.cpp)
target_link_libraries(pilot_routed_launcher PRIVATE OpenSSL::Crypto)
