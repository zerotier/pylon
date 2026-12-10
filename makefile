CXX=$(shell which clang++ g++ c++ 2>/dev/null | head -n 1)
# GCC 13 and later do not compile the prometheus-cpp-lite headers in libzt's ZeroTierOne copy,
# because the headers use std::invalid_argument and do not include <stdexcept>.
# This flag adds the header to the libzt build. Remove it when libzt has the fix.
LIBZT_CXXFLAGS?=-include stdexcept

INCLUDES?=-Iext/libzt/ext/ZeroTierOne/osdep -Iext/libzt/ext/ZeroTierOne/ext/prometheus-cpp-lite-1.0/core/include -Iext/libzt/ext/ZeroTierOne/ext/prometheus-cpp-lite-1.0/3rdparty/http-client-lite/include -Iext/libzt/ext/ZeroTierOne/ext/prometheus-cpp-lite-1.0/simpleapi/include


release:
	git submodule update --init
	git -C ext/libzt submodule update --init
	cd ext/libzt && CXXFLAGS="$(CXXFLAGS) $(LIBZT_CXXFLAGS)" ./build.sh host "release"
	$(CXX) -O3 $(INCLUDES) -Wno-deprecated -std=c++11 pylon.cpp -o pylon ext/libzt/dist/*-host-release/lib/libzt.a -Iext/libzt/include

debug:
	git submodule update --init
	git -C ext/libzt submodule update --init
	cd ext/libzt && CXXFLAGS="$(CXXFLAGS) $(LIBZT_CXXFLAGS)" ./build.sh host "debug"
	$(CXX) -O3 $(INCLUDES) -DPYLON_DEBUG=1 -g -Wno-deprecated -std=c++11 pylon.cpp -o pylon-debug ext/libzt/dist/*-host-debug/lib/libzt.a -Iext/libzt/include
	#-fsanitize=address -DASAN_OPTIONS=symbolize=1

clean:
	rm -rf pylon pylon-*
	rm -f *.o tcp-proxy *.dSYM

lint:
	clang-format -i pylon.cpp -style file --dry-run --Werror || (echo "\nPlease run make fmt and resubmit\n" && exit 1)

fmt:
	clang-format -i pylon.cpp -style file
