CXX = g++
CXXFLAGS = -std=c++17 -O2 -Wall -Wextra

all: sdb examples/hello

sdb: sdb.cpp
	$(CXX) $(CXXFLAGS) $< -o $@ -lcapstone

examples/hello: examples/hello.S
	$(CC) -nostdlib -static $< -o $@

clean:
	rm -f sdb examples/hello

.PHONY: all clean
