CXX = g++
CXXFLAGS = -Wall

all: sdb examples/hello

sdb: sdb.cpp
	$(CXX) $(CXXFLAGS) $< -o $@ -lcapstone

examples/hello: examples/hello.S
	$(CC) -nostdlib -static $< -o $@

clean:
	rm -f sdb examples/hello

.PHONY: all clean
