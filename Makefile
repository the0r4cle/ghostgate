CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra -Wno-unused-parameter -std=gnu11
LDFLAGS ?=

BIN  := gg-beacon gg-broker
HDRS := common.h crypto.h proto.h

all: $(BIN)

gg-beacon: gg-beacon.c $(HDRS)
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

gg-broker: gg-broker.c $(HDRS)
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

tests/test_proto: tests/test_proto.c $(HDRS)
	$(CC) $(CFLAGS) -I. -o $@ $< $(LDFLAGS)

test: tests/test_proto
	./tests/test_proto

test-loopback:
	bash tests/loopback_test.sh

clean:
	rm -f $(BIN) tests/test_proto

# Allow non-root use of raw sockets (Linux only).
setcap: $(BIN)
	sudo setcap cap_net_raw+ep ./gg-beacon
	sudo setcap cap_net_raw+ep ./gg-broker

.PHONY: all test test-loopback clean setcap
