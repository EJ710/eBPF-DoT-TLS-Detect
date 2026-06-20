# Makefile — eBPF TLS Monitor
#
#   make            build the eBPF object + userspace monitor
#   make test       build & run the standalone JA3 parser unit test (no root/eBPF)
#   make clean      remove build artifacts
#
# Wraps the commands from COMPILATION.txt. Tested on x86_64 (Parrot).

CLANG ?= clang
CC    ?= gcc
ARCH  := x86
KDIR  := /lib/modules/$(shell uname -r)/build
MARCH := $(shell uname -m)

BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) \
  -I/usr/include/$(MARCH)-linux-gnu \
  -I$(KDIR)/include -I$(KDIR)/include/uapi \
  -I$(KDIR)/include/generated/uapi \
  -I$(KDIR)/arch/x86/include -I$(KDIR)/arch/x86/include/generated

USER_CFLAGS := -O2 -Wall -I/usr/include/$(MARCH)-linux-gnu \
  -I$(KDIR)/include -I$(KDIR)/include/uapi -I$(KDIR)/include/generated/uapi
USER_LDLIBS := -lbpf -lssl -lcrypto -ljansson -lelf -lz -lm

.PHONY: all clean test

all: tls_mon.o user_tls_mon

tls_mon.o: tls_mon.c vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -c tls_mon.c -o tls_mon.o

USER_SRCS := user_tls_mon.c ja3.c beacon.c score.c reputation.c metrics.c

user_tls_mon: $(USER_SRCS) ja3.h beacon.h score.h reputation.h metrics.h
	$(CC) $(USER_CFLAGS) $(USER_SRCS) -o user_tls_mon $(USER_LDLIBS)

# Standalone unit tests — pure userspace C, no root or eBPF needed.
test: test_ja3 test_beacon test_score test_reputation test_metrics

test_ja3: ja3.c ja3.h test_ja3.c
	$(CC) -Wall -Wextra ja3.c test_ja3.c -o test_ja3
	./test_ja3

test_beacon: beacon.c beacon.h test_beacon.c
	$(CC) -Wall -Wextra beacon.c test_beacon.c -o test_beacon -lm
	./test_beacon

test_score: score.c score.h test_score.c
	$(CC) -Wall -Wextra score.c test_score.c -o test_score
	./test_score

test_reputation: reputation.c reputation.h test_reputation.c
	$(CC) -Wall -Wextra reputation.c test_reputation.c -o test_reputation
	./test_reputation

test_metrics: metrics.c metrics.h test_metrics.c
	$(CC) -Wall -Wextra metrics.c test_metrics.c -o test_metrics
	./test_metrics

clean:
	rm -f tls_mon.o user_tls_mon test_ja3 test_beacon test_score test_reputation test_metrics
