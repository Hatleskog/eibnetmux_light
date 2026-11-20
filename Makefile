# eibnetmux_light - KNXnet/IP tunnelling multiplexer
#
#   make                      build ./eibnetmux_light
#   make install              install to $(DESTDIR)$(PREFIX) (default /usr/local)
#   make uninstall            remove what 'make install' installed
#   make test                 loopback test suite (python3, about 3 minutes)
#   make tsan                 ThreadSanitizer build ./eibnetmux_light-tsan
#   make dist                 source tarball eibnetmux_light-$(VERSION).tar.gz
#
# Variables: PREFIX, DESTDIR, BINDIR, MANDIR, CC, CFLAGS, CPPFLAGS, LDFLAGS

PROG     = eibnetmux_light
VERSION := $(shell sed -n 's/^\#define VERSION *"\(.*\)"/\1/p' src/include/version.h)

PREFIX  ?= /usr/local
BINDIR  ?= $(PREFIX)/bin
MANDIR  ?= $(PREFIX)/share/man
INSTALL ?= install

CC      ?= cc
CFLAGS  ?= -O2
WARN     = -Wall -Wextra -Wno-unused-parameter -Wformat=2 -Wstrict-prototypes
# hardening (1.1.0); override with HARDEN= for a plain build
HARDEN  ?= -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE
HARDEN_LDFLAGS ?= -pie -Wl,-z,relro,-z,now
ALL_CFLAGS = $(WARN) -pthread $(HARDEN) $(CPPFLAGS) $(CFLAGS)
LDLIBS   = -pthread

SRCS = src/main.c src/config.c src/log.c src/util.c src/network.c src/queue.c \
       src/common.c src/eibnetip.c src/client.c src/server.c src/pthcompat.c
OBJS = $(SRCS:.c=.o)
HDRS = $(wildcard src/*.h src/include/*.h)

DIST_FILES = Makefile README.md CHANGES.md COPYING man/$(PROG).8 contrib/$(PROG).service \
             $(SRCS) $(HDRS) $(wildcard test/*.sh test/*.py)

.PHONY: all install uninstall clean test tsan dist

all: $(PROG)

$(PROG): $(OBJS)
	$(CC) $(ALL_CFLAGS) $(HARDEN_LDFLAGS) $(LDFLAGS) -o $@ $(OBJS) $(LDLIBS)

src/%.o: src/%.c $(HDRS)
	$(CC) $(ALL_CFLAGS) -c -o $@ $<

$(PROG)-tsan: $(SRCS) $(HDRS)
	$(CC) $(WARN) -pthread -O1 -g -fsanitize=thread -o $@ $(SRCS) $(LDLIBS)

tsan: $(PROG)-tsan

install: $(PROG)
	$(INSTALL) -d $(DESTDIR)$(BINDIR) $(DESTDIR)$(MANDIR)/man8
	$(INSTALL) -m 0755 $(PROG) $(DESTDIR)$(BINDIR)/$(PROG)
	$(INSTALL) -m 0644 man/$(PROG).8 $(DESTDIR)$(MANDIR)/man8/$(PROG).8

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/$(PROG) $(DESTDIR)$(MANDIR)/man8/$(PROG).8

test: $(PROG)
	test/light_suite.sh $(CURDIR)/$(PROG)

clean:
	rm -f $(OBJS) $(PROG) $(PROG)-tsan $(PROG)-*.tar.gz

dist:
	rm -rf $(PROG)-$(VERSION)
	mkdir $(PROG)-$(VERSION)
	tar cf - $(DIST_FILES) | tar xf - -C $(PROG)-$(VERSION)
	tar czf $(PROG)-$(VERSION).tar.gz --owner=0 --group=0 $(PROG)-$(VERSION)
	rm -rf $(PROG)-$(VERSION)
	@echo "created $(PROG)-$(VERSION).tar.gz"
