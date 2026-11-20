#
# eibnetmux - eibnet/ip multiplexer
# Modified 2026 by Espen Hatleskog
#

AUTOMAKE_OPTIONS = foreign
LDADD =    @LIBPTH@
AM_CFLAGS = -Wall -Wstrict-prototypes -pthread

bin_PROGRAMS = eibnetmux
eibnetmux_SOURCES = main.c config.c log.c network.c util.c \
					client.c common.c queue.c eibnetip.c server.c \
					eibdserver.c pthcompat.c


noinst_HEADERS = include/declarations.h include/eibnetip_private.h eibnetmux.h \
		 include/log.h include/eibdserver_private.h \
		 include/eibnetip.h \
		 include/types.h include/util.h include/util_private.h include/eibtypes.h \
		 include/pthcompat.h

MAINTAINERCLEANFILES    = Makefile.in aclocal.m4 configure config.h.in

# man pages
man_MANS = man/eibnetmux.1 man/eibnetmux_security.5

# we want these in the dist tarball
EXTRA_DIST = $(man_MANS)
