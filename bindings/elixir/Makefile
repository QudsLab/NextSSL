# Builds priv/nextssl_nif.so (Linux, macOS); called by elixir_make, which sets ERTS_INCLUDE_DIR and MIX_APP_PATH.
PRIV = $(MIX_APP_PATH)/priv
NIF = $(PRIV)/nextssl_nif.so
CFLAGS ?= -O2
NIF_CFLAGS = -std=c11 -D_GNU_SOURCE -fPIC -Wall -Wextra -Werror -I"$(ERTS_INCLUDE_DIR)"
ifeq ($(shell uname -s),Darwin)
NIF_LDFLAGS = -dynamiclib -undefined dynamic_lookup
else
NIF_LDFLAGS = -shared
NIF_LIBS = -ldl
endif

all: $(NIF)

$(NIF): c_src/nextssl_nif.c c_src/dispatch.h
	mkdir -p "$(PRIV)"
	$(CC) $(CFLAGS) $(NIF_CFLAGS) $(NIF_LDFLAGS) -o "$@" c_src/nextssl_nif.c $(NIF_LIBS)

clean:
	rm -f "$(NIF)"

.PHONY: all clean
