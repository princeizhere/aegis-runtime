CFLAGS ?= -O2 -g -Wall -Wextra -Wno-missing-field-initializers -D_FORTIFY_SOURCE=2 -fstack-protector-strong
aegis-run: aegis-run.c
	$(CC) $(CFLAGS) -o $@ $< -pthread
clean:
	rm -f aegis-run
.PHONY: clean
