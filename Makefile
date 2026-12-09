CC ?= gcc
CFLAGS ?= -Wall -Wextra -O3 -march=native
LDFLAGS ?= -lcrypto -lpthread

.PHONY: all install clean

all: quickshare-daemon

quickshare-daemon: quickshare_daemon.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

install: quickshare-daemon
	install -Dm644 quickshare-omarchy.service ~/.config/systemd/user/quickshare-omarchy.service
	systemctl --user daemon-reload
	systemctl --user enable --now quickshare-omarchy.service
	omarchy plugin validate ~/.config/omarchy/plugins/local.quickshare
	omarchy bar put local.quickshare --section right
	omarchy-shell shell reloadPlugins

clean:
	rm -f quickshare-daemon
