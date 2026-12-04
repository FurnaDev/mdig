CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra
LIBS ?= -ldnsapi -liphlpapi -lws2_32

PREFIX ?= /c/Users/lucaf/.ucrt64/local
BINDIR ?= $(PREFIX)/bin

TARGET := mdig.exe
SRC := mdig.c

.PHONY: all install uninstall clean

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(SRC) -o $(TARGET) $(LIBS)

install: $(TARGET)
	mkdir -p "$(BINDIR)"
	install -m 0755 "$(TARGET)" "$(BINDIR)/$(TARGET)"

uninstall:
	rm -f "$(BINDIR)/$(TARGET)"

clean:
	rm -f "$(TARGET)"
