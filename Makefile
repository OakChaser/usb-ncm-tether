MODULE_ID := usb_ncm_tether
VERSION := $(shell sed -n 's/^version=//p' module/module.prop)
BIN := module/bin/dhcp_usb0
DIST := dist

.PHONY: build package clean

build:
	mkdir -p module/bin
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BIN) ./cmd/dhcp-usb0

package: build
	mkdir -p $(DIST)
	rm -f $(DIST)/$(MODULE_ID)-v$(VERSION).zip
	cd module && zip -r ../$(DIST)/$(MODULE_ID)-v$(VERSION).zip . -x ".*" -x "__MACOSX" -x "run/*" -x "*.log"

clean:
	rm -f $(BIN)
	rm -rf $(DIST)
