ZIG ?= zig
PREFIX ?= zig-out
OPTIMIZE ?= ReleaseSafe
TARGET ?=
CPU ?=

.PHONY: dnsd dnsd-cortex-a55 check-warnings

# Native/generic dnsd. Override TARGET/CPU for an explicit cross build, e.g.
# make dnsd TARGET=aarch64-linux-gnu CPU=baseline+dotprod+fullfp16
dnsd:
	$(ZIG) build dnsd -Doptimize=$(OPTIMIZE) $(if $(TARGET),-Dtarget=$(TARGET),) $(if $(CPU),-Dcpu=$(CPU),) --prefix $(PREFIX)

# Ventuno efficiency-core build (Cortex-A55). Deploy with the little-core pin
# ExecStartPre script so dnsd runs only on CPUs matching these ISA features.
dnsd-cortex-a55:
	$(ZIG) build dnsd -Doptimize=$(OPTIMIZE) -Dtarget=aarch64-linux-gnu -Dcpu=cortex_a55 --prefix $(PREFIX)/cortex-a55
	install -d $(PREFIX)/bin
	install -m 0755 $(PREFIX)/cortex-a55/bin/dnsd $(PREFIX)/bin/dnsd-cortex-a55

# ZIG and ZLS overrides on the command line are exported to the checker.
check-warnings:
	python3 tools/check_zig_warnings.py
	cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
