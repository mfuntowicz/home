ZIG ?= zig
PREFIX ?= zig-out
OPTIMIZE ?= ReleaseSafe
TARGET ?=
CPU ?=

.PHONY: dnsd dnsd-cortex-a55 check-warnings
.PHONY: deb-homed deb-dnsd debs apt-beta apt-release publish-beta publish-release test-apt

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

# Keep credentials out of compilers and tests. Only fixed goal names select
# disposable directories; neither PREFIX nor the release tag is a path here.
APT_BUILD_ENV = env -u HF_TOKEN -u APT_SIGNING_KEY -u GNUPGHOME

deb-homed deb-dnsd debs:
	rm -rf -- zig-out/$@
	mkdir -p zig-out/$@
	$(APT_BUILD_ENV) bash deploy/apt/build.sh "$${CHANNEL:-beta}" zig-out/$@ $(filter-out debs,$(@:deb-%=%))

apt-beta apt-release: apt-%:
	rm -rf -- zig-out/$@/debs
	mkdir -p zig-out/$@/debs zig-out/$@/repo
	$(APT_BUILD_ENV) bash deploy/apt/build.sh $* zig-out/$@/debs
	env -u HF_TOKEN -u APT_SIGNING_KEY bash deploy/apt/publish.sh $* zig-out/$@/debs zig-out/$@/repo

publish-beta publish-release: publish-%:
	rm -rf -- zig-out/$@
	mkdir -p zig-out/$@/debs
	$(APT_BUILD_ENV) bash deploy/apt/build.sh $* zig-out/$@/debs
	env -u APT_SIGNING_KEY bash deploy/apt/publish.sh $* zig-out/$@/debs

test-apt:
	$(APT_BUILD_ENV) bash deploy/apt/test-packages.sh
	$(APT_BUILD_ENV) bash deploy/apt/test-repository.sh
	$(APT_BUILD_ENV) bash deploy/apt/test-publish.sh
