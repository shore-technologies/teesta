PACKER_VERSION ?= 1.16.3
PACKER_DEFAULT := .tools/packer-$(PACKER_VERSION)/packer
PACKER ?= $(PACKER_DEFAULT)
PACKER_SHA256 ?=
PACKER_RELEASES_URL ?=
PACKER_CONFIG_DIR ?= $(CURDIR)/.packer.d
PACKER_PLUGIN_PATH ?= $(PACKER_CONFIG_DIR)/plugins
CHECKPOINT_DISABLE ?= 1
export PACKER_CONFIG_DIR PACKER_PLUGIN_PATH CHECKPOINT_DISABLE
TARGET ?= tdx
TARGET_FILES := $(sort $(wildcard extensions/*/targets/*.pkrvars.hcl))
TARGETS := $(sort $(patsubst %.pkrvars.hcl,%,$(notdir $(TARGET_FILES))))
FAMILIES := $(sort $(patsubst extensions/%/pipeline.sh,%,$(wildcard extensions/*/pipeline.sh)))
TARGET_FILE := $(firstword $(wildcard extensions/*/targets/$(TARGET).pkrvars.hcl))
FAMILY ?= $(shell sed -n 's/^family *= *"\(.*\)"/\1/p' $(TARGET_FILE) 2>/dev/null)
BUILDER_IMAGE ?=
PAYLOAD ?=
PAYLOAD_KIND ?=
GO ?= go
VERSION ?= dev
# The teesta guest tool that the images of a target carry. A target names the
# release asset for its guest architecture in guest_tool; unless GUEST_TOOL
# points at a binary, it is cross-built from this checkout.
GUEST_TOOL ?=
GUEST_TOOL_DIR ?= .tools/guest-tool
GUEST_TOOL_ASSET := $(shell sed -n 's/^guest_tool *= *"\(.*\)"/\1/p' $(TARGET_FILE) 2>/dev/null)
GUEST_TOOL_BUILT :=
ifneq ($(GUEST_TOOL_ASSET),)
ifeq ($(GUEST_TOOL),)
GUEST_TOOL_BUILT := $(GUEST_TOOL_DIR)/$(GUEST_TOOL_ASSET)
endif
endif
GUEST_TOOL_PATH := $(or $(GUEST_TOOL),$(GUEST_TOOL_BUILT))
SETTINGS ?= {}
MOUNTS ?= {}
FEATURES ?= {}
CACHE_VOLUME ?=
CACHE_PATH ?=
OUTPUT_DIR ?= output
OUTPUT_UID ?= $(shell id -u)
OUTPUT_GID ?= $(shell id -g)
PRIVILEGED ?= false
DEVICES ?= []
QEMU_ARGS ?=
SHELLCHECK ?= shellcheck
SCRIPTS := scripts/lib/*.sh scripts/tools/*.sh extensions/*/*.sh extensions/*/emu/*.sh examples/extensions/*/*.sh examples/extensions/*/stages/*.sh tests/*.sh tests/fixtures/bin/* deploy/sigstore/*.sh
PYTHON_SCRIPTS := extensions/trusty/40-register-app.py extensions/tdx/mrtd.py

.PHONY: tools init fmt validate builder build guest-tool list run-qemu smoke test e2e e2e-attest lint clean distclean FORCE

ifeq ($(PACKER),$(PACKER_DEFAULT))
tools init fmt validate builder build: $(PACKER)
endif

ifeq ($(PACKER),$(PACKER_DEFAULT))
$(PACKER): scripts/tools/fetch-packer.sh
	PACKER_SHA256="$(PACKER_SHA256)" PACKER_RELEASES_URL="$(PACKER_RELEASES_URL)" \
	  bash scripts/tools/fetch-packer.sh "$(PACKER_VERSION)" "$@"
endif

tools:
	$(PACKER) version

init:
	$(PACKER) init packer/builder
	$(PACKER) init packer/build

fmt:
	$(PACKER) fmt -recursive packer extensions

validate: init
	$(PACKER) fmt -check -recursive packer extensions
	@for family in $(FAMILIES); do \
	  $(PACKER) validate -var-file=extensions/$$family/builder.pkrvars.hcl -var family_dir=extensions/$$family packer/builder || exit $$?; \
	done
	@for target in $(TARGET_FILES); do \
	  family=$$(sed -n 's/^family *= *"\(.*\)"/\1/p' $$target); \
	  $(PACKER) validate -var-file=$$target -var family_dir=extensions/$$family packer/build || exit $$?; \
	done

builder: init
	$(PACKER) build \
	  -var-file=extensions/$(FAMILY)/builder.pkrvars.hcl \
	  -var "family_dir=extensions/$(FAMILY)" \
	  -var 'features=$(FEATURES)' \
	  packer/builder

$(GUEST_TOOL_DIR)/teesta-linux-%: FORCE
	mkdir -p "$(@D)"
	GOOS=linux GOARCH=$* CGO_ENABLED=0 $(GO) build -trimpath \
	  -ldflags='-s -w -X main.version=$(VERSION)' -o "$@" ./cmd/teesta

FORCE:

guest-tool: $(GUEST_TOOL_BUILT)
	@test -n "$(GUEST_TOOL_BUILT)" || { echo "target $(TARGET) packages no guest tool, or GUEST_TOOL overrides it" >&2; exit 2; }

build: init $(GUEST_TOOL_BUILT)
	mkdir -p "$(OUTPUT_DIR)/$(TARGET)"
	$(PACKER) build \
	  -var-file=$(TARGET_FILE) \
	  -var "family_dir=extensions/$(FAMILY)" \
	  $(if $(BUILDER_IMAGE),-var "builder_image=$(BUILDER_IMAGE)") \
	  $(if $(PAYLOAD),-var "payload_source=$(PAYLOAD)") \
	  $(if $(PAYLOAD_KIND),-var "payload_kind=$(PAYLOAD_KIND)") \
	  $(if $(GUEST_TOOL_ASSET),-var "guest_tool_path=$(GUEST_TOOL_PATH)") \
	  $(if $(CACHE_VOLUME),-var "cache_volume=$(CACHE_VOLUME)") \
	  $(if $(CACHE_PATH),-var "cache_path=$(CACHE_PATH)") \
	  -var 'settings_override=$(SETTINGS)' \
	  -var 'mounts=$(MOUNTS)' \
	  -var "privileged=$(PRIVILEGED)" \
	  -var 'devices=$(DEVICES)' \
	  -var "output_dir=$(OUTPUT_DIR)" \
	  -var "output_uid=$(OUTPUT_UID)" \
	  -var "output_gid=$(OUTPUT_GID)" \
	  packer/build

list:
	@for target in $(TARGET_FILES); do \
	  name=$$(sed -n 's/^target *= *"\(.*\)"/\1/p' $$target); \
	  printf '%-18s %s\n' "$$name" "$$(sed -n 's/^family *= *"\(.*\)"/\1/p' $$target)"; \
	done

run-qemu:
	bash extensions/trusty/qemu-run.sh $(QEMU_ARGS)

smoke:
	bash tests/smoke.sh

test: smoke
	go test ./...

e2e:
	bash tests/e2e-sigstore.sh

e2e-attest:
	bash tests/e2e-attest.sh

lint:
	bash -n $(SCRIPTS)
	python3 -c 'import ast, pathlib, sys; [ast.parse(pathlib.Path(name).read_text()) for name in sys.argv[1:]]' $(PYTHON_SCRIPTS)
	$(SHELLCHECK) -x $(SCRIPTS)

clean:
	rm -rf -- "$(OUTPUT_DIR)"

distclean: clean
	rm -rf -- .tools .packer.d
