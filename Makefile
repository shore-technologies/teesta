# Packer comes from the PATH, or from PACKER=/path/to/packer. Nothing is
# downloaded: a target that needs Packer stops when it is missing.
PACKER ?= packer
PACKER_CONFIG_DIR ?= $(CURDIR)/.packer.d
PACKER_PLUGIN_PATH ?= $(PACKER_CONFIG_DIR)/plugins
CHECKPOINT_DISABLE ?= 1
export PACKER_CONFIG_DIR PACKER_PLUGIN_PATH CHECKPOINT_DISABLE
TARGET ?= tdx
TARGET_FILES := $(sort $(wildcard extensions/*/target.pkrvars.hcl))
TARGETS := $(sort $(patsubst extensions/%/target.pkrvars.hcl,%,$(TARGET_FILES)))
TARGET_FILE := extensions/$(TARGET)/target.pkrvars.hcl
BUILDER_IMAGE ?=
PAYLOAD ?=
PAYLOAD_KIND ?=
GO ?= go
VERSION ?= dev
SETTINGS ?= {}
MOUNTS ?= {}
FEATURES ?= {}
CACHE_VOLUME ?=
CACHE_PATH ?=
OUTPUT_DIR ?= output
DIST_DIR ?= dist
COMMIT ?= $(shell git rev-parse HEAD 2>/dev/null || printf unknown)
OUTPUT_UID ?= $(shell id -u)
OUTPUT_GID ?= $(shell id -g)
PRIVILEGED ?= false
DEVICES ?= []
QEMU_ARGS ?=
# The pinned check tools of `make check-tools` are used when they are
# installed; otherwise the tools of the same name on PATH.
CHECK_TOOLS_DIR ?= .tools/bin
check_tool = $(if $(wildcard $(CHECK_TOOLS_DIR)/$(1)),$(CHECK_TOOLS_DIR)/$(1),$(1))
SHELLCHECK ?= $(call check_tool,shellcheck)
GOLANGCI_LINT ?= $(call check_tool,golangci-lint)
GOVULNCHECK ?= $(call check_tool,govulncheck)
ACTIONLINT ?= $(call check_tool,actionlint)
SCRIPTS := images/scripts/lib/*.sh images/scripts/qemu/*.sh .github/release/*.sh extensions/*/*.sh extensions/*/qemu/*.sh tests/fixtures/extensions/*/*.sh tests/fixtures/extensions/*/stages/*.sh tests/*.sh tests/fixtures/bin/* images/sigstore/*.sh docs/public/install.sh
SHELLCHECK_SCRIPTS := $(wildcard $(SCRIPTS))
PYTHON_SCRIPTS := extensions/trusty/40-register-app.py extensions/tdx/mrtd.py .github/release/provenance.py
FUZZTIME ?= 3s

.PHONY: require-packer tools init fmt validate builder build cli-reference list run-qemu smoke test e2e check-tools lint vuln fuzz release-test install-test dist clean distclean

tools init fmt validate builder build: require-packer

require-packer:
	@command -v "$(PACKER)" >/dev/null 2>&1 || { \
	  printf '%s\n' \
	    'Packer is required and "$(PACKER)" was not found.' \
	    'Install Packer 1.x from https://developer.hashicorp.com/packer/install, or pass PACKER=/path/to/packer.' >&2; \
	  exit 1; \
	}

tools:
	$(PACKER) version

init:
	$(PACKER) init images/builder
	$(PACKER) init images/build

fmt:
	$(PACKER) fmt -recursive images extensions

validate: init
	$(PACKER) fmt -check -recursive images extensions
	@for target in $(TARGETS); do \
	  $(PACKER) validate -var-file=extensions/$$target/builder.pkrvars.hcl images/builder || exit $$?; \
	  $(PACKER) validate -var-file=extensions/$$target/target.pkrvars.hcl images/build || exit $$?; \
	done

builder: init
	$(PACKER) build \
	  -var-file=extensions/$(TARGET)/builder.pkrvars.hcl \
	  -var 'features=$(FEATURES)' \
	  images/builder

cli-reference:
	TEESTA_UPDATE_CLI_REFERENCE=1 $(GO) test ./cmd/teesta -run '^TestCLIReferenceIsCurrent$$'

build: init
	mkdir -p "$(OUTPUT_DIR)/$(TARGET)"
	$(PACKER) build \
	  -var-file=$(TARGET_FILE) \
	  $(if $(BUILDER_IMAGE),-var "builder_image=$(BUILDER_IMAGE)") \
	  $(if $(PAYLOAD),-var "payload_source=$(PAYLOAD)") \
	  $(if $(PAYLOAD_KIND),-var "payload_kind=$(PAYLOAD_KIND)") \
	  $(if $(CACHE_VOLUME),-var "cache_volume=$(CACHE_VOLUME)") \
	  $(if $(CACHE_PATH),-var "cache_path=$(CACHE_PATH)") \
	  -var 'settings_override=$(SETTINGS)' \
	  -var 'mounts=$(MOUNTS)' \
	  -var "privileged=$(PRIVILEGED)" \
	  -var 'devices=$(DEVICES)' \
	  -var "output_dir=$(OUTPUT_DIR)" \
	  -var "output_uid=$(OUTPUT_UID)" \
	  -var "output_gid=$(OUTPUT_GID)" \
	  images/build

list:
	@printf '%s\n' $(TARGETS)

# Boots the output of TARGET with the runner that its qemu profile wrote.
run-qemu:
	bash $(OUTPUT_DIR)/$(TARGET)/run-qemu.sh $(QEMU_ARGS)

smoke:
	bash tests/smoke.sh

test: smoke release-test install-test
	go test ./...

release-test:
	bash tests/release-plan.sh

install-test:
	bash tests/install.sh

e2e:
	bash tests/e2e-sigstore.sh

check-tools:
	bash tests/tools.sh "$(CHECK_TOOLS_DIR)"

lint:
	bash -n $(SCRIPTS)
	python3 -c 'import ast, pathlib, sys; [ast.parse(pathlib.Path(name).read_text()) for name in sys.argv[1:]]' $(PYTHON_SCRIPTS)
	$(SHELLCHECK) -x $(SHELLCHECK_SCRIPTS)
	$(GOLANGCI_LINT) run ./...
	$(ACTIONLINT) -shellcheck="$(SHELLCHECK)"

# govulncheck analyses with the Go toolchain that go.mod selects, also where
# the go command on PATH is an older one that switches to it.
vuln:
	PATH="$$($(GO) env GOROOT)/bin:$$PATH" $(GOVULNCHECK) ./...

fuzz:
	FUZZTIME='$(FUZZTIME)' bash tests/fuzz.sh

dist:
	bash .github/release/build.sh "$(VERSION)" "$(COMMIT)" "$(DIST_DIR)"

clean:
	rm -rf -- "$(OUTPUT_DIR)"

distclean: clean
	rm -rf -- .tools .packer.d
