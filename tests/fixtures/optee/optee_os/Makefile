# Stand-in for the build of OP-TEE OS in the smoke test: it writes the three
# images of the core (the pageable part is empty, as in a build without the
# pager) and the TA development kit, and keeps what it was given as the
# public key of the trusted applications.
TA_SIGN_KEY ?= keys/default_ta.pem
TA_PUBLIC_KEY ?= $(TA_SIGN_KEY)

.PHONY: all
all:
	mkdir -p $(O)/core $(O)/export-ta_arm64/mk $(O)/export-ta_arm64/keys
	cp $(TA_PUBLIC_KEY) $(O)/core/ta_pub_key.pem
	printf 'fixture OP-TEE OS %s %s gicv3=%s\n' '$(PLATFORM)' '$(CFG_USER_TA_TARGETS)' '$(CFG_ARM_GICV3)' > $(O)/core/tee-header_v2.bin
	{ printf 'fixture pager, built with the key '; sha256sum < $(TA_PUBLIC_KEY); } > $(O)/core/tee-pager_v2.bin
	: > $(O)/core/tee-pageable_v2.bin
	cp ta/mk/ta_dev_kit.mk $(O)/export-ta_arm64/mk/ta_dev_kit.mk
	cp $(TA_SIGN_KEY) $(O)/export-ta_arm64/keys/default_ta.pem
