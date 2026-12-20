# Stand-in for the TA development kit in the smoke test: it writes
# $(BINARY).ta with the digest of the public half of the key that signed it.
TA_SIGN_KEY ?= $(TA_DEV_KIT_DIR)/keys/default_ta.pem
O ?= .

.PHONY: all
all:
	mkdir -p $(O)
	{ printf 'fixture trusted application %s, log level %s, signed by ' '$(BINARY)' '$(CFG_TEE_TA_LOG_LEVEL)'; openssl pkey -in $(TA_SIGN_KEY) -pubout | sha256sum; } > $(O)/$(BINARY).ta
