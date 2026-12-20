# Stand-in for the build of TF-A in the smoke test: BL1, and a firmware
# image package that holds what it was given as BL32 and BL33.
.PHONY: all fip
all:
	mkdir -p build/qemu/release
	printf 'fixture BL1 %s %s %s\n' '$(PLAT)' '$(SPD)' '$(QEMU_USE_GIC_DRIVER)' > build/qemu/release/bl1.bin
fip:
	mkdir -p build/qemu/release
	cat $(BL32) $(BL32_EXTRA1) $(BL32_EXTRA2) $(BL33) > build/qemu/release/fip.bin
