BINARY = optee_fixture_hello

.PHONY: all
all: $(BINARY)

# The header of the trusted application lies beside this directory, as in
# the payload.
$(BINARY): main.c ../ta/include/hello_ta.h
	$(CC) -I../ta/include -I$(TEEC_EXPORT)/include -o $@ main.c -lteec -L$(TEEC_EXPORT)/lib
