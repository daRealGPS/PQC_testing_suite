LDLIBS = -loqs -lssl -lcrypto -lpthread -lm
CFLAGS = -g -O3 -Wextra -Wpedantic
EXE = full_xmss_cycle full_sphincs_cycle

all: $(EXE) 

full_xmss_cycle: PQC_liboqs_tests/full_xmss_cycle.c
	gcc $(CFLAGS) -Ibuild/include -Lbuild/lib PQC_liboqs_tests/full_xmss_cycle.c PQC_liboqs_tests/thpool.c PQC_liboqs_tests/thpool.h -o full_xmss_cycle $(LDLIBS)

full_sphincs_cycle: PQC_liboqs_tests/full_sphincs_cycle.c
	gcc $(CFLAGS) -Ibuild/include -Lbuild/lib PQC_liboqs_tests/full_sphincs_cycle.c PQC_liboqs_tests/thpool.c PQC_liboqs_tests/thpool.h -o full_sphincs_cycle $(LDLIBS)

clean: 
	rm $(EXE) 

