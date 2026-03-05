## LIBOQS TESTS

This repository contains a personal implementation of a post-quantum cryptography
benchmarking test suite originally developed during my honours research.

The original work was created in collaboration with faculty at Dalhousie University
and licensed under CC0. This repository contains my independently maintained version
focused on benchmarking experiments and reproducibility.

This is the folder that contains throughput tests for Liboqs provided PQC algorithms. The tests include different message sizes and a range of number of threads. The code is adapted from tests provided by liboqs.

To use them

1. Install the liboqs library from [Liboqs-Quickstart Section](https://github.com/open-quantum-safe/liboqs?tab=readme-ov-file#quickstart) [Accessed: 2024-07-31].

2. Get the `thpool.c thpool.h` from [C-Thread-Pool](https://github.com/Pithikos/C-Thread-Pool)[Accessed: 2024-07-31] and place them inside PQC_liboqs_tests folder.

3. Place this PQC_liboqs_tests folder inside the liboqs library and copy the Makefile outside the folder.

The structure should look like

```
.(liboqs)
├── build
└── PQC_liboqs_tests
    └── thpool.c
    └── thpool.h
    └── the sphincs and xmss sign and verify files.
└── Makefile
└── <other liboqs contents like docs, src, tests etc..>
```

4. To create the executables, you can run

```
make all
```

to create all the necessary test executables

5. To run the executables from the liboqs folder you can run,
   For XMSS:

```
./full_xmss_cycle <#threads> <flush or not> <message size>
E.g ./full_xmss_cycle 1 1024 1
```

For SPHINCS+:

```
./full_sphincs_cycle <#threads> <flush or not> <message size>
E.g ./full_sphincs_cycle 1 1024 1
```
