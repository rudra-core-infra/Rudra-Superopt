UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)

ifeq ($(UNAME_S),Darwin)
    CXX ?= clang++
    ifeq ($(UNAME_M),arm64)
        NATIVE_ARCH_FLAG := -mcpu=native
    else
        NATIVE_ARCH_FLAG := -march=native
    endif
    ifeq ($(OPENMP),1)
        OMP_FLAGS := -fopenmp
    else
        OMP_FLAGS :=
    endif
    PTHREAD_FLAG :=
else
    CXX ?= g++
    NATIVE_ARCH_FLAG := -march=native
    OMP_FLAGS := -fopenmp
    PTHREAD_FLAG := -pthread
endif

STDFLAGS := -std=c++20 -Wall -Wextra -Wpedantic -Wshadow -Werror -Iinclude -Iinclude/rudra_verify $(PTHREAD_FLAG) $(OMP_FLAGS)
NATIVE_FLAGS := -O3 $(NATIVE_ARCH_FLAG) $(STDFLAGS)
PORTABLE_FLAGS := -O3 -DPORTABLE=1 $(STDFLAGS)
SAN_FLAGS := -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -DPORTABLE=1 $(STDFLAGS)

CORE_SRCS := \
	src/cpu_features.cpp \
	src/host_profile.cpp \
	src/json_writer.cpp \
	src/ir.cpp \
	src/ir_parser.cpp \
	src/egraph.cpp \
	src/program_vec_index.cpp \
	src/ct_gate.cpp \
	src/search_oracle.cpp \
	src/equiv_prover.cpp \
	src/maxsat_extractor.cpp \
	src/rudra_verify_lib.cpp \
	src/kernels.cpp \
	src/ternlog_synth.cpp \
	src/native_bench.cpp \
	src/scheduler.cpp \
	src/c_frontend.cpp \
	src/full_nist_bench.cpp

MAIN_SRC := src/main.cpp
SAN_SRC := tests/san_harness.cpp

BUILD_DIR := build
NATIVE_BIN := $(BUILD_DIR)/rudra_superopt
PORTABLE_BIN := $(BUILD_DIR)/rudra_superopt_portable
SAN_BIN := $(BUILD_DIR)/rudra_superopt_san

.PHONY: all portable release-bin sanitize test clean

all: $(NATIVE_BIN)

portable: $(PORTABLE_BIN)

release-bin: $(PORTABLE_BIN)

sanitize: $(SAN_BIN)

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

$(NATIVE_BIN): $(CORE_SRCS) $(MAIN_SRC) | $(BUILD_DIR)
	$(CXX) $(NATIVE_FLAGS) $(CORE_SRCS) $(MAIN_SRC) -o $(NATIVE_BIN)

$(PORTABLE_BIN): $(CORE_SRCS) $(MAIN_SRC) | $(BUILD_DIR)
	$(CXX) $(PORTABLE_FLAGS) $(CORE_SRCS) $(MAIN_SRC) -o $(PORTABLE_BIN)

$(SAN_BIN): $(CORE_SRCS) $(SAN_SRC) | $(BUILD_DIR)
	$(CXX) $(SAN_FLAGS) $(CORE_SRCS) $(SAN_SRC) -o $(SAN_BIN)

test: $(SAN_BIN) $(NATIVE_BIN) $(PORTABLE_BIN)
	./$(SAN_BIN)
	./$(NATIVE_BIN) --audit --iters 150 --seed 0x5CE92026 --json results/audit_report.json
	python3 -c "import json; json.load(open('results/audit_report.json')); print('[PASS] Strict JSON validation OK')"

clean:
	rm -rf $(BUILD_DIR)
