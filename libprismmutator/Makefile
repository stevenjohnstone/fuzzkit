CC ?= clang
PRISM_DIR ?=
PRISM_REPO ?= https://github.com/ruby/prism.git
PRISM_REF ?= main
BUILD_DIR ?= build
OUTPUT ?= $(BUILD_DIR)/libprismmutator.so
JOBS ?= $(shell nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)

MUT_SRCS := prism_mutator.c syntax.c semantic.c torture.c
MUT_HDRS := internal.h

ifeq ($(strip $(PRISM_DIR)),)
  EFF_PRISM_DIR := $(BUILD_DIR)/prism-src
else
  EFF_PRISM_DIR := $(PRISM_DIR)
endif

PRISM_LIB := $(EFF_PRISM_DIR)/build/libprism.a
CFLAGS_COMMON := -O2 -fPIC -Wall -Wextra -Werror

.PHONY: all test clean prism

all: $(OUTPUT)

prism: $(PRISM_LIB)

$(EFF_PRISM_DIR)/include/prism.h:
	@if [ -n "$(strip $(PRISM_DIR))" ]; then \
	  echo "Error: PRISM_DIR='$(PRISM_DIR)' does not contain include/prism.h" >&2; exit 1; \
	fi
	mkdir -p $(BUILD_DIR)
	git clone --depth 1 --branch "$(PRISM_REF)" "$(PRISM_REPO)" "$(EFF_PRISM_DIR)"

$(PRISM_LIB): $(EFF_PRISM_DIR)/include/prism.h
	@if [ ! -f "$(EFF_PRISM_DIR)/include/prism/ast.h" ]; then \
	  (cd "$(EFF_PRISM_DIR)" && ruby -Ilib templates/template.rb); \
	fi
	$(MAKE) -C "$(EFF_PRISM_DIR)" -j"$(JOBS)" build/libprism.a \
	  CC="$(CC)" CFLAGS="-O2 -fPIC -std=c99 -Iinclude -DPRISM_EXPORT_SYMBOLS"

$(OUTPUT): $(MUT_SRCS) $(MUT_HDRS) $(PRISM_LIB)
	mkdir -p $(dir $(OUTPUT))
	$(CC) $(CFLAGS_COMMON) -shared -I"$(EFF_PRISM_DIR)/include" \
	  $(MUT_SRCS) "$(PRISM_LIB)" -o "$@"

$(BUILD_DIR)/test_mutator: test_mutator.c $(OUTPUT)
	$(CC) -O2 -Wall -Wextra -Werror test_mutator.c -ldl -o "$@"

test: $(BUILD_DIR)/test_mutator
	"$(abspath $(BUILD_DIR)/test_mutator)" "$(abspath $(OUTPUT))"

clean:
	rm -rf "$(BUILD_DIR)"
