# ============================================================
# Standalone test runner for ioav security/crypto modules.
#
# Builds `bin/ioav_tests` linking against the header-only
# crypto/IDS code in the parent directory and runs Catch2 tests.
# No OMNeT++ dependency — pure C++17 + OpenSSL + SQLite + the
# vendored Catch2 header.
#
# Usage:
#   make            # build the test binary
#   make run        # build and run all tests
#   make asan       # build with AddressSanitizer + UBSan (separate objdir)
#   make valgrind   # run under valgrind
#   make clean      # remove build artifacts
# ============================================================

CXX        ?= g++
CXXSTD     ?= -std=c++17
WARN        = -Wall -Wextra -Wshadow -Wno-unused-parameter -Wno-sign-compare
OPT        ?= -O2 -g

# Anchor include paths on this Makefile's location so a checkout
# at any depth resolves them correctly. $(lastword $(MAKEFILE_LIST))
# is this Makefile; $(abspath ...) normalises the parents.
TEST_DIR   := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
IOAV_DIR   := $(abspath $(TEST_DIR)..)
VEINS_ROOT := $(abspath $(TEST_DIR)../../../../../..)

# liboqs lives under the user's home prefix because the CI sandbox
# doesn't grant sudo for /usr/local. The prefix is overridable via
# LIBOQS_PREFIX so a CI job that installs elsewhere (or a local
# dev with a system-wide liboqs) can point this at whatever path
# they need. Default is $(HOME)/local — portable across users;
# the old hardcoded `/home/sandeep/local` broke CI on first push.
LIBOQS_PREFIX ?= $(HOME)/local

INCLUDES    = -I$(IOAV_DIR) \
              -I$(VEINS_ROOT)/subprojects/veins_catch/src \
              -I$(VEINS_ROOT)/src \
              -I$(LIBOQS_PREFIX)/include

# -loqs is a static archive so it appears before -lcrypto which
# it depends on.
LIBS        = -L$(LIBOQS_PREFIX)/lib -loqs -lcrypto -lssl -lsqlite3 -lpthread

SRCS = test_main.cc \
       test_crypto_engine.cc \
       test_hkdf.cc \
       test_simulated_ca.cc \
       test_ids_security.cc \
       test_sqlite_logger.cc \
       test_smart_attacker_score.cc \
       test_mock_crypto.cc \
       test_v2v_auth.cc \
       test_v2i_pop.cc \
       test_crypto_result.cc \
       test_vehicle_identity.cc \
       test_attacker_state_machine.cc \
       test_geo_witness.cc \
       test_security_context.cc \
       test_telemetry_engine.cc \
       test_tls_handshake_manager.cc \
       test_logger.cc \
       test_metrics_registry.cc \
       test_clock.cc \
       test_cert_expiry.cc \
       test_l2_binding.cc \
       test_transcript.cc \
       test_witness_auth.cc \
       test_replay_window.cc \
       test_metrics_integration.cc \
       test_ml_online_learning.cc \
       test_nist_validation.cc \
       test_revision_r1.cc \
       test_wire_size.cc \
       test_kinematic_ramp.cc

# Production .cc files split out from the IOAV headers. Each gets
# a "prod_" prefixed .o below so names never collide with a test
# file and so one .o is shared by every test that links it.
#
# HandshakeProtocol.cc is the pure-fields layer (no OMNeT++ deps);
# its sibling HandshakeProtocolWsm.cc lives in the OMNeT++ build
# only because it needs SecureQuicWSM_m.h.
#
# NOT listed here:
#   ../time/Clock.cc       — SimTimeClock body pulls in <omnetpp.h>.
#                             Tests use FakeClock which is header-only
#                             (see ../time/Clock.h) so the test binary
#                             never needs the production body.
PROD_SRCS   = ../crypto/CryptoEngine.cc \
              ../crypto/CryptoResult.cc \
              ../crypto/SimulatedCA.cc \
              ../tls/TlsHybridEngine.cc \
              ../tls/HandshakeProtocol.cc \
              ../identity/VehicleIdentity.cc \
              ../security/WitnessReport.cc \
              ../security/ReplayWindow.cc \
              ../IoavSecurity.cc

OBJDIR     ?= build
BINDIR     ?= bin
OBJS        = $(SRCS:%.cc=$(OBJDIR)/%.o)
PROD_OBJS   = $(OBJDIR)/prod_CryptoEngine.o \
              $(OBJDIR)/prod_CryptoResult.o \
              $(OBJDIR)/prod_SimulatedCA.o \
              $(OBJDIR)/prod_TlsHybridEngine.o \
              $(OBJDIR)/prod_HandshakeProtocol.o \
              $(OBJDIR)/prod_VehicleIdentity.o \
              $(OBJDIR)/prod_WitnessReport.o \
              $(OBJDIR)/prod_ReplayWindow.o \
              $(OBJDIR)/prod_IoavSecurity.o
DEPS        = $(OBJS:.o=.d) $(PROD_OBJS:.o=.d) \
              $(BENCH_OBJS:.o=.d) $(BENCH_IDS_OBJS:.o=.d) $(PENTEST_OBJS:.o=.d)
TARGET      = $(BINDIR)/ioav_tests

# -MMD -MP: emit .d files so header edits trigger rebuilds of
# every .o that #included the touched header. Without this,
# editing CryptoEngine.h would leave stale .o files linked in.
CXXFLAGS    = $(CXXSTD) $(WARN) $(OPT) $(INCLUDES) -MMD -MP

# ── Benchmark / Pentest binaries (Phase 4 Steps 3-5) ─────────
# Each has its own CATCH_CONFIG_MAIN so it cannot share test_main.o.
BENCH_SRCS      = bench_crypto.cc
BENCH_OBJS      = $(BENCH_SRCS:%.cc=$(OBJDIR)/%.o)
BENCH_TARGET    = $(BINDIR)/ioav_bench

BENCH_IDS_SRCS  = bench_ids.cc
BENCH_IDS_OBJS  = $(BENCH_IDS_SRCS:%.cc=$(OBJDIR)/%.o)
BENCH_IDS_TARGET = $(BINDIR)/ioav_bench_ids

PENTEST_SRCS    = pentest_attack_vectors.cc
PENTEST_OBJS    = $(PENTEST_SRCS:%.cc=$(OBJDIR)/%.o)
PENTEST_TARGET  = $(BINDIR)/ioav_pentest

ACVP_SRCS       = acvp_harness.cc
ACVP_OBJS       = $(ACVP_SRCS:%.cc=$(OBJDIR)/%.o)
ACVP_TARGET     = $(BINDIR)/ioav_acvp

.PHONY: all run verbose list asan valgrind clean help bench bench-ids pentest acvp build-bench build-bench-ids build-pentest build-acvp build-entropy
.DEFAULT_GOAL := all

all: $(TARGET)

$(TARGET): $(OBJS) $(PROD_OBJS) | $(BINDIR)
	@echo "  LINK    $@"
	@$(CXX) $(CXXFLAGS) -o $@ $(OBJS) $(PROD_OBJS) $(LIBS)
	@echo "  BUILT   $@"

$(OBJDIR)/%.o: %.cc | $(OBJDIR)
	@echo "  CXX     $<"
	@$(CXX) $(CXXFLAGS) -c $< -o $@

# Production .cc files live one directory up; give them a `prod_`
# prefix in the obj dir so the names never collide with a test file.
$(OBJDIR)/prod_CryptoEngine.o: ../crypto/CryptoEngine.cc | $(OBJDIR)
	@echo "  CXX     $<"
	@$(CXX) $(CXXFLAGS) -c $< -o $@

$(OBJDIR)/prod_CryptoResult.o: ../crypto/CryptoResult.cc | $(OBJDIR)
	@echo "  CXX     $<"
	@$(CXX) $(CXXFLAGS) -c $< -o $@

$(OBJDIR)/prod_SimulatedCA.o: ../crypto/SimulatedCA.cc | $(OBJDIR)
	@echo "  CXX     $<"
	@$(CXX) $(CXXFLAGS) -c $< -o $@

$(OBJDIR)/prod_TlsHybridEngine.o: ../tls/TlsHybridEngine.cc | $(OBJDIR)
	@echo "  CXX     $<"
	@$(CXX) $(CXXFLAGS) -c $< -o $@

$(OBJDIR)/prod_HandshakeProtocol.o: ../tls/HandshakeProtocol.cc | $(OBJDIR)
	@echo "  CXX     $<"
	@$(CXX) $(CXXFLAGS) -c $< -o $@

$(OBJDIR)/prod_VehicleIdentity.o: ../identity/VehicleIdentity.cc | $(OBJDIR)
	@echo "  CXX     $<"
	@$(CXX) $(CXXFLAGS) -c $< -o $@

$(OBJDIR)/prod_WitnessReport.o: ../security/WitnessReport.cc | $(OBJDIR)
	@echo "  CXX     $<"
	@$(CXX) $(CXXFLAGS) -c $< -o $@

$(OBJDIR)/prod_ReplayWindow.o: ../security/ReplayWindow.cc | $(OBJDIR)
	@echo "  CXX     $<"
	@$(CXX) $(CXXFLAGS) -c $< -o $@

$(OBJDIR)/prod_IoavSecurity.o: ../IoavSecurity.cc | $(OBJDIR)
	@echo "  CXX     $<"
	@$(CXX) $(CXXFLAGS) -c $< -o $@

$(OBJDIR) $(BINDIR):
	@mkdir -p $@

-include $(DEPS)

run: $(TARGET)
	@./$(TARGET) --reporter=compact

verbose: $(TARGET)
	@./$(TARGET) -s

list: $(TARGET)
	@./$(TARGET) --list-tests || true

# ASan lives in its own objdir/bindir so `make asan` never
# interferes with `make` and the two builds can coexist. The
# LIBOQS_PREFIX override is forwarded so CI runs (which install
# liboqs under $GITHUB_WORKSPACE/liboqs-install) pick up the
# sanitized build against the same prefix.
asan:
	@$(MAKE) --no-print-directory all \
	    OBJDIR=build-asan BINDIR=bin-asan \
	    LIBOQS_PREFIX="$(LIBOQS_PREFIX)" \
	    OPT="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer"
	@./bin-asan/ioav_tests --reporter=compact

valgrind: $(TARGET)
	@valgrind --leak-check=full --error-exitcode=1 ./$(TARGET)

# ── Phase 4 targets ──────────────────────────────────────────
# Build-only targets (used by Dockerfile and CI build steps).
build-bench: $(BENCH_TARGET)
build-bench-ids: $(BENCH_IDS_TARGET)
build-pentest: $(PENTEST_TARGET)

# Build + run targets (used by developers and CI run steps).
bench: $(BENCH_TARGET)
	@echo "=== Crypto Benchmarks ==="
	@./$(BENCH_TARGET) --benchmark-samples=100

$(BENCH_TARGET): $(BENCH_OBJS) $(PROD_OBJS) | $(BINDIR)
	@echo "  LINK    $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LIBS)

bench-ids: $(BENCH_IDS_TARGET)
	@echo "=== IDS Pipeline Benchmarks ==="
	@./$(BENCH_IDS_TARGET) --benchmark-samples=50

$(BENCH_IDS_TARGET): $(BENCH_IDS_OBJS) $(PROD_OBJS) | $(BINDIR)
	@echo "  LINK    $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LIBS)

pentest: $(PENTEST_TARGET)
	@echo "=== Security Pentest Suite ==="
	@./$(PENTEST_TARGET) --reporter=compact

$(PENTEST_TARGET): $(PENTEST_OBJS) $(PROD_OBJS) | $(BINDIR)
	@echo "  LINK    $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LIBS)

build-acvp: $(ACVP_TARGET)

acvp: $(ACVP_TARGET)
	@echo "=== NIST ACVP Validation Harness ==="
	@./$(ACVP_TARGET) all

$(ACVP_TARGET): $(ACVP_OBJS) $(PROD_OBJS) | $(BINDIR)
	@echo "  LINK    $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LIBS)

# ────────────────────────────────────────────────────────────────
# R2-REALISM: project-specific entropy collector.  Links against
# the same CryptoEngine the simulation uses, so SP 800-90B /
# SP 800-22 assessments reflect the entropy the project actually
# consumes — not a generic `openssl rand` sample.
# ────────────────────────────────────────────────────────────────
ENTROPY_SRCS   = collect_entropy.cc
ENTROPY_OBJS   = $(ENTROPY_SRCS:%.cc=$(OBJDIR)/%.o)
ENTROPY_TARGET = $(BINDIR)/ioav_entropy

build-entropy: $(ENTROPY_TARGET)

$(ENTROPY_TARGET): $(ENTROPY_OBJS) $(PROD_OBJS) | $(BINDIR)
	@echo "  LINK    $@"
	@$(CXX) $(CXXFLAGS) -o $@ $^ $(LIBS)

clean:
	@rm -rf build build-asan bin bin-asan
	@echo "  CLEANED"

help:
	@echo "Targets:"
	@echo "  make           - build test binary"
	@echo "  make run       - build and run all tests"
	@echo "  make verbose   - run tests with full output"
	@echo "  make list      - list all test cases"
	@echo "  make asan      - build with sanitizers (separate objdir) and run"
	@echo "  make valgrind  - run under valgrind"
	@echo "  make bench          - build + run crypto benchmarks"
	@echo "  make bench-ids      - build + run IDS benchmarks"
	@echo "  make pentest        - build + run security pentest"
	@echo "  make acvp           - build + run NIST ACVP validation harness"
	@echo "  make build-bench    - compile crypto bench binary only"
	@echo "  make build-bench-ids- compile IDS bench binary only"
	@echo "  make build-pentest  - compile pentest binary only"
	@echo "  make clean          - remove build artifacts"
