CXX ?= c++
CPPFLAGS := -Iinclude
CXXFLAGS ?= -std=c++23 -O2 -g -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=3
LDFLAGS ?= -Wl,-z,relro,-z,now
LDLIBS := -lcrypto -pthread -Wl,-rpath,'$$ORIGIN'

BUILD := build
CORE_SRCS := $(wildcard src/*.cpp)
CORE_OBJS := $(CORE_SRCS:src/%.cpp=$(BUILD)/%.o)
ADMIN_OBJ := $(BUILD)/cli/aegis_admin.o
CLIENT_OBJ := $(BUILD)/cli/aegis_client.o
TEST_OBJ := $(BUILD)/tests/tests.o

.PHONY: all clean test check release

all: $(BUILD)/aegis-admin $(BUILD)/aegis-client $(BUILD)/aegis-tests

$(BUILD)/aegis-admin: $(CORE_OBJS) $(ADMIN_OBJ) $(BUILD)/libaegispgp.so
	$(CXX) $(LDFLAGS) $^ $(LDLIBS) -o $@

$(BUILD)/aegis-client: $(CORE_OBJS) $(CLIENT_OBJ) $(BUILD)/libaegispgp.so
	$(CXX) $(LDFLAGS) $^ $(LDLIBS) -o $@

$(BUILD)/aegis-tests: $(CORE_OBJS) $(TEST_OBJ) $(BUILD)/libaegispgp.so
	$(CXX) $(LDFLAGS) $^ $(LDLIBS) -o $@

$(BUILD)/libaegispgp.so: $(wildcard pgp/*.go pgp/peer/*.go) pgp/client-credentials.json pgp/go.mod pgp/go.sum pgp/request-signer.asc pgp/reply-recipient.asc
	@mkdir -p $(BUILD)
	cd pgp && go build -buildvcs=false -trimpath -buildmode=c-shared -ldflags "-s -w -extldflags=-Wl,-soname,libaegispgp.so" -o ../$@ .

$(BUILD)/%.o: src/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/cli/%.o: src/cli/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/tests/%.o: tests/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -c $< -o $@

test: $(BUILD)/aegis-tests
	./$(BUILD)/aegis-tests

check: all test

release:
	$(MAKE) clean
	$(MAKE) CXXFLAGS='-std=c++23 -O3 -DNDEBUG -flto -fPIE -ffunction-sections -fdata-sections -fvisibility=hidden -fvisibility-inlines-hidden -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=3' LDFLAGS='-flto -pie -Wl,--gc-sections,-z,relro,-z,now' all
	strip --strip-all $(BUILD)/aegis-admin $(BUILD)/aegis-client

clean:
	rm -rf -- $(BUILD)

-include $(CORE_OBJS:.o=.d) $(ADMIN_OBJ:.o=.d) $(CLIENT_OBJ:.o=.d) $(TEST_OBJ:.o=.d)

