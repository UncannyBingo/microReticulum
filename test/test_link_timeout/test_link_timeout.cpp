#include <unity.h>

#include <microStore/Adapters/UniversalFileSystem.h>

#include "microReticulum.h"
#include "microReticulum/Cryptography/X25519.h"
#include "microReticulum/Cryptography/Ed25519.h"

#ifndef ARDUINO
#include <stdlib.h>
#include <unistd.h>
#endif

#ifndef RNS_BLOCK_UNRESPONSIVE_ANNOUNCE
#define RNS_BLOCK_UNRESPONSIVE_ANNOUNCE 1
#endif

using RNS::Utilities::OS;

// Stands in for a radio: sends and receives, and counts what it sends
class RadioInterface : public RNS::InterfaceImpl {
public:
	RadioInterface() : RNS::InterfaceImpl("RadioInterface") { _IN = true; _OUT = true; _bitrate = 1000000; }
	virtual bool send_outgoing(const RNS::Bytes& data) {
		const uint8_t* raw = data.data();
		if ((raw[0] & 0x03) == RNS::Type::Packet::ANNOUNCE) {
			++announces;
			size_t context = (raw[0] & 0x40) ? 34 : 18;
			if (raw[context] == RNS::Type::Packet::PATH_RESPONSE) ++path_responses;
		}
		else if ((raw[0] & 0x03) == RNS::Type::Packet::DATA && raw[18] == RNS::Type::Packet::LINKCLOSE) ++link_closes;
		InterfaceImpl::handle_outgoing(data);
		return true;
	}
	int announces = 0;
	int path_responses = 0;
	int link_closes = 0;
};

static RadioInterface* radio_impl = new RadioInterface();
static RNS::Interface radio(radio_impl);
static RNS::Reticulum reticulum({RNS::Type::NONE});
static RNS::Destination server({RNS::Type::NONE});

static void run(double seconds) {
	double end = OS::time() + seconds;
	while (OS::time() < end) {
		reticulum.loop();
		OS::sleep(0.05);
	}
}

// A link request as another node would send it. The initiator then goes quiet.
static RNS::Link open_link() {
	size_t before = RNS::Transport::active_links().size();
	RNS::Bytes raw("\x02");
	uint8_t hops = 0, context = 0;
	raw.append(&hops, 1);
	raw.append(server.hash());
	raw.append(&context, 1);
	raw.append(RNS::Cryptography::X25519PrivateKey::generate()->public_key()->public_bytes());
	raw.append(RNS::Cryptography::Ed25519PrivateKey::generate()->public_key()->public_bytes());
	radio.handle_incoming(raw);
	TEST_ASSERT_EQUAL_UINT32(before + 1, RNS::Transport::active_links().size());
	for (const RNS::Link& link : RNS::Transport::active_links()) {
		if (link.status() == RNS::Type::Link::HANDSHAKE) return link;
	}
	TEST_FAIL_MESSAGE("no new link");
	return {RNS::Type::NONE};
}

static RNS::Bytes announce_from(RNS::Destination& remote) {
	RNS::Packet announce = remote.announce(RNS::Bytes("test"), false, {RNS::Type::NONE}, {RNS::Type::NONE}, false);
	announce.pack();
	return announce.raw();
}

// Deregistered, so that its announces count as coming from another node
static RNS::Destination make_remote() {
	RNS::Identity identity(true);
	RNS::Destination remote(identity, RNS::Type::Destination::IN, RNS::Type::Destination::SINGLE, "test", "remote");
	RNS::Transport::deregister_destination(remote);
	return remote;
}

static void request_path(const RNS::Bytes& destination_hash) {
	static uint8_t tag = 0;
	RNS::Destination control({RNS::Type::NONE}, RNS::Type::Destination::OUT, RNS::Type::Destination::PLAIN, "rnstransport", "path.request");
	uint8_t head[2] = {0x08, 0x00}, context = 0, tag_bytes[16];
	memset(tag_bytes, ++tag, sizeof(tag_bytes));
	RNS::Bytes raw(head, 2);
	raw.append(control.hash());
	raw.append(&context, 1);
	raw.append(destination_hash);
	raw.append(server.hash());	// stands in for the sender's transport ID
	raw.append(tag_bytes, sizeof(tag_bytes));
	// Any stamp will do, because main() sets the costs to 0
	uint8_t extension[2 + RNS::Type::Identity::STAMPLENGTH] = {RNS::Type::Identity::EXTPAYLOADMARKER};
	raw.append(extension, sizeof(extension));
	radio.handle_incoming(raw);
}

void test_silent_link_is_closed() {
	RNS::Link link = open_link();
	link.status(RNS::Type::Link::ACTIVE);
	int closes = radio_impl->link_closes;
	link.last_inbound(OS::time() - RNS::Type::Link::STALE_TIME - 60);
	run(4);
	TEST_ASSERT_EQUAL_INT(RNS::Type::Link::CLOSED, link.status());
	TEST_ASSERT_EQUAL_UINT32(0, RNS::Transport::active_links().size());
	TEST_ASSERT_EQUAL_INT(closes + 1, radio_impl->link_closes);
}

void test_quiet_link_is_kept_until_the_limit() {
	RNS::Link link = open_link();
	link.status(RNS::Type::Link::ACTIVE);
	link.last_inbound(OS::time() - RNS::Type::Link::STALE_TIME + 30);
	run(3);
	TEST_ASSERT_EQUAL_INT(RNS::Type::Link::ACTIVE, link.status());
	TEST_ASSERT_EQUAL_UINT32(1, RNS::Transport::active_links().size());
	link.teardown();
	run(3);
	TEST_ASSERT_EQUAL_UINT32(0, RNS::Transport::active_links().size());
}

// Past the limit it gets a last few seconds, in which it can still be saved
void test_stale_link_gets_a_grace_period() {
	RNS::Link link = open_link();
	link.status(RNS::Type::Link::ACTIVE);
	link.last_inbound(OS::time() - RNS::Type::Link::STALE_TIME - 1);
	run(2);
	TEST_ASSERT_EQUAL_INT(RNS::Type::Link::STALE, link.status());
	run(6);
	TEST_ASSERT_EQUAL_INT(RNS::Type::Link::CLOSED, link.status());
}

void test_unfinished_link_is_closed() {
	RNS::Link link = open_link();
	run(2);
	TEST_ASSERT_EQUAL_INT(RNS::Type::Link::HANDSHAKE, link.status());
	link.request_time(OS::time() - link.establishment_timeout() - 1);
	run(3);
	TEST_ASSERT_EQUAL_INT(RNS::Type::Link::CLOSED, link.status());
	TEST_ASSERT_EQUAL_UINT32(0, RNS::Transport::active_links().size());
}

void test_only_unresponsive_paths_keep_a_state() {
	for (int i = 0; i < 5; i++) {
		RNS::Destination remote = make_remote();
		radio.handle_incoming(announce_from(remote));
		TEST_ASSERT_TRUE(RNS::Transport::has_path(remote.hash()));
	}
	TEST_ASSERT_EQUAL_UINT32(0, RNS::Transport::path_states().size());

	RNS::Destination remote = make_remote();
	radio.handle_incoming(announce_from(remote));
	RNS::Transport::mark_path_unresponsive(remote.hash());
	TEST_ASSERT_TRUE(RNS::Transport::path_is_unresponsive(remote.hash()));
	TEST_ASSERT_EQUAL_UINT32(1, RNS::Transport::path_states().size());

	// A new announce clears it
	OS::sleep(1.1);
	radio.handle_incoming(announce_from(remote));
	TEST_ASSERT_FALSE(RNS::Transport::path_is_unresponsive(remote.hash()));
	TEST_ASSERT_EQUAL_UINT32(0, RNS::Transport::path_states().size());

	RNS::Transport::mark_path_unresponsive(remote.hash());
	RNS::Transport::mark_path_responsive(remote.hash());
	TEST_ASSERT_FALSE(RNS::Transport::path_is_unresponsive(remote.hash()));
	TEST_ASSERT_EQUAL_UINT32(0, RNS::Transport::path_states().size());
}

// Built with RNS_BLOCK_UNRESPONSIVE_ANNOUNCE=0, a path is still given out after
// a failed link, as in the Python version
void test_path_request_after_a_failed_link() {
	RNS::Destination remote = make_remote();
	radio.handle_incoming(announce_from(remote));
	run(15);	// let its own rebroadcasts finish
	radio_impl->path_responses = 0;
	request_path(remote.hash());
	run(3);
	TEST_ASSERT_GREATER_THAN_INT(0, radio_impl->path_responses);

	run(12);
	RNS::Transport::mark_path_unresponsive(remote.hash());
	radio_impl->path_responses = 0;
	request_path(remote.hash());
	run(3);
#if RNS_BLOCK_UNRESPONSIVE_ANNOUNCE
	TEST_ASSERT_EQUAL_INT(0, radio_impl->path_responses);
#else
	TEST_ASSERT_GREATER_THAN_INT(0, radio_impl->path_responses);
#endif
}

// A path request that arrives while an announce for the same destination waits to
// be sent sets that announce aside, then puts it back. Putting it back used to
// free the entry still in use, which only a memory checker shows reliably.
void test_held_announce_is_put_back() {
	RNS::Destination remote = make_remote();
	radio.handle_incoming(announce_from(remote));
	TEST_ASSERT_EQUAL_UINT32(1, RNS::Transport::announce_table().count(remote.hash()));
	request_path(remote.hash());
	TEST_ASSERT_EQUAL_UINT32(1, RNS::Transport::held_announces().count(remote.hash()));
	radio_impl->announces = 0;
	double end = OS::time() + 10;
	while (RNS::Transport::held_announces().count(remote.hash()) > 0 && OS::time() < end) run(0.1);
	TEST_ASSERT_EQUAL_UINT32(0, RNS::Transport::held_announces().count(remote.hash()));
	TEST_ASSERT_EQUAL_UINT32(1, RNS::Transport::announce_table().count(remote.hash()));
	run(1);
	TEST_ASSERT_GREATER_THAN_INT(0, radio_impl->announces);
}

void setUp(void) {}
void tearDown(void) {}

int runUnityTests(void) {
	RNS::loglevel(RNS::LOG_WARNING);
#ifndef ARDUINO
	// Everything here is written relative to the working directory
	char dir[] = "/tmp/test_link_timeout.XXXXXX";
	if (!mkdtemp(dir) || chdir(dir) != 0) return 1;
#endif
	microStore::FileSystem filesystem{microStore::Adapters::UniversalFileSystem()};
	filesystem.init();
	OS::register_filesystem(filesystem);
	RNS::Transport::path_table_maxsize(50);
	RNS::Transport::set_stamp_values(0, 0, 0, 0, 0);
	RNS::Transport::register_interface(radio);
	reticulum = RNS::Reticulum();
	reticulum.transport_enabled(true);
	reticulum.start();
	RNS::Identity identity(true);
	server = RNS::Destination(identity, RNS::Type::Destination::IN, RNS::Type::Destination::SINGLE, "test", "server");

	UNITY_BEGIN();
	RUN_TEST(test_silent_link_is_closed);
	RUN_TEST(test_quiet_link_is_kept_until_the_limit);
	RUN_TEST(test_stale_link_gets_a_grace_period);
	RUN_TEST(test_unfinished_link_is_closed);
	RUN_TEST(test_only_unresponsive_paths_keep_a_state);
	RUN_TEST(test_held_announce_is_put_back);
	RUN_TEST(test_path_request_after_a_failed_link);
	int failures = UNITY_END();
	server = {RNS::Type::NONE};
	reticulum = {RNS::Type::NONE};
	return failures;
}

int main(void) {
	return runUnityTests();
}

#ifdef ARDUINO
void setup() {
	delay(2000);
	runUnityTests();
}
void loop() {}
#endif

void app_main() {
	runUnityTests();
}
