#include <unity.h>

#include <microStore/Adapters/UniversalFileSystem.h>

#include "microReticulum.h"
#include "microReticulum/Cryptography/Stamps.h"

#include <stdlib.h>
#include <unistd.h>

using RNS::Utilities::OS;
namespace Stamps = RNS::Cryptography::Stamps;

static const double COST = 6;
static const double NEVER = 90;   // far too much work to ever finish

class RecordingInterface : public RNS::InterfaceImpl {
public:
	RecordingInterface() : RNS::InterfaceImpl("RecordingInterface") { _IN = true; _OUT = true; _online = true; }
	virtual bool send_outgoing(const RNS::Bytes& data) {
		sent.push_back(data);
		InterfaceImpl::handle_outgoing(data);
		return true;
	}
	// The payloads of the packets sent since the last call, for one packet type
	std::vector<RNS::Bytes> take(uint8_t type) {
		std::vector<RNS::Bytes> payloads;
		for (const RNS::Bytes& raw : sent) if ((raw.data()[0] & 0x03) == type) payloads.push_back(raw.mid(19));
		sent.clear();
		return payloads;
	}
	std::vector<RNS::Bytes> sent;
};

static RecordingInterface* radio_impl = new RecordingInterface();
static RNS::Interface radio(radio_impl);
static RNS::Reticulum reticulum({RNS::Type::NONE});

static void run(double seconds) {
	double end = OS::time() + seconds;
	while (OS::time() < end) {
		reticulum.loop();
		OS::sleep(0.005);
	}
}

// 80 is more than the old cache of finished stamps could hold. Once it was full,
// a new stamp could be thrown out before it was used, and was then searched for again.
void testEveryPathRequestIsSentOnce() {
	radio_impl->sent.clear();
	for (int i = 0; i < 80; ++i) {
		RNS::Bytes wanted = RNS::Cryptography::random(16);
		RNS::Transport::request_path(wanted);
		for (int tick = 0; tick < 5; ++tick) RNS::Transport::stamp_tick();
		std::vector<RNS::Bytes> requests = radio_impl->take(RNS::Type::Packet::DATA);
		TEST_ASSERT_EQUAL_MESSAGE(1, requests.size(), "path requests sent");
		TEST_ASSERT_EQUAL_MESSAGE(64, requests[0].size(), "stamped format");
		TEST_ASSERT_TRUE_MESSAGE(Stamps::stamp_valid(requests[0].right(14), COST, wanted + requests[0].mid(32, 16)), "stamp valid");
	}
}

void testPathRequestDoesNotWaitForAnnounceStamp() {
	RNS::Transport::set_stamp_values(NEVER, COST, COST, NEVER, COST);
	RNS::Identity identity(true);
	RNS::Destination slow(identity, RNS::Type::Destination::IN, RNS::Type::Destination::SINGLE, "test", "slow");
	slow.announce(RNS::Bytes("slow"));
	TEST_ASSERT_TRUE(slow.stamp_job_queued());
	radio_impl->sent.clear();

	RNS::Transport::request_path(RNS::Cryptography::random(16));
	RNS::Transport::stamp_tick();
	TEST_ASSERT_EQUAL_MESSAGE(1, radio_impl->take(RNS::Type::Packet::DATA).size(), "path requests sent");
	TEST_ASSERT_TRUE_MESSAGE(slow.stamp_job_queued(), "announce still waiting");
}

// Destinations remembered by a version without stamps have no announced cost.
// Python then uses the default, and enforcing nodes refuse anything less.
void testLinkRequestIsStampedWhenNoCostWasAnnounced() {
	RNS::Transport::set_stamp_values(COST, COST, COST, COST, COST);
	RNS::Identity identity(true);
	RNS::Destination remote(identity, RNS::Type::Destination::OUT, RNS::Type::Destination::SINGLE, "test", "remote");
	RNS::Identity::remember(RNS::Cryptography::random(32), remote.hash(), identity.get_public_key());

	for (int i = 0; i < 4; ++i) {
		radio_impl->sent.clear();
		RNS::Link link(remote);
		run(0.5);
		std::vector<RNS::Bytes> requests = radio_impl->take(RNS::Type::Packet::LINKREQUEST);
		TEST_ASSERT_EQUAL_MESSAGE(1, requests.size(), "link requests sent");
		TEST_ASSERT_TRUE_MESSAGE(Stamps::stamp_valid(requests[0].left(32), COST, remote.hash() + requests[0].mid(32, 32)), "key is stamped");
		link.teardown();
	}
}

static RNS::Destination* retry_to = nullptr;
static std::vector<RNS::Link> retries;

static void retry(RNS::Link& link) {
	for (int i = 0; i < 8; ++i) retries.push_back(RNS::Link(*retry_to));
}

// Opening links from the closed callback adds to the list of stamp jobs, which
// must not be in use at that moment. Only a memory checker shows this reliably.
void testLinkCanBeRetriedWhenItsStampTimesOut() {
	RNS::Transport::set_stamp_values(COST, COST, 40, COST, COST);
	RNS::Identity identity(true);
	RNS::Destination remote(identity, RNS::Type::Destination::OUT, RNS::Type::Destination::SINGLE, "test", "retry");
	RNS::Identity::remember(RNS::Cryptography::random(32), remote.hash(), identity.get_public_key());
	retry_to = &remote;

	RNS::Link link(remote, nullptr, retry);
	run(RNS::Type::Transport::LINK_STAMP_TIMEOUT + 1);
	TEST_ASSERT_EQUAL(RNS::Type::Link::CLOSED, link.status());
	TEST_ASSERT_EQUAL(8, retries.size());
}

void setUp(void) {}
void tearDown(void) {}

int main(void) {
	// Everything here is written relative to the working directory
	char dir[] = "/tmp/test_stamp_jobs.XXXXXX";
	if (!mkdtemp(dir) || chdir(dir) != 0) return 1;

	microStore::FileSystem filesystem{microStore::Adapters::UniversalFileSystem()};
	filesystem.init();
	OS::register_filesystem(filesystem);

	RNS::Transport::set_stamp_values(COST, COST, COST, COST, COST);
	RNS::Transport::register_interface(radio);
	reticulum = RNS::Reticulum();
	reticulum.transport_enabled(true);
	reticulum.probe_destination_enabled(false);
	reticulum.remote_management_enabled(false);
	reticulum.start();

	UNITY_BEGIN();
	RUN_TEST(testEveryPathRequestIsSentOnce);
	RUN_TEST(testLinkRequestIsStampedWhenNoCostWasAnnounced);
	RUN_TEST(testPathRequestDoesNotWaitForAnnounceStamp);
	RUN_TEST(testLinkCanBeRetriedWhenItsStampTimesOut);
	return UNITY_END();
}
