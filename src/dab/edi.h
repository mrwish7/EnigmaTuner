#pragma once
// ETI-NI -> EDI (ETSI TS 102 693 / TS 102 821): AF packets with *ptr DETI, deti and est tags,
// as produced by eti2edi; optional PFT fragmentation for UDP.
#include <cstdint>
#include <vector>

#include "dab/eti.h"

// One AF packet for the frame (full ensemble). seq is the AF sequence number.
void build_edi_af(const EtiFrame& f, bool with_fic, uint16_t seq, std::vector<uint8_t>& out);

// PFT fragmentation without FEC or addressing: each fragment fits max_payload bytes of payload.
class PftFragmenter {
public:
	explicit PftFragmenter(size_t max_payload = 1400) : max_(max_payload) {}
	std::vector<std::vector<uint8_t>> fragment(const std::vector<uint8_t>& af);

private:
	size_t max_;
	uint16_t pseq_ = 0;
};

// What a UDP payload is: "EDI AF", "EDI PF" or nullptr
const char* edi_kind(const uint8_t* p, size_t n);
