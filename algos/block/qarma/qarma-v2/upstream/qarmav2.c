#include <stdint.h>
#include "qarmav2.h"

#define ENCRYPT 0
#define DECRYPT 1

static const uint8_t sbox[2][16] = {
	{
		0x4, 0x7, 0x9, 0xb,
		0xc, 0x6, 0xe, 0xf,
		0x0, 0x5, 0x1, 0xd,
		0x8, 0x3, 0x2, 0xa
	},
	{
		0x8, 0xa, 0xe, 0xd,
		0x0, 0x9, 0x5, 0x1,
		0xc, 0x2, 0xf, 0x3,
		0x4, 0xb, 0x6, 0x7
	}
};

static uint64_t state_sbox(uint64_t state, uint16_t inverse) {
	uint64_t result = 0;
	for(uint16_t i = 0; i < 16; i++) {	
		uint8_t nibble = (state >> (i * 4)) & 0xf;
		result |= ((uint64_t) sbox[inverse][nibble]) << (i * 4);
	}

	return result;
}

static const uint8_t midori[2][16] = {
	{
		0x0, 0xb, 0x6, 0xd,
		0xa, 0x1, 0xc, 0x7,
		0x5, 0xe, 0x3, 0x8,
		0xf, 0x4, 0x9, 0x2
	},
	{
		0x0, 0x5, 0xf, 0xa,
		0xd, 0x8, 0x2, 0x7,
		0xb, 0xe, 0x4, 0x1,
		0x6, 0x3, 0x9, 0xc
	}
};

static uint64_t state_shuffle(uint64_t state, uint16_t inverse) {
	uint64_t new_state = 0;
	for(uint16_t i = 0; i < 16; i++) {	
		uint8_t nibble = (state >> ((15 - midori[inverse][i]) * 4)) & 0xf;
		new_state |= ((uint64_t) nibble) << (60 - i*4);
	}

	return new_state;
}

static const uint8_t tweak_schedule[2][16] = {
	{
		0x1, 0xa, 0xe, 0x6,
		0x2, 0x9, 0xd, 0x5,
		0x0, 0x8, 0xc, 0x4,
		0x3, 0xb, 0xf, 0x7
	},
	{
		0x8, 0x0, 0x4, 0xc,
		0xb, 0x7, 0x3, 0xf,
		0x9, 0x5, 0x1, 0xd,
		0xa, 0x6, 0x2, 0xe
	}
};

static uint64_t tweak_shuffle(uint64_t tweak ,uint16_t inverse) {
	uint64_t new_tweak = 0;
	for(uint16_t i = 0; i < 16; i++) {	
		uint8_t nibble = (tweak >> ((15 - tweak_schedule[inverse][i]) * 4)) & 0xf;
		new_tweak |= ((uint64_t) nibble) << (60 - i*4);
	}

	return new_tweak;
}

static uint8_t left_rotate4(uint8_t byte, uint8_t rot) {
	byte &= 0x0F;
	rot &= 0x03;

	byte <<= rot;
	byte |= (byte & 0xF0) >> 4;

	byte &= 0x0F;
	return byte;
}

static uint64_t diffusion_matrix(uint64_t state) {
	uint64_t new_state = 0;

	for(uint16_t i = 0; i < 16; i++) {
		uint8_t row = i >> 2; // i / 4;
		uint8_t col = i & 3; // i % 4;

		uint8_t nibble0 = 0;
		uint8_t nibble1 = (state >> ((15 - ((row + 1) & 3) * 4 - col) * 4)) & 0xf;
		uint8_t nibble2 = (state >> ((15 - ((row + 2) & 3) * 4 - col) * 4)) & 0xf;
		uint8_t nibble3 = (state >> ((15 - ((row + 3) & 3) * 4 - col) * 4)) & 0xf;
		
		nibble1 = left_rotate4(nibble1, 1);
		nibble2 = left_rotate4(nibble2, 2);
		nibble3 = left_rotate4(nibble3, 3);
		
		nibble0 = nibble0 ^ nibble1 ^ nibble2 ^ nibble3;

		new_state |= ((uint64_t) nibble0) << (60 - i*4);
	}

	return new_state;
}

/*
Round constant LSFR, commented out because of pre computed values

static uint64_t psi(uint64_t in) {
	uint64_t spill, tmp;
	spill = in >> 51;
	tmp = (in << 13) ^ (spill << 50) ^ (spill << 33) ^ (spill << 19) ^ spill;
	spill = tmp >> 54;
	tmp = (tmp << 10) ^ (spill << 50) ^ (spill << 33) ^ (spill << 19) ^ spill;
	return tmp;
}
*/

// Pre computed round constants
static const uint64_t c[10] = {
	0x0, 0x0,
	0x243f6a8885a308d3,
	0x3b92eeee967a1ffd,
	0x5370afe1b69dc900,
	0x134c3e4b47a1b8f1,
	0xbd549ce34941a639,
	0xddc9f44e457eab34,
	0xb2fb76a0b066e541,
	0xa392c80546297cde
};
const uint64_t alpha = 0x13198a2e03707344;
const uint64_t beta = 0x249ea1b3c5118ce3;

static uint64_t orthomorphism(uint64_t word, uint16_t inverse) {
	if(inverse) {
		word = ((word << 1) | (word >> 63)) ^ ((word >> 61) & 0x2);
	} else {
		word = ((word >> 1) | (word << 63)) ^ (word >> 63);
	}
	return word;
}

void QARMAV264(uint16_t op, uint64_t *key, uint64_t *w, uint64_t *tweak, uint64_t *in, uint64_t *out) {
	uint64_t state = in[0] ^ key[0];

	state = state_sbox(state, 0);

	// Forward
	uint64_t i = 1;
	while(i <= QARMAV264_ROUNDS) {
		uint16_t i_mod = i & 0x1;

		state = state ^ key[i_mod] ^ tweak[i_mod] ^ c[i];
		// S.M.t
			// t
		state = state_shuffle(state, 0);
			// M
		state = diffusion_matrix(state);
			// S
		state = state_sbox(state, 0);

		tweak[i_mod] = tweak_shuffle(tweak[i_mod], !i_mod);
	
		i++;
	}

	key[0] = orthomorphism(key[0], 0);
	key[1] = orthomorphism(key[1], 1);

	if(op == ENCRYPT) {
		key[0] ^= alpha;
		key[1] ^= beta;
	} else if(op == DECRYPT) {
		key[0] ^= orthomorphism(beta, 0);
		key[1] ^= orthomorphism(alpha, 1);
	} else {
		return;
	}

	// Reflector
	state = state_shuffle(state, 0);
	state ^= w[(QARMAV264_ROUNDS + 1) & 0x1];
	state = diffusion_matrix(state);
	state ^= w[QARMAV264_ROUNDS & 0x1];
	state = state_shuffle(state, 1);

	// Backward
	i = QARMAV264_ROUNDS;
	while(i > 0) {
		uint16_t i_mod = (i + 1) & 0x1;

		// !t.!M.!S
			// !S
		state = state_sbox(state, 1);
			// !M
		state = diffusion_matrix(state);
			// !t
		state = state_shuffle(state, 1);

		state = state ^ key[i_mod] ^ tweak[i_mod] ^ c[i];

		if(i > 2) {
			tweak[i_mod] = tweak_shuffle(tweak[i_mod], !i_mod);
		}

		i--;
	}

	state = state_sbox(state, 1);

	out[0] = state ^ key[1];
}

void QARMAV264_encrypt(uint64_t *plaintext, uint64_t *key, uint64_t *tweak, uint64_t *ciphertext) {
	uint64_t w[2] = {
		orthomorphism(orthomorphism(key[0], 0), 0),
		orthomorphism(orthomorphism(key[1], 1), 1)
	};

	for(uint16_t i = 0; i < QARMAV264_ROUNDS - 1; i++) {
		tweak[0] = tweak_shuffle(tweak[0], 0);
	}

	QARMAV264(ENCRYPT, key, w, tweak, plaintext, ciphertext);
}

void QARMAV264_decrypt(uint64_t *ciphertext, uint64_t *key, uint64_t *tweak, uint64_t *plaintext) {
	uint64_t tmp;
	
	uint64_t w[2] = {
		orthomorphism(orthomorphism(key[1], 1), 1),
		orthomorphism(orthomorphism(key[0], 0), 0)
	};

	key[0] = orthomorphism(key[0], 0) ^ alpha;
	key[1] = orthomorphism(key[1], 1) ^ beta;
	tmp = key[0];
	key[0] = key[1];
	key[1] = tmp;

	tmp = tweak[0];
	tweak[0] = tweak[1];
	tweak[1] = tmp;
	for(uint16_t i = 0; i < QARMAV264_ROUNDS - 1; i++) {
		tweak[0] = tweak_shuffle(tweak[0], 0);
	}

	QARMAV264(DECRYPT, key, w, tweak, ciphertext, plaintext);
}
