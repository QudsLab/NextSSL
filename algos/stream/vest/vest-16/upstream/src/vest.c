/*\
 *
 * A reference implementation of VEST-4, VEST-8, VEST-16 and VEST-32 ciphers including authenticated encryption mode
 * Designed by Sean O'Neil
 * Copyright (c) Synaptic Laboratories Ltd. 2005-2006
 * Patent applications pending
 *
\*/

#include <stdlib.h>
#include <string.h>
#include "ecrypt-sync-ae.h"

#if (ECRYPT_VARIANT == 1)
#define INCLUDE_VEST_4
#elif (ECRYPT_VARIANT == 2)
#define INCLUDE_VEST_8
#elif (ECRYPT_VARIANT == 3)
#define INCLUDE_VEST_16
#elif (ECRYPT_VARIANT == 4)
#define INCLUDE_VEST_32
#endif

#define vest_4_bits				83
#define vest_8_bits				211
#define vest_16_bits			331
#define vest_32_bits			587
#define vest_input_bits			10
#define vest_sealing_rounds		31
#define vest_counters			16
#define hashing_counters		8
#define	vest_f_width			5
#define	rns_f_width				5
#define bit(x,n)				(((x)>>(n))&1)
#define bit8(x,n)				((((x)[(n)>>3])>>((n)&7))&1)
#define bit32(x,n)				((((x)[(n)>>5])>>((n)&31))&1)
#define f5(x,a,b,c,d,e)			(bit32(x,a)|(bit32(x,b)<<1)|(bit32(x,c)<<2)|(bit32(x,d)<<3)|(bit32(x,e)<<4))
#define ob(i)					bit32 (vest_state + vest_counters + 1, i)
#define vest_rotate(x,n,w)		((((x)<<(n))^((x)>>((w)-(n))))&((1<<(w))-1))
#define vest_swap32(x,y)		((t)=(x),(x)=(y),(y)=(t))
#define vest_f_bits				(1 << vest_f_width)
#define vest_f_words			((vest_f_bits+31) >> 5)
#define rns_f_bits				(1 << rns_f_width)
#define rns_f_words				((rns_f_bits+31) >> 5)
#define vest_4_core_words		((vest_4_bits+31)/32)
#define vest_4_words			(vest_counters+1+vest_4_core_words+1)
#define vest_4_family_words		(vest_counters + (vest_4_bits-vest_f_width)*2)
#define vest_8_core_words		((vest_8_bits+31)/32)
#define vest_8_words			(vest_counters+1+vest_8_core_words+1)
#define vest_8_family_words		(vest_counters + (vest_8_bits-vest_f_width)*2)
#define vest_16_core_words		((vest_16_bits+31)/32)
#define vest_16_words			(vest_counters+1+vest_16_core_words+1)
#define vest_16_family_words	(vest_counters + (vest_16_bits-vest_f_width)*2)
#define vest_32_core_words		((vest_32_bits+31)/32)
#define vest_32_words			(vest_counters+1+vest_32_core_words+1)
#define vest_32_family_words	(vest_counters + (vest_32_bits-vest_f_width)*2)

/*\
 *
 * total vest_state size in 32-bit words =
 * 16 (counters) + 1 (diffusor) + vest_W_words {3|7|11|19} (core state) + 1 (feedback)
 *
 * VEST-4:	21
 * VEST-8:  25
 * VEST-16:	29
 * VEST-32:	37
 *
\*/

#if (ECRYPT_VARIANT == 1)
	#define ecrypt_vest_width				4
	#define ecrypt_vest						vest_4_root
	#define ecrypt_vest_structure			vest_4_structure
	#define ecrypt_vest_bits				vest_4_bits
	#define ecrypt_vest_set_key				vest_4_set_key
	#define ecrypt_vest_set_iv				vest_4_set_iv
	#define ecrypt_vest_process_bytes		vest_4_process_bytes
	#define ecrypt_vest_ae_process_bytes	vest_4_ae_process_bytes
	#define ecrypt_vest_generate_bytes		vest_4_generate_bytes
#elif (ECRYPT_VARIANT == 2)
	#define ecrypt_vest_width				8
	#define ecrypt_vest						vest_8_root
	#define ecrypt_vest_structure			vest_8_structure
	#define ecrypt_vest_bits				vest_8_bits
	#define ecrypt_vest_set_key				vest_8_set_key
	#define ecrypt_vest_set_iv				vest_8_set_iv
	#define ecrypt_vest_process_bytes		vest_8_process_bytes
	#define ecrypt_vest_ae_process_bytes	vest_8_ae_process_bytes
	#define ecrypt_vest_generate_bytes		vest_8_generate_bytes
#elif (ECRYPT_VARIANT == 3)
	#define ecrypt_vest_width				16
	#define ecrypt_vest						vest_16_root
	#define ecrypt_vest_structure			vest_16_structure
	#define ecrypt_vest_bits				vest_16_bits
	#define ecrypt_vest_set_key				vest_16_set_key
	#define ecrypt_vest_set_iv				vest_16_set_iv
	#define ecrypt_vest_process_bytes		vest_16_process_bytes
	#define ecrypt_vest_ae_process_bytes	vest_16_ae_process_bytes
	#define ecrypt_vest_generate_bytes		vest_16_generate_bytes
#elif (ECRYPT_VARIANT == 4)
	#define ecrypt_vest_width				32
	#define ecrypt_vest						vest_32_root
	#define ecrypt_vest_structure			vest_32_structure
	#define ecrypt_vest_bits				vest_32_bits
	#define ecrypt_vest_set_key				vest_32_set_key
	#define ecrypt_vest_set_iv				vest_32_set_iv
	#define ecrypt_vest_process_bytes		vest_32_process_bytes
	#define ecrypt_vest_ae_process_bytes	vest_32_ae_process_bytes
	#define ecrypt_vest_generate_bytes		vest_32_generate_bytes
#endif

typedef u32			vest_core_inputs[vest_f_width+1];	/* the output bit index is included in the list */

/* RNS counters widths */

static const u32	rns_w[32] = {11,11,11,11,11,11,11,11,11,11,11,11,11,11,11,11,10,10,10,10,10,10,10,10,10,10,10,10,10,10,10,10};

/* RNS counters feedback functions */

static const u32	rns_f[32][rns_f_words] =
{
	{0xDD1B4B41},	/* [ 0]: 1021       1027=13*79 */
	{0xEE72650D},	/* [ 1]: 1009       1039       */
	{0x93A1E709},	/* [ 2]:  997       1051       */
	{0x9C550E3F},	/* [ 3]:  979=11*89 1069       */
	{0xB23F8963},	/* [ 4]:  961=31*31 1087       */
	{0xCB0E5AAB},	/* [ 5]:  877       1171       */
	{0x9AE3132F},	/* [ 6]:  859       1189=29*41 */
	{0x8DC509C7},	/* [ 7]:  817=19*43 1231       */
	{0xD70D09C9},	/* [ 8]:  811       1237       */
	{0xD6A21F59},	/* [ 9]:  799=17*47 1249       */
	{0xE561B0CB},	/* [10]:  769       1279       */
	{0xC5F84439},	/* [11]:  757       1291       */
	{0xB2E5C68B},	/* [12]:  751       1297       */
	{0xD282E3BD},	/* [13]:  727       1321       */
	{0xD6DD04AB},	/* [14]:  619       1429       */
	{0xECCA941F},	/* [15]:  601       1447       */

	{0x94E74373},	/* [16]:  509        515=5*103 */
	{0x8666525D},	/* [17]:  503        521       */
	{0xD4054B4F},	/* [18]:  487        537=3*179 */
	{0xA3660FAD},	/* [19]:  467        557       */
	{0xC69C15F9},	/* [20]:  461        563       */
	{0xB83A3EC9},	/* [21]:  443        581=7*83  */
	{0xF865319D},	/* [22]:  431        593       */
	{0xE0CE9AC7},	/* [23]:  383        641       */
	{0x8D18BD6D},	/* [24]:  347        677       */
	{0xCD0AF563},	/* [25]:  281        743       */
	{0xEEB5B411},	/* [26]:  263        761       */
	{0xA59C289B},	/* [27]:  251        773       */
	{0xD15B7893},	/* [28]:  227        797       */
	{0x842BB1D3},	/* [29]:  197        827       */
	{0x85F4AB17},	/* [30]:  173        851=23*37 */
	{0xD1E122EF}	/* [31]:  167        857       */
};

static void update_rns_counters (u32 *rns_counter, const u32 *rns_family)
{
	u32				i = vest_counters, *c = rns_counter;
	const u32		*r = rns_family;
	
	for (; i; i--, r++, c++)
	{
		*c = vest_rotate (*c, 1, rns_w[*r]) ^ bit32 (rns_f[*r], f5 (c, 0, 1, 2, 6, 7));
	}
}

/* list of input bit permutations; slightly extended for faster keying */

static const u32	p5[128][5] =
{
	{0,1,2,3,4}, {1,0,2,3,4}, {0,2,1,3,4}, {2,0,1,3,4}, {1,2,0,3,4}, {2,1,0,3,4},
	{0,1,3,2,4}, {1,0,3,2,4}, {0,3,1,2,4}, {3,0,1,2,4}, {1,3,0,2,4}, {3,1,0,2,4},
	{0,2,3,1,4}, {2,0,3,1,4}, {0,3,2,1,4}, {3,0,2,1,4}, {2,3,0,1,4}, {3,2,0,1,4},
	{1,2,3,0,4}, {2,1,3,0,4}, {1,3,2,0,4}, {3,1,2,0,4}, {2,3,1,0,4}, {3,2,1,0,4},
	{0,1,2,4,3}, {1,0,2,4,3}, {0,2,1,4,3}, {2,0,1,4,3}, {1,2,0,4,3}, {2,1,0,4,3},
	{0,1,4,2,3}, {1,0,4,2,3}, {0,4,1,2,3}, {4,0,1,2,3}, {1,4,0,2,3}, {4,1,0,2,3},
	{0,2,4,1,3}, {2,0,4,1,3}, {0,4,2,1,3}, {4,0,2,1,3}, {2,4,0,1,3}, {4,2,0,1,3},
	{1,2,4,0,3}, {2,1,4,0,3}, {1,4,2,0,3}, {4,1,2,0,3}, {2,4,1,0,3}, {4,2,1,0,3},
	{0,1,3,4,2}, {1,0,3,4,2}, {0,3,1,4,2}, {3,0,1,4,2}, {1,3,0,4,2}, {3,1,0,4,2},
	{0,1,4,3,2}, {1,0,4,3,2}, {0,4,1,3,2}, {4,0,1,3,2}, {1,4,0,3,2}, {4,1,0,3,2},
	{0,3,4,1,2}, {3,0,4,1,2}, {0,4,3,1,2}, {4,0,3,1,2}, {3,4,0,1,2}, {4,3,0,1,2},
	{1,3,4,0,2}, {3,1,4,0,2}, {1,4,3,0,2}, {4,1,3,0,2}, {3,4,1,0,2}, {4,3,1,0,2},
	{0,2,3,4,1}, {2,0,3,4,1}, {0,3,2,4,1}, {3,0,2,4,1}, {2,3,0,4,1}, {3,2,0,4,1},
	{0,2,4,3,1}, {2,0,4,3,1}, {0,4,2,3,1}, {4,0,2,3,1}, {2,4,0,3,1}, {4,2,0,3,1},
	{0,3,4,2,1}, {3,0,4,2,1}, {0,4,3,2,1}, {4,0,3,2,1}, {3,4,0,2,1}, {4,3,0,2,1},
	{2,3,4,0,1}, {3,2,4,0,1}, {2,4,3,0,1}, {4,2,3,0,1}, {3,4,2,0,1}, {4,3,2,0,1},
	{1,2,3,4,0}, {2,1,3,4,0}, {1,3,2,4,0}, {3,1,2,4,0}, {2,3,1,4,0}, {3,2,1,4,0},
	{1,2,4,3,0}, {2,1,4,3,0}, {1,4,2,3,0}, {4,1,2,3,0}, {2,4,1,3,0}, {4,2,1,3,0},
	{1,3,4,2,0}, {3,1,4,2,0}, {1,4,3,2,0}, {4,1,3,2,0}, {3,4,1,2,0}, {4,3,1,2,0},
	{2,3,4,1,0}, {3,2,4,1,0}, {2,4,3,1,0}, {4,2,3,1,0}, {3,4,2,1,0}, {4,3,2,1,0},
	{3,4,0,1,2}, {2,4,1,0,3}, {1,4,2,0,3}, {4,3,2,1,0}, {3,2,1,0,4}, {2,1,0,4,3},
	{1,0,4,3,2}, {0,4,3,2,1}
};

/* 5x5 s-box */

static const u32	vest_sbox[vest_f_width][vest_f_words] =
{
	{0x37D25607}, {0x520AF73A}, {0x872CC65D}, {0xD7C105DA}, {0x348C1FF4}
};

/* VEST core accumulator feedback functions */

#include "vest_f.h"

/* note: the preceding 32-bit word stores input bits, hence no 'input' parameter */

static void update_vest_core (u32 *v, const u32 *vest_core_family, const vest_core_inputs *vest_structure, const u32 core_bits, const u32 vest_feedback_bits, const u32 *feedback)
{
	u32				i, x[vest_32_core_words];
	const u32		*f = vest_core_family, *p = vest_core_family + core_bits - vest_f_width, *b = vest_structure[0], *j;
	
	memset (x, 0, ((core_bits + 31) & ~31) >> 3);
	for (i = 0; i < vest_f_width; i++, b += vest_f_width+1)
	{
		x[b[5] >> 5] |= (bit32 (vest_sbox[i], v[0] & 31) ^ bit32 (v-1, i)) << (b[5] & 31);
	}
	for (; i < vest_input_bits; i++, f++, p++, b += vest_f_width+1)
	{
		j = p5[*p];
		x[b[5] >> 5] |= (bit32 (vest_f[*f], f5 (v, b[j[0]], b[j[1]], b[j[2]], b[j[3]], b[j[4]])) ^ bit32 (v, i) ^ bit32 (v-1, i)) << (b[5] & 31);
	}
	for (; i < vest_input_bits + vest_feedback_bits; i++, f++, p++, b += vest_f_width+1)
	{
		j = p5[*p];
		x[b[5] >> 5] |= (bit32 (vest_f[*f], f5 (v, b[j[0]], b[j[1]], b[j[2]], b[j[3]], b[j[4]])) ^ bit32 (v, i) ^ bit32 (feedback, i-vest_input_bits)) << (b[5] & 31);
	}
	for (; i < core_bits; i++, f++, p++, b += vest_f_width+1)
	{
		j = p5[*p];
		x[b[5] >> 5] |= (bit32 (vest_f[*f], f5 (v, b[j[0]], b[j[1]], b[j[2]], b[j[3]], b[j[4]])) ^ bit32 (v, i)) << (b[5] & 31);
	}
	memcpy (v, x, ((core_bits + 31) & ~31) >> 3);
}

static void update_diffusor (u32 *v)
{
	u32				x;
	
	x = (bit(v[16],1) ^ bit(v[ 1],1) ^ bit(v[ 4],1) ^ bit(v[ 5],1) ^ bit(v[11],1) ^ bit(v[13],1) ^ 1);
	x^= (bit(v[16],2) ^ bit(v[ 0],1) ^ bit(v[ 2],1) ^ bit(v[ 6],1) ^ bit(v[ 8],1) ^ bit(v[14],1)    ) << 1;
	x^= (bit(v[16],3) ^ bit(v[ 3],1) ^ bit(v[ 4],1) ^ bit(v[ 7],1) ^ bit(v[10],1) ^ bit(v[15],1)    ) << 2;
	x^= (bit(v[16],4) ^ bit(v[ 0],1) ^ bit(v[ 3],1) ^ bit(v[ 5],1) ^ bit(v[ 9],1) ^ bit(v[12],1)    ) << 3;
	x^= (bit(v[16],5) ^ bit(v[ 1],1) ^ bit(v[ 4],1) ^ bit(v[ 6],1) ^ bit(v[12],1) ^ bit(v[15],1) ^ 1) << 4;
	x^= (bit(v[16],6) ^ bit(v[ 0],1) ^ bit(v[ 7],1) ^ bit(v[ 9],1) ^ bit(v[13],1) ^ bit(v[14],1)    ) << 5;
	x^= (bit(v[16],7) ^ bit(v[ 1],1) ^ bit(v[ 8],1) ^ bit(v[11],1) ^ bit(v[14],1) ^ bit(v[15],1)    ) << 6;
	x^= (bit(v[16],8) ^ bit(v[ 2],1) ^ bit(v[ 5],1) ^ bit(v[ 6],1) ^ bit(v[10],1) ^ bit(v[12],1) ^ 1) << 7;
	x^= (bit(v[16],0) ^ bit(v[ 0],1) ^ bit(v[ 3],1) ^ bit(v[ 7],1) ^ bit(v[ 8],1) ^ bit(v[ 9],1) ^ 1) << 8;
	x^= (bit(v[16],9) ^ bit(v[ 8],1) ^ bit(v[10],1) ^ bit(v[12],1) ^ bit(v[13],1) ^ bit(v[15],1) ^ 1) << 9;
	
	v[16] = x;
}

static void vest_update (u32 *vest_state, const u32 *vest_family, const vest_core_inputs *vest_structure, const u32 vest_bits, const u32 vest_feedback_bits, const u32 *feedback)
{
	update_vest_core (vest_state + vest_counters + 1, vest_family + vest_counters, vest_structure, vest_bits, vest_feedback_bits, feedback);
	update_diffusor (vest_state);
	update_rns_counters (vest_state, vest_family);
}

static void vest_hash (u32 *vest_state, const u32 *vest_family, const vest_core_inputs *vest_structure, const u32 vest_bits, const u8 *data, const u32 data_bits)
{
	u32				i, r = 0;
	
	while (r < data_bits)
	{
		vest_update (vest_state, vest_family, vest_structure, vest_bits, 0, NULL);	/* the ciphertext feedback state must be all 0's at this stage */
		for (i = 0; i < hashing_counters; i++, r++)
		{
			vest_state[i] ^= bit8 (data, r) << 1;
		}
	}
}

static void vest_hash_seal (u32 *vest_state, const u32 *vest_family, const vest_core_inputs *vest_structure, const u32 vest_bits, const u32 vest_width, const u32 vest_words, const u32 vest_seal)
{
	u32				i, r = 0;
	
	vest_update (vest_state, vest_family, vest_structure, vest_bits, vest_width, vest_state + vest_words - 1);	/* processing the last ciphertext feedback state if there was any */
	vest_state[vest_words - 1] = 0;								/* the ciphertext feedback state is reset to all 0's */
	for (i = 0; i < hashing_counters; i++, r++) vest_state[i] ^= bit (vest_seal, i) << 1;	/* hashing in 0xFF for data, 0x2B or 0xB2 for keys, 0xE4 for IVs, and 0x4E for family generator keying */
	for (r = vest_sealing_rounds; r; r--)
	{
		vest_update (vest_state, vest_family, vest_structure, vest_bits, 0, NULL);	/* the ciphertext feedback state is all 0's at this stage */
	}
}

void vest_set_key (u32 *vest_state, const u32 *vest_family, const vest_core_inputs *vest_structure, const u32 vest_bits, const u32 vest_width, const u32 vest_words, const u8 *key, const u32 key_bits, const u32 key_seal)
{
	u32				i, k, r;
	
	memset (vest_state, -1, (vest_words - 1) * sizeof (u32));
	vest_state[vest_words - 1] = 0;		/* the ciphertext feedback state is all 0's except for the AE mode */
	for (r = 1; r < key_bits + vest_counters; r++)
	{
		vest_update (vest_state, vest_family, vest_structure, vest_bits, 0, NULL);
		for (i = 0, k = r - vest_counters; i < vest_counters; i++, k++)
		{
			vest_state[i] ^= (k < key_bits) ? (bit8 (key, k) << 1) : (k == key_bits) ? 1 : 0;
		}
	}
	vest_hash_seal (vest_state, vest_family, vest_structure, vest_bits, vest_width, vest_words, key_seal);
}

void vest_set_iv (u32 *vest_state, const u32 *vest_family, const vest_core_inputs *vest_structure, const u32 vest_bits, const u32 vest_width, const u32 vest_words, const u8 *iv, const u32 iv_bits)
{
	vest_hash (vest_state, vest_family, vest_structure, vest_bits, iv, iv_bits);
	vest_hash_seal (vest_state, vest_family, vest_structure, vest_bits, vest_width, vest_words, 0xE4);
}

void vest_generate_family (u32 *vest_family, const u32 *vest_root, const u8 *v, const u32 vest_bits)
{
	u32				rns[32], f[1024], r, s, t, i, j;
	
	for (i = 0; i < 32; i++) rns[i] = i;
	for (i = 0; i < 8; i++)
	{
		s = v[i] & 15;
		vest_swap32 (rns[i*2+16], rns[s+16]);
		s = v[i] >> 4;
		vest_swap32 (rns[i*2+17], rns[s+16]);
		s = v[i+8] & 15;
		vest_swap32 (rns[i*2], rns[s]);
		s = v[i+8] >> 4;
		vest_swap32 (rns[i*2+1], rns[s]);
	}
	for (i = 0; i < vest_counters; i++) vest_family[i] = rns[vest_root[i]];
	for (i = 0; i < vest_bits; i++) f[i] = i;
	for (r = 0, i = 16, j = 0; r < vest_bits-vest_f_width; r++, i++, j += 2)
	{
		if (j >= 8) j -= 8, i++;
		s = ((v[i] >> j) + (v[i+1] << (8-j))) & 1023;
		vest_swap32 (f[r], f[s]);
	}
	memcpy (vest_family + vest_counters * sizeof (long), f, (vest_bits-vest_f_width) * sizeof (long));
	for (r = 0; r < vest_bits-vest_f_width; r++, j += 7)
	{
		if (j >= 8) j -= 8, i++;
		vest_family[vest_counters + vest_bits - vest_f_width] = ((v[i] >> j) + (v[i+1] << (8-j))) & 127;
	}
}

#ifdef INCLUDE_VEST_4

#include "vest_4.h"

static void vest_4_set_key (u32 *vest_state, const u32 *vest_family, const u8 *key, const u32 key_bits, const u32 vest_seal)
{
	vest_set_key (vest_state, vest_family, vest_4_structure, vest_4_bits, 4, vest_4_words, key, key_bits, vest_seal);
}

static void vest_4_set_iv (u32 *vest_state, const u32 *vest_family, const u8 *iv, const u32 iv_bits)
{
	vest_set_iv (vest_state, vest_family, vest_4_structure, vest_4_bits, 4, vest_4_words, iv, iv_bits);
}

static u8 vest_4_next_byte (u32 *vest_state, const u32 *vest_family)
{
	u8				x;
	
	x = (ob(15)^ob(23)^ob(29)^ob(43)^ob(57)^ob(67));
	x|= (ob(33)^ob(49)^ob(52)^ob(55)^ob(69)^ob(73)) << 1;
	x|= (ob(17)^ob(22)^ob(45)^ob(60)^ob(61)^ob(72)) << 2;
	x|= (ob(18)^ob(19)^ob(39)^ob(46)^ob(65)^ob(66)) << 3;
	vest_update (vest_state, vest_family, vest_4_structure, vest_4_bits, 0, NULL);	/* the ciphertext feedback state must be all 0's at this stage */
	x|= (ob(15)^ob(23)^ob(29)^ob(43)^ob(57)^ob(67)) << 4;
	x|= (ob(33)^ob(49)^ob(52)^ob(55)^ob(69)^ob(73)) << 5;
	x|= (ob(17)^ob(22)^ob(45)^ob(60)^ob(61)^ob(72)) << 6;
	x|= (ob(18)^ob(19)^ob(39)^ob(46)^ob(65)^ob(66)) << 7;
	vest_update (vest_state, vest_family, vest_4_structure, vest_4_bits, 0, NULL);	/* the ciphertext feedback state must be all 0's at this stage */
	return x;
}

static void vest_4_generate_bytes (u32 *vest_state, const u32 *vest_family, u8 *output, const u32 bytes)
{
	u32				r;
	
	for (r = 0; r < bytes; r++)
	{
		output[r] = vest_4_next_byte (vest_state, vest_family);
	}
}

static void vest_4_process_bytes (u32 *vest_state, const u32 *vest_family, const u8 *input, u8 *output, const u32 bytes)
{
	u32				r;
	
	for (r = 0; r < bytes; r++)
	{
		output[r] = input[r] ^ vest_4_next_byte (vest_state, vest_family);
	}
}

void vest_4_generate_family (u32 *vest_family, const u8 *key, const u32 key_bits, const u8 *iv, const u32 iv_bits)
{
	u32				vest_state[vest_4_words];
	u8				vest_output[((vest_4_bits-vest_f_bits)*17+vest_counters*4+7)/8];
	
	vest_4_set_key (vest_state, vest_4_root, key, key_bits, 0x4E);
	if (iv_bits) vest_4_set_iv (vest_state, vest_4_root, iv, iv_bits);
	vest_4_generate_bytes (vest_state, vest_4_root, vest_output, sizeof (vest_output));
	vest_generate_family (vest_family, vest_4_root, vest_output, vest_4_bits);
}

static u8 vest_4_ae_next (u32 *vest_state, const u32 *vest_family, const u32 input, const u32 encrypt)
{
	u32				pt[1] = {input}, ct[1] = {input};
	
	ct[0]^= (ob(15)^ob(23)^ob(29)^ob(43)^ob(57)^ob(67));
	ct[0]^= (ob(33)^ob(49)^ob(52)^ob(55)^ob(69)^ob(73)) << 1;
	ct[0]^= (ob(17)^ob(22)^ob(45)^ob(60)^ob(61)^ob(72)) << 2;
	ct[0]^= (ob(18)^ob(19)^ob(39)^ob(46)^ob(65)^ob(66)) << 3;
	vest_update (vest_state, vest_family, vest_4_structure, vest_4_bits, 4, vest_state + vest_4_words - 1);
	vest_state[vest_4_words - 1] = encrypt ? ct[0] : pt[0];
	return ct[0];
}

static void vest_4_ae_process_bytes (u32 *vest_state, const u32 *vest_family, const u8 *input, u8 *output, const u32 bytes, const u32 encrypt)
{
	u32				r = 0;
	u8				x;
	
	while (r < bytes)
	{
		x = vest_4_ae_next (vest_state, vest_family, input[r] & 0x0F, encrypt) +
			(vest_4_ae_next (vest_state, vest_family, input[r] >> 4, encrypt) << 4);
		if (output) output[r] = x;
		r++;
	}
}

#endif

#ifdef INCLUDE_VEST_8

#include "vest_8.h"

static void vest_8_set_key (u32 *vest_state, const u32 *vest_family, const u8 *key, const u32 key_bits, const u32 vest_seal)
{
	vest_set_key (vest_state, vest_family, vest_8_structure, vest_8_bits, 8, vest_8_words, key, key_bits, vest_seal);
}

static void vest_8_set_iv (u32 *vest_state, const u32 *vest_family, const u8 *iv, const u32 iv_bits)
{
	vest_set_iv (vest_state, vest_family, vest_8_structure, vest_8_bits, 8, vest_8_words, iv, iv_bits);
}

static u8 vest_8_next_byte (u32 *vest_state, const u32 *vest_family)
{
	u8				x;
	
	x = (ob( 38)^ob( 89)^ob(115)^ob(137)^ob(159)^ob(177));
	x|= (ob( 31)^ob( 51)^ob( 56)^ob( 99)^ob(128)^ob(148)) <<  1;
	x|= (ob( 25)^ob( 60)^ob( 65)^ob( 83)^ob(108)^ob(176)) <<  2;
	x|= (ob( 63)^ob( 85)^ob(111)^ob(138)^ob(141)^ob(145)) <<  3;
	x|= (ob( 88)^ob(113)^ob(139)^ob(142)^ob(149)^ob(165)) <<  4;
	x|= (ob( 20)^ob( 26)^ob(116)^ob(136)^ob(143)^ob(162)) <<  5;
	x|= (ob( 39)^ob( 47)^ob( 67)^ob(124)^ob(154)^ob(173)) <<  6;
	x|= (ob( 81)^ob(118)^ob(131)^ob(132)^ob(135)^ob(166)) <<  7;
	vest_update (vest_state, vest_family, vest_8_structure, vest_8_bits, 0, NULL);	/* the ciphertext feedback state must be all 0's at this stage */
	return x;
}

static void vest_8_generate_bytes (u32 *vest_state, const u32 *vest_family, u8 *output, const u32 bytes)
{
	u32				r;
	
	for (r = 0; r < bytes; r++)
	{
		output[r] = vest_8_next_byte (vest_state, vest_family);
	}
}

static void vest_8_process_bytes (u32 *vest_state, const u32 *vest_family, const u8 *input, u8 *output, const u32 bytes)
{
	u32				r;
	
	for (r = 0; r < bytes; r++)
	{
		output[r] = input[r] ^ vest_8_next_byte (vest_state, vest_family);
	}
}

void vest_8_generate_family (u32 *vest_family, const u8 *key, const u32 key_bits, const u8 *iv, const u32 iv_bits)
{
	u32				vest_state[vest_8_words];
	u8				vest_output[((vest_8_bits-vest_f_bits)*17+vest_counters*8+7)/8];
	
	vest_8_set_key (vest_state, vest_8_root, key, key_bits, 0x4E);
	if (iv_bits) vest_8_set_iv (vest_state, vest_8_root, iv, iv_bits);
	vest_8_generate_bytes (vest_state, vest_8_root, vest_output, sizeof (vest_output));
	vest_generate_family (vest_family, vest_8_root, vest_output, vest_8_bits);
}

static u32 vest_8_ae_next (u32 *vest_state, const u32 *vest_family, const u32 input, const u32 encrypt)
{
	u32				pt[1] = {input}, ct[1] = {input};
	
	ct[0]^= (ob( 38)^ob( 89)^ob(115)^ob(137)^ob(159)^ob(177));
	ct[0]^= (ob( 31)^ob( 51)^ob( 56)^ob( 99)^ob(128)^ob(148)) <<  1;
	ct[0]^= (ob( 25)^ob( 60)^ob( 65)^ob( 83)^ob(108)^ob(176)) <<  2;
	ct[0]^= (ob( 63)^ob( 85)^ob(111)^ob(138)^ob(141)^ob(145)) <<  3;
	ct[0]^= (ob( 88)^ob(113)^ob(139)^ob(142)^ob(149)^ob(165)) <<  4;
	ct[0]^= (ob( 20)^ob( 26)^ob(116)^ob(136)^ob(143)^ob(162)) <<  5;
	ct[0]^= (ob( 39)^ob( 47)^ob( 67)^ob(124)^ob(154)^ob(173)) <<  6;
	ct[0]^= (ob( 81)^ob(118)^ob(131)^ob(132)^ob(135)^ob(166)) <<  7;
	vest_update (vest_state, vest_family, vest_8_structure, vest_8_bits, 8, vest_state + vest_8_words - 1);
	vest_state[vest_8_words - 1] = encrypt ? ct[0] : pt[0];
	return ct[0];
}

static void vest_8_ae_process_bytes (u32 *vest_state, const u32 *vest_family, const u8 *input, u8 *output, const u32 bytes, const u32 encrypt)
{
	u32				r = 0;
	u8				x;
	
	while (r < bytes)
	{
		x = (u8) vest_8_ae_next (vest_state, vest_family, input[r], encrypt);
		if (output) output[r] = x;
		r++;
	}
}

#endif

#ifdef INCLUDE_VEST_16

#include "vest_16.h"

static void vest_16_set_key (u32 *vest_state, const u32 *vest_family, const u8 *key, const u32 key_bits, const u32 vest_seal)
{
	vest_set_key (vest_state, vest_family, vest_16_structure, vest_16_bits, 16, vest_16_words, key, key_bits, vest_seal);
}

static void vest_16_set_iv (u32 *vest_state, const u32 *vest_family, const u8 *iv, const u32 iv_bits)
{
	vest_set_iv (vest_state, vest_family, vest_16_structure, vest_16_bits, 16, vest_16_words, iv, iv_bits);
}

static u32 vest_16_next (u32 *vest_state, const u32 *vest_family)
{
	u32				x;
	
	x = (ob( 91)^ob( 99)^ob(110)^ob(140)^ob(176)^ob(194));
	x|= (ob( 39)^ob( 62)^ob( 63)^ob(137)^ob(211)^ob(213)) <<  1;
	x|= (ob( 34)^ob( 52)^ob( 76)^ob(121)^ob(129)^ob(218)) <<  2;
	x|= (ob(153)^ob(195)^ob(212)^ob(237)^ob(244)^ob(250)) <<  3;
	x|= (ob( 74)^ob(108)^ob(150)^ob(152)^ob(240)^ob(253)) <<  4;
	x|= (ob(115)^ob(145)^ob(155)^ob(162)^ob(173)^ob(226)) <<  5;
	x|= (ob( 55)^ob( 85)^ob( 90)^ob(146)^ob(156)^ob(182)) <<  6;
	x|= (ob(113)^ob(223)^ob(227)^ob(247)^ob(259)^ob(265)) <<  7;
	x|= (ob( 38)^ob( 49)^ob(117)^ob(122)^ob(183)^ob(261)) <<  8;
	x|= (ob( 53)^ob(123)^ob(177)^ob(235)^ob(238)^ob(257)) <<  9;
	x|= (ob( 68)^ob( 80)^ob(179)^ob(191)^ob(207)^ob(248)) << 10;
	x|= (ob( 65)^ob( 79)^ob(144)^ob(161)^ob(164)^ob(196)) << 11;
	x|= (ob( 26)^ob(114)^ob(193)^ob(239)^ob(245)^ob(262)) << 12;
	x|= (ob( 32)^ob( 56)^ob(103)^ob(202)^ob(216)^ob(220)) << 13;
	x|= (ob( 28)^ob(222)^ob(224)^ob(233)^ob(236)^ob(246)) << 14;
	x|= (ob( 40)^ob( 44)^ob( 95)^ob(131)^ob(200)^ob(221)) << 15;
	vest_update (vest_state, vest_family, vest_16_structure, vest_16_bits, 0, NULL);	/* the ciphertext feedback state must be all 0's at this stage */
	return x;
}

static void vest_16_generate_bytes (u32 *vest_state, const u32 *vest_family, u8 *output, const u32 bytes)
{
	u32				r = 0, x;
	
	for (;;)
	{
		if (r >= bytes) break;
		x = vest_16_next (vest_state, vest_family);
		output[r++] = (u8) x;
		if (r >= bytes) break;
		output[r++] = (u8) (x >>= 8);
	}
}

static void vest_16_process_bytes (u32 *vest_state, const u32 *vest_family, const u8 *input, u8 *output, const u32 bytes)
{
	u32				r = 0, x;
	
	for (;;)
	{
		if (r >= bytes) break;
		x = vest_16_next (vest_state, vest_family);
		output[r++] = input[r] ^ (u8) x;
		if (r >= bytes) break;
		output[r++] = input[r] ^ (u8) (x >>= 8);
	}
}

void vest_16_generate_family (u32 *vest_family, const u8 *key, const u32 key_bits, const u8 *iv, const u32 iv_bits)
{
	u32				vest_state[vest_16_words];
	u8				vest_output[((vest_16_bits-vest_f_bits)*17+vest_counters*4+7)/8];
	
	vest_16_set_key (vest_state, vest_16_root, key, key_bits, 0x4E);
	if (iv_bits) vest_16_set_iv (vest_state, vest_16_root, iv, iv_bits);
	vest_16_generate_bytes (vest_state, vest_16_root, vest_output, sizeof (vest_output));
	vest_generate_family (vest_family, vest_16_root, vest_output, vest_16_bits);
}

static u32 vest_16_ae_next (u32 *vest_state, const u32 *vest_family, const u32 input, const u32 encrypt)
{
	u32				pt[1] = {input}, ct[1] = {input};
	
	ct[0]^= (ob( 91)^ob( 99)^ob(110)^ob(140)^ob(176)^ob(194));
	ct[0]^= (ob( 39)^ob( 62)^ob( 63)^ob(137)^ob(211)^ob(213)) <<  1;
	ct[0]^= (ob( 34)^ob( 52)^ob( 76)^ob(121)^ob(129)^ob(218)) <<  2;
	ct[0]^= (ob(153)^ob(195)^ob(212)^ob(237)^ob(244)^ob(250)) <<  3;
	ct[0]^= (ob( 74)^ob(108)^ob(150)^ob(152)^ob(240)^ob(253)) <<  4;
	ct[0]^= (ob(115)^ob(145)^ob(155)^ob(162)^ob(173)^ob(226)) <<  5;
	ct[0]^= (ob( 55)^ob( 85)^ob( 90)^ob(146)^ob(156)^ob(182)) <<  6;
	ct[0]^= (ob(113)^ob(223)^ob(227)^ob(247)^ob(259)^ob(265)) <<  7;
	ct[0]^= (ob( 38)^ob( 49)^ob(117)^ob(122)^ob(183)^ob(261)) <<  8;
	ct[0]^= (ob( 53)^ob(123)^ob(177)^ob(235)^ob(238)^ob(257)) <<  9;
	ct[0]^= (ob( 68)^ob( 80)^ob(179)^ob(191)^ob(207)^ob(248)) << 10;
	ct[0]^= (ob( 65)^ob( 79)^ob(144)^ob(161)^ob(164)^ob(196)) << 11;
	ct[0]^= (ob( 26)^ob(114)^ob(193)^ob(239)^ob(245)^ob(262)) << 12;
	ct[0]^= (ob( 32)^ob( 56)^ob(103)^ob(202)^ob(216)^ob(220)) << 13;
	ct[0]^= (ob( 28)^ob(222)^ob(224)^ob(233)^ob(236)^ob(246)) << 14;
	ct[0]^= (ob( 40)^ob( 44)^ob( 95)^ob(131)^ob(200)^ob(221)) << 15;
	vest_update (vest_state, vest_family, vest_16_structure, vest_16_bits, 16, vest_state + vest_16_words - 1);
	vest_state[vest_16_words - 1] = encrypt ? ct[0] : pt[0];
	return ct[0];
}

static void vest_16_ae_process_bytes (u32 *vest_state, const u32 *vest_family, const u8 *input, u8 *output, const u32 bytes, const u32 encrypt)
{
	u32				r = 0, x;
	
	while (r < bytes)
	{
		x = input[r];
		if (r < bytes) x += ((u32) (input[r+1])) << 8;
		x = vest_16_ae_next (vest_state, vest_family, x, encrypt);
		if (r >= bytes) break;
		if (output) output[r] = (u8) x;
		r++;
		if (r >= bytes) break;
		if (output) output[r] = (u8) (x >>= 8);
		r++;
	}
}

#endif

#ifdef INCLUDE_VEST_32

#include "vest_32.h"

static void vest_32_set_key (u32 *vest_state, const u32 *vest_family, const u8 *key, const u32 key_bits, const u32 vest_seal)
{
	vest_set_key (vest_state, vest_family, vest_32_structure, vest_32_bits, 32, vest_32_words, key, key_bits, vest_seal);
}

static void vest_32_set_iv (u32 *vest_state, const u32 *vest_family, const u8 *iv, const u32 iv_bits)
{
	vest_set_iv (vest_state, vest_family, vest_32_structure, vest_32_bits, 32, vest_32_words, iv, iv_bits);
}

static u32 vest_32_next (u32 *vest_state, const u32 *vest_family)
{
	u32				x;
	
	x = (ob(148)^ob(174)^ob(227)^ob(257)^ob(402)^ob(455));
	x|= (ob(125)^ob(133)^ob(182)^ob(237)^ob(407)^ob(423)) <<  1;
	x|= (ob(106)^ob(116)^ob(118)^ob(167)^ob(189)^ob(190)) <<  2;
	x|= (ob( 53)^ob(160)^ob(374)^ob(375)^ob(384)^ob(444)) <<  3;
	x|= (ob( 89)^ob( 98)^ob(164)^ob(192)^ob(294)^ob(404)) <<  4;
	x|= (ob( 91)^ob( 93)^ob(159)^ob(249)^ob(427)^ob(437)) <<  5;
	x|= (ob( 80)^ob(101)^ob(170)^ob(256)^ob(300)^ob(386)) <<  6;
	x|= (ob(144)^ob(254)^ob(261)^ob(330)^ob(379)^ob(415)) <<  7;
	x|= (ob(103)^ob(266)^ob(277)^ob(328)^ob(331)^ob(367)) <<  8;
	x|= (ob( 43)^ob(122)^ob(138)^ob(246)^ob(338)^ob(399)) <<  9;
	x|= (ob(120)^ob(280)^ob(383)^ob(409)^ob(416)^ob(430)) << 10;
	x|= (ob( 63)^ob( 76)^ob(108)^ob(356)^ob(391)^ob(435)) << 11;
	x|= (ob(107)^ob(155)^ob(178)^ob(194)^ob(387)^ob(403)) << 12;
	x|= (ob( 51)^ob( 87)^ob(319)^ob(363)^ob(388)^ob(425)) << 13;
	x|= (ob(204)^ob(245)^ob(252)^ob(262)^ob(304)^ob(428)) << 14;
	x|= (ob( 42)^ob(198)^ob(307)^ob(345)^ob(373)^ob(449)) << 15;
	x|= (ob(205)^ob(251)^ob(278)^ob(312)^ob(352)^ob(433)) << 16;
	x|= (ob(119)^ob(222)^ob(343)^ob(346)^ob(361)^ob(422)) << 17;
	x|= (ob(185)^ob(333)^ob(376)^ob(405)^ob(432)^ob(454)) << 18;
	x|= (ob( 59)^ob(146)^ob(187)^ob(200)^ob(303)^ob(442)) << 19;
	x|= (ob( 84)^ob(143)^ob(250)^ob(264)^ob(270)^ob(394)) << 20;
	x|= (ob(115)^ob(202)^ob(217)^ob(241)^ob(297)^ob(421)) << 21;
	x|= (ob( 48)^ob( 57)^ob( 79)^ob(238)^ob(401)^ob(434)) << 22;
	x|= (ob(127)^ob(223)^ob(295)^ob(315)^ob(420)^ob(424)) << 23;
	x|= (ob( 64)^ob( 78)^ob(104)^ob(290)^ob(362)^ob(446)) << 24;
	x|= (ob( 55)^ob(136)^ob(158)^ob(203)^ob(208)^ob(426)) << 25;
	x|= (ob(147)^ob(177)^ob(209)^ob(215)^ob(282)^ob(309)) << 26;
	x|= (ob( 85)^ob(186)^ob(286)^ob(316)^ob(344)^ob(429)) << 27;
	x|= (ob( 77)^ob(124)^ob(183)^ob(255)^ob(340)^ob(436)) << 28;
	x|= (ob(281)^ob(299)^ob(306)^ob(311)^ob(313)^ob(359)) << 29;
	x|= (ob( 56)^ob(326)^ob(332)^ob(351)^ob(364)^ob(418)) << 30;
	x|= (ob( 60)^ob( 65)^ob(152)^ob(207)^ob(268)^ob(447)) << 31;
	vest_update (vest_state, vest_family, vest_32_structure, vest_32_bits, 0, NULL);	/* the ciphertext feedback state must be all 0's at this stage */
	return x;
}

static void vest_32_generate_bytes (u32 *vest_state, const u32 *vest_family, u8 *output, const u32 bytes)
{
	u32				r = 0, x;
	
	for (;;)
	{
		if (r >= bytes) break;
		x = vest_32_next (vest_state, vest_family);
		output[r++] = (u8) x;
		if (r >= bytes) break;
		output[r++] = (u8) (x >>= 8);
		if (r >= bytes) break;
		output[r++] = (u8) (x >>= 8);
		if (r >= bytes) break;
		output[r++] = (u8) (x >>= 8);
	}
}

static void vest_32_process_bytes (u32 *vest_state, const u32 *vest_family, const u8 *input, u8 *output, const u32 bytes)
{
	u32				r = 0, x;
	
	for (;;)
	{
		if (r >= bytes) break;
		x = vest_32_next (vest_state, vest_family);
		output[r++] = input[r] ^ (u8) x;
		if (r >= bytes) break;
		output[r++] = input[r] ^ (u8) (x >>= 8);
		if (r >= bytes) break;
		output[r++] = input[r] ^ (u8) (x >>= 8);
		if (r >= bytes) break;
		output[r++] = input[r] ^ (u8) (x >>= 8);
	}
}

void vest_32_generate_family (u32 *vest_family, const u8 *key, const u32 key_bits, const u8 *iv, const u32 iv_bits)
{
	u32				vest_state[vest_32_words];
	u8				vest_output[((vest_32_bits-vest_f_bits)*17+vest_counters*4+7)/8];
	
	vest_32_set_key (vest_state, vest_32_root, key, key_bits, 0x4E);
	if (iv_bits) vest_32_set_iv (vest_state, vest_32_root, iv, iv_bits);
	vest_32_generate_bytes (vest_state, vest_32_root, vest_output, sizeof (vest_output));
	vest_generate_family (vest_family, vest_32_root, vest_output, vest_32_bits);
}

static u32 vest_32_ae_next (u32 *vest_state, const u32 *vest_family, const u32 input, const u32 encrypt)
{
	u32				ct[1] = {input}, pt[1] = {input};
	
	ct[0]^= (ob(148)^ob(174)^ob(227)^ob(257)^ob(402)^ob(455));
	ct[0]^= (ob(125)^ob(133)^ob(182)^ob(237)^ob(407)^ob(423)) <<  1;
	ct[0]^= (ob(106)^ob(116)^ob(118)^ob(167)^ob(189)^ob(190)) <<  2;
	ct[0]^= (ob( 53)^ob(160)^ob(374)^ob(375)^ob(384)^ob(444)) <<  3;
	ct[0]^= (ob( 89)^ob( 98)^ob(164)^ob(192)^ob(294)^ob(404)) <<  4;
	ct[0]^= (ob( 91)^ob( 93)^ob(159)^ob(249)^ob(427)^ob(437)) <<  5;
	ct[0]^= (ob( 80)^ob(101)^ob(170)^ob(256)^ob(300)^ob(386)) <<  6;
	ct[0]^= (ob(144)^ob(254)^ob(261)^ob(330)^ob(379)^ob(415)) <<  7;
	ct[0]^= (ob(103)^ob(266)^ob(277)^ob(328)^ob(331)^ob(367)) <<  8;
	ct[0]^= (ob( 43)^ob(122)^ob(138)^ob(246)^ob(338)^ob(399)) <<  9;
	ct[0]^= (ob(120)^ob(280)^ob(383)^ob(409)^ob(416)^ob(430)) << 10;
	ct[0]^= (ob( 63)^ob( 76)^ob(108)^ob(356)^ob(391)^ob(435)) << 11;
	ct[0]^= (ob(107)^ob(155)^ob(178)^ob(194)^ob(387)^ob(403)) << 12;
	ct[0]^= (ob( 51)^ob( 87)^ob(319)^ob(363)^ob(388)^ob(425)) << 13;
	ct[0]^= (ob(204)^ob(245)^ob(252)^ob(262)^ob(304)^ob(428)) << 14;
	ct[0]^= (ob( 42)^ob(198)^ob(307)^ob(345)^ob(373)^ob(449)) << 15;
	ct[0]^= (ob(205)^ob(251)^ob(278)^ob(312)^ob(352)^ob(433)) << 16;
	ct[0]^= (ob(119)^ob(222)^ob(343)^ob(346)^ob(361)^ob(422)) << 17;
	ct[0]^= (ob(185)^ob(333)^ob(376)^ob(405)^ob(432)^ob(454)) << 18;
	ct[0]^= (ob( 59)^ob(146)^ob(187)^ob(200)^ob(303)^ob(442)) << 19;
	ct[0]^= (ob( 84)^ob(143)^ob(250)^ob(264)^ob(270)^ob(394)) << 20;
	ct[0]^= (ob(115)^ob(202)^ob(217)^ob(241)^ob(297)^ob(421)) << 21;
	ct[0]^= (ob( 48)^ob( 57)^ob( 79)^ob(238)^ob(401)^ob(434)) << 22;
	ct[0]^= (ob(127)^ob(223)^ob(295)^ob(315)^ob(420)^ob(424)) << 23;
	ct[0]^= (ob( 64)^ob( 78)^ob(104)^ob(290)^ob(362)^ob(446)) << 24;
	ct[0]^= (ob( 55)^ob(136)^ob(158)^ob(203)^ob(208)^ob(426)) << 25;
	ct[0]^= (ob(147)^ob(177)^ob(209)^ob(215)^ob(282)^ob(309)) << 26;
	ct[0]^= (ob( 85)^ob(186)^ob(286)^ob(316)^ob(344)^ob(429)) << 27;
	ct[0]^= (ob( 77)^ob(124)^ob(183)^ob(255)^ob(340)^ob(436)) << 28;
	ct[0]^= (ob(281)^ob(299)^ob(306)^ob(311)^ob(313)^ob(359)) << 29;
	ct[0]^= (ob( 56)^ob(326)^ob(332)^ob(351)^ob(364)^ob(418)) << 30;
	ct[0]^= (ob( 60)^ob( 65)^ob(152)^ob(207)^ob(268)^ob(447)) << 31;
	vest_update (vest_state, vest_family, vest_32_structure, vest_32_bits, 32, vest_state + vest_32_words - 1);
	vest_state[vest_32_words - 1] = encrypt ? ct[0] : pt[0];
	return ct[0];
}

static void vest_32_ae_process_bytes (u32 *vest_state, const u32 *vest_family, const u8 *input, u8 *output, const u32 bytes, const u32 encrypt)
{
	u32				r = 0, x;
	
	while (r < bytes)
	{
		x = input[r];
		if (r+1 < bytes)
		{
			x += ((u32) (input[r+1])) << 8;
			if (r+2 < bytes)
			{
				x += ((u32) (input[r+2])) << 16;
				if (r+3 < bytes) x += ((u32) (input[r+3])) << 24;
			}
		}
		x = vest_32_ae_next (vest_state, vest_family, x, encrypt);
		if (output) output[r] = (u8) x;
		r++;
		if (r >= bytes) break;
		if (output) output[r] = (u8) (x >>  8);
		r++;
		if (r >= bytes) break;
		if (output) output[r] = (u8) (x >> 16);
		r++;
		if (r >= bytes) break;
		if (output) output[r] = (u8) (x >> 24);
		r++;
	}
}

#endif

/* unauthenticated ECRYPT functions */

void ECRYPT_init (void) {}

void ECRYPT_keysetup (ECRYPT_ctx* ctx, const u8* key, u32 keysize, u32 ivsize)
{
	ecrypt_vest_set_key (ctx->v, ecrypt_vest, key, keysize, 0x2B);
	memcpy (ctx->k, ctx->v, ECRYPT_VEST_WORDS * sizeof (u32));
	ctx->ivsize = ivsize;
}

void ECRYPT_ivsetup (ECRYPT_ctx* ctx, const u8* iv)
{
	memcpy (ctx->v, ctx->k, ECRYPT_VEST_WORDS * sizeof (u32));
	ecrypt_vest_set_iv (ctx->v, ecrypt_vest, iv, ctx->ivsize);
}

void ECRYPT_process_bytes (int action, ECRYPT_ctx* ctx, const u8* input, u8* output, u32 msglen)
{
	ecrypt_vest_process_bytes (ctx->v, ecrypt_vest, input, output, msglen);
}

void ECRYPT_keystream_bytes (ECRYPT_ctx* ctx, u8* keystream, u32 msglen)
{
	ecrypt_vest_generate_bytes (ctx->v, ecrypt_vest, keystream, msglen);
}

/* authenticated ECRYPT functions */

void ECRYPT_AE_keysetup (ECRYPT_AE_ctx* ctx, const u8* key, u32 keysize, u32 ivsize, u32 macsize)
{
	ecrypt_vest_set_key (ctx->ctx.v, ecrypt_vest, key, keysize, 0x2B);
	memcpy (ctx->ctx.k, ctx->ctx.v, ECRYPT_VEST_WORDS * sizeof (u32));
	ctx->ctx.ivsize = ivsize;
	ctx->macsize = macsize >> 3;
}

void ECRYPT_AE_ivsetup (ECRYPT_AE_ctx* ctx, const u8* iv)
{
	memcpy (ctx->ctx.v, ctx->ctx.k, ECRYPT_VEST_WORDS * sizeof (u32));
	ecrypt_vest_set_iv (ctx->ctx.v, ecrypt_vest, iv, ctx->ctx.ivsize);
}

void ECRYPT_AE_encrypt_bytes (ECRYPT_AE_ctx* ctx, const u8* plaintext, u8* ciphertext, u32 msglen)
{
	ecrypt_vest_ae_process_bytes (ctx->ctx.v, ecrypt_vest, plaintext, ciphertext, msglen, 1);
}

void ECRYPT_AE_decrypt_bytes (ECRYPT_AE_ctx* ctx, const u8* ciphertext, u8* plaintext, u32 msglen)
{
	ecrypt_vest_ae_process_bytes (ctx->ctx.v, ecrypt_vest, ciphertext, plaintext, msglen, 0);
}

void ECRYPT_AE_finalize (ECRYPT_AE_ctx* ctx, u8* mac)
{
	vest_hash_seal (ctx->ctx.v, ecrypt_vest, ecrypt_vest_structure, ecrypt_vest_bits, ecrypt_vest_width, ECRYPT_VEST_WORDS, 0xFF);
	ecrypt_vest_generate_bytes (ctx->ctx.v, ecrypt_vest, mac, ctx->macsize);
}

void ECRYPT_AE_authenticate_bytes (ECRYPT_AE_ctx* ctx, const u8* aad, u32 aadlen)
{
	vest_hash (ctx->ctx.v, ecrypt_vest, ecrypt_vest_structure, ecrypt_vest_bits, aad, aadlen * 8);
}
