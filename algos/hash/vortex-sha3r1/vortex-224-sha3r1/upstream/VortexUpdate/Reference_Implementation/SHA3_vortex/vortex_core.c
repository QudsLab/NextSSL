
/* Written by Michael E. Kounavis, Commmunications Technology Lab,
   Intel Corporation, 2008
 */


#include "int_types.h"
#include "stdio.h"
#include "stdlib.h"
#include "vortex_misc.h"
#include "vortex_core.h"

#ifdef OPTIMIZED_ASSEMBLY

void vortex_256_asm(unsigned char *hash, unsigned char *data, unsigned char *rcon, int length);
void vortex_512_asm(unsigned char *hash, unsigned char *data, unsigned char *rcon, int length);

#endif

/* The following global variables represent the tunable parameters of the vortex algorithm
 */

uint8_t number_of_rounds_g;			/* The number of rounds each modified AES block is executed */
uint8_t mul_type_g;					/* The type of multiplication used: 0 carryless, 1 integer */
uint8_t degree_of_diffusion_g;		/* The number of times diffusion happens in the vortex last sub-block */
uint8_t *a0_b0_32_g;				/* The initial value of the chaining variable for vortex 224 and vortex 256 */
uint8_t *ta_tb_32_g;				/* The final tweak value for vortex 224 and vortex 256 */
uint8_t *a0_b0_64_g;				/* The initial value of the chaining variable for vortex 384 and vortex 512 */
uint8_t *ta_tb_64_g;				/* The final tweak value for vortex 384 and vortex 512 */
uint8_t *rcon_256_g[MAX_NUMBER_OF_ROUNDS];		/* The round constants used in the key schedule algorithm */
uint8_t *rcon_512_g[MAX_NUMBER_OF_ROUNDS];


/*	Routine for deriving a vortex hash value. It uses the parameters assigned to the 
	global variables above */


int
vortex(uint8_t *data, 
			   uint64_t *length, 
			   uint8_t *hash, 
			   uint32_t type)
{
	uint8_t number_of_rounds;
	uint8_t mul_type;
	uint8_t a0_b0[64];
	uint8_t ta_tb[64];
	uint8_t degree_of_diffusion;

	if ((!data) || (!hash) || (!length))
	{
		perror("vortex(): null pointer passed\n");
		return VORTEX_NULL_POINTER_ERROR;
	}
	number_of_rounds = number_of_rounds_g;
	mul_type = mul_type_g;
	degree_of_diffusion = degree_of_diffusion_g;

	switch(type)
	{
		case 224: 
		case 256:
			varcpy(a0_b0, a0_b0_32_g, 32);
			varcpy(ta_tb, ta_tb_32_g, 32);
			break;
		case 384: 
		case 512:
			varcpy(a0_b0, a0_b0_64_g, 64);
			varcpy(ta_tb, ta_tb_64_g, 64);
			break;
		default:
			perror("vortex(): bad hash type\n");
			return VORTEX_BAD_HASH_TYPE;
	}

	return tunable_vortex(
		data, 
		length, 
		hash,
		type,
		number_of_rounds, 
		mul_type, 
		a0_b0, 
		ta_tb,
		degree_of_diffusion);
}

/*	Generic routine for deriving a vortex hash value. It accepts parameters as input operands.
	This is used by the Hash() function of the NIST cryptographic API */

int
tunable_vortex(uint8_t  *data, 
			   uint64_t *length, 
			   uint8_t  *hash, 
			   uint32_t type,
			   uint8_t  number_of_rounds,
			   uint8_t  mul_type,
			   uint8_t  *a0_b0,
			   uint8_t  *ta_tb,
			   uint8_t  degree_of_diffusion)
{

	if ((!data) || (!hash) || (!length) || (!a0_b0) || (!ta_tb))
	{
		perror("tunable_vortex(): null pointer passed\n");
		return VORTEX_NULL_POINTER_ERROR;
	}

	switch(type)
	{
		case 224:
			return vortex_224(
				data, 
				length, 
				hash, 
				number_of_rounds, 
				mul_type, 
				a0_b0, 
				ta_tb,
				degree_of_diffusion);
		case 256:
			return vortex_256(
				data, 
				length, 
				hash, 
				number_of_rounds, 
				mul_type, 
				a0_b0, 
				ta_tb,
				degree_of_diffusion);

		case 384:
			return vortex_384(
				data, 
				length, 
				hash, 
				number_of_rounds, 
				mul_type, 
				a0_b0, 
				ta_tb,
				degree_of_diffusion);

		case 512:
			return vortex_512(
				data, 
				length, 
				hash, 
				number_of_rounds, 
				mul_type, 
				a0_b0, 
				ta_tb,
				degree_of_diffusion);
		default:
			perror("tunable_vortex(): bad hash type\n");
			return VORTEX_BAD_HASH_TYPE;
	}
}


int
vortex_224(uint8_t  *data, 
		   uint64_t *length, 
		   uint8_t  *hash, 
		   uint8_t  number_of_rounds,
		   uint8_t  mul_type,
		   uint8_t  *a0_b0,
		   uint8_t  *ta_tb,
		   uint8_t  degree_of_diffusion)
{

	uint8_t hash256[32];	

	if( vortex_256(
		data, 
		length, 
		hash256, 
		number_of_rounds, 
		mul_type, 
		a0_b0, 
		ta_tb,
		degree_of_diffusion) != VORTEX_SUCCESS)
	{
		perror("vortex_224(): vortex_256 call failed\n");
		return VORTEX_CALL_FAILURE;
	}
	/* The 224-bit hash derives from the 256-bit by truncation */
	varcpy(hash, hash256, 28);	
	return VORTEX_SUCCESS;
}


int
vortex_384(uint8_t  *data, 
		   uint64_t *length, 
		   uint8_t  *hash, 
		   uint8_t  number_of_rounds,
		   uint8_t  mul_type,
		   uint8_t  *a0_b0,
		   uint8_t  *ta_tb,
		   uint8_t  degree_of_diffusion)
{

	uint8_t hash512[64];	
	
	if( vortex_512(
		data, 
		length, 
		hash512, 
		number_of_rounds, 
		mul_type, 
		a0_b0, 
		ta_tb,
		degree_of_diffusion) != VORTEX_SUCCESS)
	{
		perror("vortex_384(): vortex_512 call failed\n");
		return VORTEX_CALL_FAILURE;
	}
	/* The 384-bit hash derives from the 512-bit by truncation */
	varcpy(hash, hash512, 48);
	return VORTEX_SUCCESS;
}


int
vortex_256(uint8_t  *data, 
		   uint64_t *length_pointer, 
		   uint8_t  *hash, 
		   uint8_t  number_of_rounds,
		   uint8_t  mul_type,
		   uint8_t  *a0_b0,
		   uint8_t  *ta_tb,
		   uint8_t  degree_of_diffusion)
{
	uint64_t length;
	uint32_t number_of_zeros;
	uint64_t blocks_no_malloc;
	uint32_t blocks_malloc;
	uint8_t	 last_block[64];
	uint8_t  last_bytes;
	uint8_t  last_byte_index;
	uint64_t i;

	length = length_pointer[0];
	varset(last_block, 0, 64);

	/* number_of_zeros = the number of bits equal to 0 required for padding */

	if (length <= 191)
		number_of_zeros = (uint32_t)(191-length);
	else
		number_of_zeros = (uint32_t)(512 - ((length-191) % 512));
	
	/* blocks_no_malloc = vortex blocks for which no additional memory allocations need to be made;
	   We assume that the input buffer may not always contain enough bytes for the padding
	 */
	
	blocks_no_malloc = length/512;
	blocks_malloc = (uint32_t)((length + number_of_zeros + 65)/512 - blocks_no_malloc);
	
	init_hash_256(hash, a0_b0);	

	/* NOTE: The optimized assembly routine below uses stand-ins for future processor instructions for AES round
	   and Galois Field multiplication. It is used for measuring expected performance from processors coming out
	   at the the 2009-2010 time frame. Also the code uses the default parameters of the number_of_rounds=3
	   and mul_type = 0
	 */

#ifdef OPTIMIZED_ASSEMBLY
	vortex_256_asm((unsigned char *)hash, (unsigned char *)data, (unsigned char *)rcon_256_g, (int)blocks_no_malloc);
#else
	for(i=0; i< blocks_no_malloc; i++)
		vortex_256_block(hash, &data[i*64], number_of_rounds, mul_type);
#endif

	last_bytes = (uint8_t)math_ceil((length%512)/8.0);
	
	if(!(length%8))
		last_byte_index = last_bytes;
	else
		last_byte_index = last_bytes-1;
	
	for(i=0; i< blocks_malloc; i++)
	{
		/*do the padding in case blocks_malloc = 1 */
		varcpy(last_block, &data[blocks_no_malloc*64], last_bytes);	
		last_block[last_byte_index] |= 1 << (length%8);
		vortex_256_block(hash, last_block, number_of_rounds, mul_type);
	}
	
	varset(last_block, 0, 64);

	/* Copy the current hash to the last block according to the 
	   Enveloped Merkle Damgard construction
	 */

	varcpy(last_block, hash, 32);
	if(!blocks_malloc)
	{
		/* do the padding in case blocks_malloc = 0 */
		varcpy(&last_block[32], &data[blocks_no_malloc*64], last_bytes);	
		last_block[last_byte_index+32] |= 1 << (length%8);
	}
	*(uint64_t *)&last_block[56] = length;
	varcpy(hash, ta_tb, 32);
	last_vortex_256_block(hash, last_block, number_of_rounds, mul_type, degree_of_diffusion);
	return VORTEX_SUCCESS;
}

int
vortex_256_block(uint8_t *hash,
				 uint8_t *data,
				 uint8_t number_of_rounds, 
				 uint8_t mul_type)
{
	vortex_256_sub_block(hash, data, number_of_rounds, mul_type);
	vortex_256_sub_block(hash, &data[32], number_of_rounds, mul_type);
	return VORTEX_SUCCESS;
}

int
last_vortex_256_block(uint8_t *hash,
					  uint8_t *data,
					  uint8_t number_of_rounds, 
					  uint8_t mul_type,
					  uint8_t degree_of_diffusion)
{
	vortex_256_sub_block(hash, data, number_of_rounds, mul_type);
	last_vortex_256_sub_block(hash, &data[32], number_of_rounds, mul_type, degree_of_diffusion);
	return VORTEX_SUCCESS;
}

int
vortex_256_sub_block(uint8_t *hash,
					 uint8_t *data,
					 uint8_t number_of_rounds, 
					 uint8_t mul_type)

{
	uint8_t i, j;
	uint8_t a[16], b[16];
	uint8_t key_a[16], key_b[16];
	uint8_t state_a[16], state_b[16];

	if(number_of_rounds > MAX_NUMBER_OF_ROUNDS)
	{
		perror("vortex_256_sub_block(): number of rounds exceeds limit\n");
		return VORTEX_INVALID_ROUNDS;
	}

	varcpy(a, hash, 16);
	varcpy(b, &hash[16], 16);

	for(i=0; i < 2; i++)
	{
		varcpy(key_a, a, 16);
		varcpy(key_b, b, 16);
		varcpy(state_a, &data[i*16], 16);
		varcpy(state_b, &data[i*16], 16);

		for(j=0; j < number_of_rounds; j++)
		{	
			/* prepare the key schedule for the modified AES transformation */
			padd_128(key_a, key_a, rcon_256_g[j]);
			sbox_128(key_a, key_a);
			perm_128(key_a, key_a);
			
			/* call the AES round routine */
			rijndael_128_round(key_a, state_a);

			padd_128(key_b, key_b, rcon_256_g[j]);
			sbox_128(key_b, key_b);
			perm_128(key_b, key_b);
			rijndael_128_round(key_b, state_b);
		}
		/* Matyas-Meyer-Oseas */
		pxor_128(a, state_a, &data[i*16]);
		pxor_128(b, state_b, &data[i*16]);
		
		/* The Merging function of Vortex */
		vma_256(a, b, mul_type);
	}
	varcpy(hash, a, 16);
	varcpy(&hash[16], b, 16);
	return VORTEX_SUCCESS;
}

/* The routine below is the same as vortex_sub_block but the last stage of AES rounds and 
   merging is repeated degree_of_diffusion times to strengthen the processing of the 
   last block 
 */ 	

int
last_vortex_256_sub_block(uint8_t *hash,
						  uint8_t *data,
						  uint8_t number_of_rounds, 
						  uint8_t mul_type,
						  uint8_t degree_of_diffusion)

{
	uint8_t i, j;
	uint8_t a[16], b[16];
	uint8_t key_a[16], key_b[16];
	uint8_t state_a[16], state_b[16];

	if(number_of_rounds > MAX_NUMBER_OF_ROUNDS)
	{
		perror("vortex_256_sub_block(): number of rounds exceeds limit\n");
		return VORTEX_INVALID_ROUNDS;
	}

	varcpy(a, hash, 16);
	varcpy(b, &hash[16], 16);

	varcpy(key_a, a, 16);
	varcpy(key_b, b, 16);
	varcpy(state_a, &data[0], 16);
	varcpy(state_b, &data[0], 16);

	for(j=0; j < number_of_rounds; j++)
	{	
		padd_128(key_a, key_a, rcon_256_g[j]);
		sbox_128(key_a, key_a);
		perm_128(key_a, key_a);
		rijndael_128_round(key_a, state_a);

		padd_128(key_b, key_b, rcon_256_g[j]);
		sbox_128(key_b, key_b);
		perm_128(key_b, key_b);
		rijndael_128_round(key_b, state_b);
	}
	pxor_128(a, state_a, &data[0]);
	pxor_128(b, state_b, &data[0]);
	vma_256(a, b, mul_type);

	for(i=0; i < degree_of_diffusion; i++)
	{
		varcpy(key_a, a, 16);
		varcpy(key_b, b, 16);
		varcpy(state_a, &data[16], 16);
		varcpy(state_b, &data[16], 16);

		for(j=0; j < number_of_rounds; j++)
		{	
			padd_128(key_a, key_a, rcon_256_g[j]);
			sbox_128(key_a, key_a);
			perm_128(key_a, key_a);
			rijndael_128_round(key_a, state_a);

			padd_128(key_b, key_b, rcon_256_g[j]);
			sbox_128(key_b, key_b);
			perm_128(key_b, key_b);
			rijndael_128_round(key_b, state_b);
		}
		pxor_128(a, state_a, &data[16]);
		pxor_128(b, state_b, &data[16]);
		vma_256(a, b, mul_type);
	}
	varcpy(hash, a, 16);
	varcpy(&hash[16], b, 16);
	return VORTEX_SUCCESS;
}

/* The merging function of vortex */

int
vma_256(uint8_t *a,
		uint8_t *b,
		uint8_t mul_type)
{
	uint8_t inner_product[16];
	uint8_t outer_product[16];

	mul_128(inner_product,
			&a[8],
			&b[0],
			mul_type);
	mul_128(outer_product,
			&a[0],
			&b[8],
			mul_type);

	*(uint64_t *)&a[0] ^=  *(uint64_t *)&inner_product[0];
	*(uint64_t *)&a[8] ^=  *(uint64_t *)&outer_product[8];
	*(uint64_t *)&b[0] +=  *(uint64_t *)&outer_product[0];
	*(uint64_t *)&b[8] +=  *(uint64_t *)&inner_product[8];
	return VORTEX_SUCCESS;
}

/* The code structure of vortex 512 is identical to that of vortex 256. For comments see the
   code above.
 */

int
vortex_512(uint8_t  *data, 
		   uint64_t *length_pointer, 
		   uint8_t  *hash, 
		   uint8_t  number_of_rounds,
		   uint8_t  mul_type,
		   uint8_t  *a0_b0,
		   uint8_t  *ta_tb,
		   uint8_t  degree_of_diffusion)
{
	uint64_t length;
	uint32_t number_of_zeros;
	uint64_t blocks_no_malloc;
	uint32_t blocks_malloc;
	uint8_t	 last_block[128];
	uint8_t  last_bytes;
	uint8_t  last_byte_index;
	uint64_t i;

	if(length_pointer[1])
	{
		perror("vortex_512(): vortex_512 length not supported by the implementation\n");
		return VORTEX_INVALID_LENGTH;
	}
	length = length_pointer[0];
	varset(last_block, 0, 128);
	if (length <= 383)
		number_of_zeros = (uint32_t)(383-length);
	else
		number_of_zeros = (uint32_t)(1024 - ((length-383) % 1024));
	blocks_no_malloc = length/1024;
	blocks_malloc = (uint32_t)((length + number_of_zeros + 129)/1024 - blocks_no_malloc);
	
	init_hash_512(hash, a0_b0);	
#ifdef OPTIMIZED_ASSEMBLY
	vortex_512_asm((unsigned char *)hash, (unsigned char *)data, (unsigned char *)rcon_512_g, (int)blocks_no_malloc);
#else
	for(i=0; i< blocks_no_malloc; i++)
		vortex_512_block(hash, &data[i*128], number_of_rounds, mul_type);
#endif

	last_bytes = (uint8_t)math_ceil((length%1024)/8.0);
	
	if(!(length%8))
		last_byte_index = last_bytes;
	else
		last_byte_index = last_bytes-1;
	
	for(i=0; i< blocks_malloc; i++)
	{
		varcpy(last_block, &data[blocks_no_malloc*128], last_bytes);	
		last_block[last_byte_index] |= 1 << (length%8);
		vortex_512_block(hash, last_block, number_of_rounds, mul_type);
	}
	
	varset(last_block, 0, 128);
	varcpy(last_block, hash, 64);
	if(!blocks_malloc)
	{
		varcpy(&last_block[64], &data[blocks_no_malloc*128], last_bytes);	
		last_block[last_byte_index+64] |= 1 << (length%8);
	}
	*(uint64_t *)&last_block[120] = length;
	varcpy(hash, ta_tb, 64);
	last_vortex_512_block(hash, last_block, number_of_rounds, mul_type, degree_of_diffusion);
	return VORTEX_SUCCESS;
}

int
vortex_512_block(uint8_t *hash,
				 uint8_t *data,
				 uint8_t number_of_rounds, 
				 uint8_t mul_type)
{
	vortex_512_sub_block(hash, data, number_of_rounds, mul_type);
	vortex_512_sub_block(hash, &data[64], number_of_rounds, mul_type);
	return VORTEX_SUCCESS;
}

int
last_vortex_512_block(uint8_t *hash,
					  uint8_t *data,
					  uint8_t number_of_rounds, 
					  uint8_t mul_type,
					  uint8_t degree_of_diffusion)
{
	vortex_512_sub_block(hash, data, number_of_rounds, mul_type);
	last_vortex_512_sub_block(hash, &data[64], number_of_rounds, mul_type, degree_of_diffusion);
	return VORTEX_SUCCESS;
}

int
vortex_512_sub_block(uint8_t *hash,
					 uint8_t *data,
					 uint8_t number_of_rounds, 
					 uint8_t mul_type)

{
	uint8_t i, j;
	uint8_t a[32], b[32];
	uint8_t key_a[32], key_b[32];
	uint8_t state_a[32], state_b[32];

	if(number_of_rounds > MAX_NUMBER_OF_ROUNDS)
	{
		perror("vortex_512_sub_block(): number of rounds exceeds limit\n");
		return VORTEX_INVALID_ROUNDS;
	}

	varcpy(a, hash, 32);
	varcpy(b, &hash[32], 32);

	for(i=0; i < 2; i++)
	{
		varcpy(key_a, a, 32);
		varcpy(key_b, b, 32);
		varcpy(state_a, &data[i*32], 32);
		varcpy(state_b, &data[i*32], 32);

		for(j=0; j < number_of_rounds; j++)
		{	
			padd_256(key_a, key_a, rcon_512_g[j]);
			sbox_256(key_a, key_a);
			perm_256(key_a, key_a);
			rijndael_256_round(key_a, state_a);

			padd_256(key_b, key_b, rcon_512_g[j]);
			sbox_256(key_b, key_b);
			perm_256(key_b, key_b);
			rijndael_256_round(key_b, state_b);
		}
		pxor_256(a, state_a, &data[i*32]);
		pxor_256(b, state_b, &data[i*32]);
		vma_512(a, b, mul_type);
	}
	varcpy(hash, a, 32);
	varcpy(&hash[32], b, 32);
	return VORTEX_SUCCESS;
}

int
last_vortex_512_sub_block(uint8_t *hash,
						  uint8_t *data,
						  uint8_t number_of_rounds, 
						  uint8_t mul_type,
						  uint8_t degree_of_diffusion)

{
	uint8_t i, j;
	uint8_t a[32], b[32];
	uint8_t key_a[32], key_b[32];
	uint8_t state_a[32], state_b[32];

	if(number_of_rounds > MAX_NUMBER_OF_ROUNDS)
	{
		perror("vortex_512_sub_block(): number of rounds exceeds limit\n");
		return VORTEX_INVALID_ROUNDS;
	}

	varcpy(a, hash, 32);
	varcpy(b, &hash[32], 32);

	varcpy(key_a, a, 32);
	varcpy(key_b, b, 32);
	varcpy(state_a, &data[0], 32);
	varcpy(state_b, &data[0], 32);

	for(j=0; j < number_of_rounds; j++)
	{	
		padd_256(key_a, key_a, rcon_512_g[j]);
		sbox_256(key_a, key_a);
		perm_256(key_a, key_a);
		rijndael_256_round(key_a, state_a);

		padd_256(key_b, key_b, rcon_512_g[j]);
		sbox_256(key_b, key_b);
		perm_256(key_b, key_b);
		rijndael_256_round(key_b, state_b);
	}
	pxor_256(a, state_a, &data[0]);
	pxor_256(b, state_b, &data[0]);
	vma_512(a, b, mul_type);

	for(i=0; i < degree_of_diffusion; i++)
	{
		varcpy(key_a, a, 32);
		varcpy(key_b, b, 32);
		varcpy(state_a, &data[32], 32);
		varcpy(state_b, &data[32], 32);

		for(j=0; j < number_of_rounds; j++)
		{	
			padd_256(key_a, key_a, rcon_512_g[j]);
			sbox_256(key_a, key_a);
			perm_256(key_a, key_a);
			rijndael_256_round(key_a, state_a);

			padd_256(key_b, key_b, rcon_512_g[j]);
			sbox_256(key_b, key_b);
			perm_256(key_b, key_b);
			rijndael_256_round(key_b, state_b);
		}
		pxor_256(a, state_a, &data[32]);
		pxor_256(b, state_b, &data[32]);
		vma_512(a, b, mul_type);
	}
	varcpy(hash, a, 32);
	varcpy(&hash[32], b, 32);
	return VORTEX_SUCCESS;
}


int
vma_512(uint8_t *a,
		uint8_t *b,
		uint8_t mul_type)
{
	uint8_t inner_product[32];
	uint8_t outer_product[32];

	mul_256(inner_product,
			&a[16],
			&b[0],
			mul_type);
	mul_256(outer_product,
			&a[0],
			&b[16],
			mul_type);

	*(uint64_t *)&a[0]  ^=  *(uint64_t *)&inner_product[0];
	*(uint64_t *)&a[8]  ^=  *(uint64_t *)&inner_product[8];	
	*(uint64_t *)&a[16] ^=  *(uint64_t *)&outer_product[16];
	*(uint64_t *)&a[24] ^=  *(uint64_t *)&outer_product[24];
	*(uint64_t *)&b[0]  +=  *(uint64_t *)&outer_product[0];
	*(uint64_t *)&b[8]  +=  *(uint64_t *)&outer_product[8];
	*(uint64_t *)&b[16] +=  *(uint64_t *)&inner_product[16];
	*(uint64_t *)&b[24] +=  *(uint64_t *)&inner_product[24];

	return VORTEX_SUCCESS;
}

int
generate_constants(void)
{
	int i, j;
	uint64_t p, x; 
	a0_b0_32_g = (uint8_t *)malloc(32);
	a0_b0_64_g = (uint8_t *)malloc(64);
	ta_tb_32_g = (uint8_t *)malloc(32);
	ta_tb_64_g = (uint8_t *)malloc(64);

	for(i=0; i < MAX_NUMBER_OF_ROUNDS; i++)
	{
		rcon_256_g[i] = (uint8_t *)malloc(16);
		rcon_512_g[i] = (uint8_t *)malloc(32);
	}

	p = 4294967291;
	x = 1414213562;
	x = (x*x-x) % p;

	for(i=0; i < 8; i++)
	{
		((uint32_t *)a0_b0_32_g)[i] = (uint32_t)x;
		x = (x*x-x) % p;
	}
	for(i=0; i < MAX_NUMBER_OF_ROUNDS; i++)
		for(j=0; j < 4; j++)
		{
			((uint32_t *)(rcon_256_g[i]))[j] = (uint32_t)x;
			x = (x*x-x) % p;
		}
	for(i=0; i < 16; i++)
	{
		((uint32_t *)a0_b0_64_g)[i] = (uint32_t)x;
		x = (x*x-x) % p;
	}
	for(i=0; i < MAX_NUMBER_OF_ROUNDS; i++)
		for(j=0; j < 8; j++)
		{
			((uint32_t *)(rcon_512_g[i]))[j] = (uint32_t)x;
			x = (x*x-x) % p;
		}
	for(i=0; i < 8; i++)
	{
		((uint32_t *)ta_tb_32_g)[i] = (uint32_t)x;
		x = (x*x-x) % p;
	}
	for(i=0; i < 16; i++)
	{
		((uint32_t *)ta_tb_64_g)[i] = (uint32_t)x;
		x = (x*x-x) % p;
	}
	return VORTEX_SUCCESS;
}

int
generate_random_tweak_values(void)
{
	int i; 
	ta_tb_32_g = (uint8_t *)malloc(32);
	ta_tb_64_g = (uint8_t *)malloc(64);

	for(i=0; i < 8; i++)
		((uint32_t *)ta_tb_32_g)[i] = 
			(uint32_t)((double)(1<<31)*((double)rand())/((double)RAND_MAX));

	for(i=0; i < 16; i++)
		((uint32_t *)ta_tb_64_g)[i] = 
			(uint32_t)((double)(1<<31)*((double)rand())/((double)RAND_MAX));

	return VORTEX_SUCCESS;
}

int
set_default_parameters(void)
{
	number_of_rounds_g = 10;
	mul_type_g = 1;
	degree_of_diffusion_g = 5;
	return VORTEX_SUCCESS;
}

