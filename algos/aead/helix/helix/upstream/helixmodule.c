/*-----------------------------------------------------------------------------
 * helix encryption/decryption module.  This module provides fast public-key
 * encryption and authentication.
 * verson 0.4
 * 
 * Copyright (C) 2003 James Makela
 * 
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 * 
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Lesser General Public License for more details.
 * 
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA 02111-1307 USA
 *-----------------------------------------------------------------------------
 *
 * ChangeLog:
 *      11/19/2003, James Makela: added parentheses to get rid of some compiler
 *                                warnings.
 *      11/28/2003, James Makela: added some inline assembly to the _rol32()
 *                                routine.  This increases the speed by
 *                                20-30% by my measurements.
 *      12/01/2003, James Makela: the entire block function is now inline
 *                                assembly.  This results in a big speed
 *                                increases.
 *      12/06/2003, James Makela: got rid of all unnecessary memory allocations.
 *                                xfer of string data is now all lword-aligned
 *                                (and still platform independent).
 *                                general cleanup of code.
 *-----------------------------------------------------------------------------
 */

#include <Python.h>

/* Support Functions */
const unsigned long g_mask32[4] = { 0x000000ffL,
									0x0000ffffL,
									0x00ffffffL,
									0xffffffffL };

/* conversion from 4 char string to 32 bit long */
#if defined(_X86_)
  /* little-endian xfer */
  #define _4charstoword32(i_str, i_l) (i_l) = *((unsigned long *)i_str)
#else
  /* little-endian xfer on a big-endian machine */
  #if defined(__GNUC__)
    #define _4charstoword32(i_str, i_l) \
    asm("movl (%1), %0;" \
        "bswap %0;" \
        :"=r"(i_l) /* output */ \
        :"r"(i_str) /* input */ \
        )
  #else
    /* slowest method, but it works in all cases */
    #define _4charstoword32(i_str, i_l) (i_l) = (((long)*((i_str)+3)) << 24) \
                                              + (((long)*((i_str)+2)) << 16) \
                                              + (((long)*((i_str)+1)) << 8) \
                                              + ((long)*(i_str))
  #endif
#endif

/* conversion from 32 bit long to 4 char string */
#if defined(_X86_)
  /* little-endian xfer */
  #define _word32to4chars(i_l, i_str) *((unsigned long *)(i_str)) = (i_l)
#else
  /* little-endian xfer on a big-endian machine */
  #if defined(__GNUC__)
    #define _word32to4chars(i_l, i_str) \
    asm ("bswap %0;" \
         "movl %0, (%1);" \
         : /* output */ \
         :"r"(i_l), "r"(i_str) /* input */ \
         :"memory" /* clobbered */ \
         )
  #else
    /* slowest method, but it works in all cases */
    #define _word32to4chars(i_l, i_str) { unsigned long l_tmp = i_l; \
                                          *(i_str) = (char)(l_tmp & 0xff); \
                                          l_tmp = l_tmp >> 8; \
                                          *(i_str+1) = (char)(l_tmp & 0xff); \
                                          l_tmp = l_tmp >> 8; \
                                          *(i_str+2) = (char)(l_tmp & 0xff); \
                                          l_tmp = l_tmp >> 8; \
                                          *(i_str+3) = (char)(l_tmp & 0xff); \
 										  }
  #endif
#endif


unsigned long _rol32(unsigned long i_val, long n)
{
    /* rotate a 32-bit value i_val left by n positions */
    /* n will wrap on 32 */
    n = n % 32;

    /* C doesn't have a direct rotate left operation */
    return g_mask32[3] & ((i_val<<n) | ((i_val & g_mask32[3]) >> (32-n)));
}

unsigned long *_strToWords(unsigned char *s, long len)
{
	unsigned long *l_ret;
	int l_retlen;
	int il, ic;

	/* turn a char string into a list of little-endian long's */
	/* allocates the space for the returned list */
	/* returns NULL on failure */
	l_retlen = len/sizeof(long) + (len%sizeof(long) > 0);
	l_ret = (unsigned long *)calloc(l_retlen, sizeof(long));
	if(l_ret == NULL) return l_ret;

	/* we need a zero or more iteration in case our length < 4 */
	il = ic = 0;
	while(il < l_retlen-1) {
		_4charstoword32(&s[ic], l_ret[il]);
		il++;
		ic += 4;
	}
	switch((len-1)%sizeof(long))
	{
	case 3:
		l_ret[il] += (long)s[ic+3] << 24;
	case 2:
		l_ret[il] += (long)s[ic+2] << 16;
	case 1:
		l_ret[il] += (long)s[ic+1] << 8;
	case 0:
		l_ret[il] += (long)s[ic];
	}
	return l_ret;
}

unsigned char *_wordsToStr(unsigned long *w, int len)
{
	unsigned char *l_ret;
	int il, ic;

	/* turn a list of little-endian long's into a char string */
	/* allocates the space for the returned string */
	/* returns NULL on failure */
	l_ret = (unsigned char *)calloc(len*4+1, sizeof(char));
	if(l_ret == NULL) return l_ret;

	for(il = 0, ic = 0; il < len; il++) {
		_word32to4chars(w[il], &l_ret[ic]);
		ic += 4;
	}
	return l_ret;
}

/* End Support Functions */

/* Begin Helix Object Private Definitions */
staticforward PyTypeObject HelixType;

typedef struct {
    PyObject_HEAD
	int keylen;
	unsigned long i8;
	unsigned long key[8];
	unsigned long X1[8];
	unsigned long Z[5];
} HelixObject;

void helixBlock(HelixObject *i_helix,
				unsigned long X0, unsigned long P, unsigned long X1)
{
#if defined(__GNUC__)
    asm("add %3, %0;" /* pass 1 */
        "roll $15, %3;"
        "add %4, %1;"
        "roll $25, %4;"
        "xor %0, %2;"
        "roll $9,  %0;"
        "xor %1, %3;"
        "roll $10, %1;"
        "add %2, %4;"
        "roll $17, %2;"
        "add %3, %%ecx;" /* pass 2 */
        "xor %%ecx, %0;"
        "roll $30, %3;"
        "xor %4, %1;"
        "roll $13, %4;"
        "add %0, %2;"
        "roll $20, %0;"
        "add %1, %3;"
        "roll $11, %1;"
        "xor %2, %4;"
        "roll $5,  %2;"
        "movl %11, %%ecx;" /* here we grab P */
        "xor %3, %%ecx;" /* pass 3 */
        "add %%ecx, %0;"
        "roll $15, %3;"
        "add %4, %1;"
        "roll $25, %4;"
        "xor %0, %2;"
        "roll $9, %0;"
        "xor %1, %3;"
        "roll $10, %1;"
        "add %2, %4;"
        "roll $17,  %2;"
        "movl %12, %%ecx;" /* here we grab X1 */
        "add %3, %%ecx;" /* pass 4 */
        "xor %%ecx, %0;"
        "roll $30, %3;"
        "xor %4, %1;"
        "roll $13, %4;"
        "add %0, %2;"
        "roll $20, %0;"
        "add %1, %3;"
        "roll $11, %1;"
        "xor %2, %4;"
        "roll $5,  %2;"
        :"=r"(i_helix->Z[0]),
		 "=r"(i_helix->Z[1]),
		 "=r"(i_helix->Z[2]),
		 "=r"(i_helix->Z[3]),
		 "=r"(i_helix->Z[4]) /* output */
        :"0"(i_helix->Z[0]),
		 "1"(i_helix->Z[1]),
		 "2"(i_helix->Z[2]),
		 "3"(i_helix->Z[3]),
		 "4"(i_helix->Z[4]),
		 "c"(X0),"m"(P),"m"(X1) /* input */
        );

#else
	register unsigned long Z0 = i_helix->Z[0];
	register unsigned long Z1 = i_helix->Z[1];
	register unsigned long Z2 = i_helix->Z[2];
	register unsigned long Z3 = i_helix->Z[3];
	register unsigned long Z4 = i_helix->Z[4];

	Z0 += Z3;        Z3 = _rol32(Z3, 15);
	Z1 += Z4;        Z4 = _rol32(Z4, 25);
	Z2 ^= Z0;        Z0 = _rol32(Z0, 9);
	Z3 ^= Z1;        Z1 = _rol32(Z1, 10);
	Z4 += Z2;        Z2 = _rol32(Z2, 17);

	Z0 ^= (Z3 + X0); Z3 = _rol32(Z3, 30);
	Z1 ^= Z4;        Z4 = _rol32(Z4, 13);
	Z2 += Z0;        Z0 = _rol32(Z0, 20);
	Z3 += Z1;        Z1 = _rol32(Z1, 11);
	Z4 ^= Z2;        Z2 = _rol32(Z2, 5);

	Z0 += (Z3 ^ P);  Z3 = _rol32(Z3, 15);
	Z1 += Z4;        Z4 = _rol32(Z4, 25);
	Z2 ^= Z0;        Z0 = _rol32(Z0, 9);
	Z3 ^= Z1;        Z1 = _rol32(Z1, 10);
	Z4 += Z2;        Z2 = _rol32(Z2, 17);

	Z0 ^= (Z3 + X1); Z3 = _rol32(Z3, 30);
	Z1 ^= Z4;        Z4 = _rol32(Z4, 13);
	Z2 += Z0;        Z0 = _rol32(Z0, 20);
	Z3 += Z1;        Z1 = _rol32(Z1, 11);
	Z4 ^= Z2;        Z2 = _rol32(Z2, 5);

	i_helix->Z[0] = Z0;
	i_helix->Z[1] = Z1;
	i_helix->Z[2] = Z2;
	i_helix->Z[3] = Z3;
	i_helix->Z[4] = Z4;
#endif
}

void doBlk(HelixObject *i_helix, unsigned long i_plain)
{
	unsigned long i;

	/* perform single helix block operation with plaintext word i_plain */
	/* computing X_i,0 and X_i,1 appropriately */
	/* get i mod 8 */
	i = i_helix->i8 & 0x7;

	/* the actual block function */
	helixBlock(i_helix, i_helix->key[i], i_plain, i_helix->X1[i] + i_helix->i8);
	/* update the block number */
	i_helix->i8 += 1;
}


int helix_start(HelixObject *i_helix, unsigned char *i_nonce, int i_noncelen)
{
	int i;
	unsigned long N1[8], *K;
	unsigned char l_nonce[32];

	/* the nonce should already be verified to be length 16 */
	/* in the calling function */

	/* initialize a helix encryption or decryption with i_nonce */
	memset(l_nonce, 0, 32);
	memcpy(l_nonce, i_nonce, (i_noncelen<32)?i_noncelen:32 );
	
	/* fill our N1 list with nonce */
	for(i = 0; i < 8; i++) {
		int l_i = i*4;
		_4charstoword32(&l_nonce[l_i], N1[i]);
	}

	/* extend the nonce to 8 words */
	for(i = 0; i < 4; i++) {
		N1[i+4] = (i - N1[i]);
	}

	K = i_helix->key;

	/* make array of X1 values to generate X_{i,1} efficiently */
    for(i = 0; i < 8; i++) {
		unsigned long x = ((i%4)==1)*4*i_helix->keylen;
		i_helix->X1[i] = (K[(i+4)%8] + N1[i] + x);
	}

	/* initialize state and run first 8 blocks for nonce mixing. */
	i_helix->Z[0] = K[3]^N1[0];
	i_helix->Z[1] = K[4]^N1[1];
	i_helix->Z[2] = K[5]^N1[2];
	i_helix->Z[3] = K[6]^N1[3];
	i_helix->Z[4] = K[7];

	i_helix->i8 = 0;
	for(i = 0; i < 8; i++) {
		doBlk(i_helix, 0);
	}

	return 1;
}

void helix_finish(HelixObject *i_helix,
				  unsigned long i_lenm4, unsigned char *i_tag)
{
	int i;
	unsigned long l_tag[4];

	/* finish up helix processing and return the tag */
	/* tweak the internal state as specified */
	i_helix->Z[0] ^= 0x912d94f1L;
	/* apply 8 block functions with len(P) mod 4 as plaintext */
	for(i = 0; i < 8; i++) {
		doBlk(i_helix, i_lenm4);
	}

	/* and generate the tag */
	for(i = 0; i < 4; i++) {
		l_tag[i] = i_helix->Z[0];
		doBlk(i_helix, i_lenm4);
	}
	/* l_tag now contains our tag as a list of longs */

	/* cleanup */
	memset(i_helix->Z, 0, 20);
	/* clear X1 */
	memset(i_helix->X1, 0, 32);
	/*i_helix->X1 = NULL;*/
    i_helix->i8 = 0;

	/* copy tag values to our arg */
	for(i = 0; i < 4; i++) {
		int l_i = i*4;
		_word32to4chars(l_tag[i], &i_tag[l_i]);
	}
	return;
}

/* End Helix Object Private Definitions */


/* Begin Helix new/del functions */
static PyObject *new_helix(PyObject *self, PyObject *args)
{
	int i;
    HelixObject *l_helix;

	unsigned char *l_key = NULL, l_keypadded[32];
	int l_keylen;

    /* initialize object with a key. */
	/* The key is a string with length <= 32. */
    if (!PyArg_ParseTuple(args,"s#:new_helix", &l_key, &l_keylen))
        return NULL;
	
	if(!(0 <= l_keylen <= 32)) {
		/* failure if key is not the correct length */
		PyErr_SetString(PyExc_TypeError,
						"failure in new_helix()");
		return NULL;
	}

	memset(l_keypadded, 0, 32);
	memcpy(l_keypadded, l_key, (l_keylen<32)?l_keylen:32 );

    l_helix = PyObject_NEW(HelixObject, &HelixType);

	l_helix->keylen = l_keylen;

	/* convert to list of 8 words */
	/* fill our key longlist with padded key string */
	for(i = 0; i < 8; i++) {
		_4charstoword32(&l_keypadded[i*4], l_helix->key[i]);
	}

	/* perform the key mixing */
	for(i = 0; i < 8; i++) {
		unsigned long l_temp[4];

		l_helix->Z[0] = l_helix->key[0];
		l_helix->Z[1] = l_helix->key[1];
		l_helix->Z[2] = l_helix->key[2];
		l_helix->Z[3] = l_helix->key[3];
		l_helix->Z[4] = l_keylen + 64;
		helixBlock(l_helix, 0,0,0);
		l_temp[0] = l_helix->key[0];
		l_temp[1] = l_helix->key[1];
		l_temp[2] = l_helix->key[2];
		l_temp[3] = l_helix->key[3];
		l_helix->key[0] = l_helix->key[4] ^ l_helix->Z[0];
		l_helix->key[1] = l_helix->key[5] ^ l_helix->Z[1];
		l_helix->key[2] = l_helix->key[6] ^ l_helix->Z[2];
		l_helix->key[3] = l_helix->key[7] ^ l_helix->Z[3];
		l_helix->key[4] = l_temp[0];
		l_helix->key[5] = l_temp[1];
		l_helix->key[6] = l_temp[2];
		l_helix->key[7] = l_temp[3];
	}

	/* initialize our X1 list */
	memset(l_helix->X1, 0, 32);
	/*l_helix->X1 = NULL;*/

	return (PyObject*)l_helix;
}

static void helix_dealloc(HelixObject* self)
{
    PyMem_DEL(self);
}
/* End Python new/del functions */


/* Begin Helix public functions */

/* usage in python:                                     */
/* l_crypttext, l_tag = l_h.encrypt(l_nonce, l_plain) */
static PyObject *helix_encrypt(HelixObject *i_helix,
							   PyObject *args)
{
	long il, ic; /* our long and char counter indexes */
	unsigned long l_pl, l_cyph; /* temp long storage */

	unsigned char l_tagtemp[16];
	unsigned char *l_nonce, *l_plain, *l_cypher, *l_tag;
	int l_noncelen, l_plainlen, Pl_len, l_cypherlen, l_taglen;
	PyObject *l_ret;

    if(!PyArg_ParseTuple(args,"s#s#:helix_encrypt",
						&l_nonce, &l_noncelen,
						&l_plain, &l_plainlen)
		)
	{
		return NULL;
	}


	/* initialize helix encryption */
	if(l_noncelen != 16) {
		PyErr_SetString(PyExc_TypeError,
						"nonce must have a length of 16");
		return NULL;
	}
	if(!helix_start(i_helix, l_nonce, l_noncelen)) {
		PyErr_SetString(PyExc_TypeError,
						"failure in helix_start()");
		return NULL;
	}

	/* since l_plain points to a string under pythons mgmt, */
	/* we can't reuse it.  we need to alloc a new string.   */
	/* build return tuple in the form (l_cypher, l_tag) */
	l_ret = Py_BuildValue("(s#,s#)", l_plain, l_plainlen, l_tagtemp, 16);
	/* now we parse and initialize our vars from the tuple we just built */
	PyArg_ParseTuple(l_ret,"s#s#", &l_cypher, &l_cypherlen, &l_tag, &l_taglen);
	memset(l_tag, 0, l_taglen);

	/* MAIN ENCRYPTION LOOP */
	/* calculate our length in 32-bit words */
	Pl_len = l_plainlen/4 + (l_plainlen%4 > 0);
	/* we need a zero or more iteration in case our length < 4 */
	il = ic = 0;
	while(il < Pl_len-1) {
		unsigned long l_i;

		_4charstoword32(&l_plain[ic], l_pl);
		/* the block operation */
		l_cyph = l_pl ^ i_helix->Z[0];
		l_i = i_helix->i8 & 0x7;
		helixBlock(i_helix, i_helix->key[l_i], l_pl,
					i_helix->X1[l_i] + i_helix->i8);
		/* update the block number */
		i_helix->i8 += 1;

		/* l_cyph now contains the cyphertext as a longword */
		_word32to4chars(l_cyph, &l_cypher[ic]);
		ic += 4;

		il++;
	}
	if(l_plainlen > 0) {
		unsigned long l_i;
		_4charstoword32(&l_plain[ic], l_pl);
		l_pl &= g_mask32[(l_plainlen-1)%4];

		/* the block operation */
		l_cyph = l_pl ^ i_helix->Z[0];
		l_i = i_helix->i8 & 0x7;
		helixBlock(i_helix, i_helix->key[l_i], l_pl,
					i_helix->X1[l_i] + i_helix->i8);
		/* update the block number */
		i_helix->i8 += 1;

		_word32to4chars(l_cyph, l_tagtemp);
		memcpy(&l_cypher[ic], l_tagtemp, ((l_plainlen-1)%4)+1);
	}

	/* compute the authentication tag(requires len(l_plain) mod 4) */
	helix_finish(i_helix, l_plainlen%4, &l_tagtemp[0]);
	memcpy(l_tag, l_tagtemp, l_taglen);

	return l_ret;
}

/* usage in python:                                   */
/* l_plain = l_h.decrypt(l_nonce, l_crypttext, l_tag) */
static PyObject *helix_decrypt(HelixObject *i_helix,
							   PyObject *args)
{
	long il, ic; /* our long and char counter indexes */
	unsigned long l_pl; /* temp long storage */

	unsigned char *l_nonce, *l_plain, *l_cypher, *l_tag, l_newtag[16];
	int l_noncelen, l_plainlen, l_cypherlen, l_taglen, Cl_len;
	PyObject *l_ret;

    if(!PyArg_ParseTuple(args,"s#s#s#:helix_decrypt",
						&l_nonce, &l_noncelen,
						&l_cypher, &l_cypherlen,
						&l_tag, &l_taglen)
		)
	{
		return NULL;
	}

	/* initialize helix decryption with the nonce */
	if(l_noncelen != 16) {
		PyErr_SetString(PyExc_TypeError,
						"nonce must have a length of 16");
		return NULL;
	}
	if(!helix_start(i_helix, l_nonce, l_noncelen)) {
		PyErr_SetString(PyExc_TypeError,
						"failure in helix_start()");
		return NULL;
	}

	/* since l_cypher points to a string under pythons mgmt, */
	/* we can't reuse it.  we need to alloc a new string.   */
	/* build return tuple in the form (l_cypher, l_tag) */
	l_ret = Py_BuildValue("s#", l_cypher, l_cypherlen);
	/* now we parse and initialize the tuple we just built */
	PyArg_Parse(l_ret,"s#", &l_plain, &l_plainlen);



	/* calculate our length in 32-bit words */
	Cl_len = l_cypherlen/4 + (l_cypherlen%4 > 0);
	/* we need a zero or more iteration in case our length < 4 */
	il = ic = 0;
	while(il < Cl_len-1) {
		unsigned long l_i;

		_4charstoword32(&l_cypher[ic], l_pl);
		/* the block operation */
		l_pl = l_pl ^ i_helix->Z[0];
		l_i = i_helix->i8 & 0x7;
		helixBlock(i_helix, i_helix->key[l_i], l_pl,
					i_helix->X1[l_i] + i_helix->i8);
		/* update the block number */
		i_helix->i8 += 1;

		/* l_cyph now contains the cyphertext as a longword */
		_word32to4chars(l_pl, &l_plain[ic]);
		ic += 4;

		il++;
	}
	if(l_cypherlen > 0) {
		unsigned long l_i;
		_4charstoword32(&l_cypher[ic], l_pl);
		l_pl &= g_mask32[(l_cypherlen-1)%4];

		/* the block operation */
		l_pl = (l_pl ^ i_helix->Z[0]) & g_mask32[(l_cypherlen-1)%4];
		l_i = i_helix->i8 & 0x7;
		helixBlock(i_helix, i_helix->key[l_i], l_pl,
					i_helix->X1[l_i] + i_helix->i8);
		/* update the block number */
		i_helix->i8 += 1;

		_word32to4chars(l_pl, l_newtag);
		memcpy(&l_plain[ic], l_newtag, ((l_cypherlen-1)%4)+1);
	}

	/* compute the authentication tag(requires len(l_cypher) mod 4) */
	helix_finish(i_helix, l_cypherlen%4, l_newtag);

	/* check for the correct tag value */
	/* print (V, T, P) */
	if(memcmp(l_newtag, l_tag, l_taglen) != 0) {
		/* the tag was incorrect */
		Py_DECREF(l_ret);
		Py_INCREF(Py_None);
		l_ret = Py_None;
	}

	return l_ret;
}


static PyMethodDef helix_methods[] = {
	{"encrypt",	(PyCFunction)helix_encrypt},
	{"decrypt",	(PyCFunction)helix_decrypt},
	{NULL,		NULL}		/* sentinel */
};
/* END Helix public functions */

static PyObject *
helix_getattr(i_obj, i_name)
HelixObject *i_obj;
char *i_name;
{
	return Py_FindMethod(helix_methods, (PyObject *)i_obj, i_name);
}

static PyTypeObject HelixType = {
    PyObject_HEAD_INIT(NULL)
    0,
    "Helix",
    sizeof(HelixObject),
    0,
    (destructor)helix_dealloc, /*tp_dealloc*/
    0,          /*tp_print*/
	(getattrfunc)helix_getattr,  /*tp_getattr*/
    0,          /*tp_setattr*/
    0,          /*tp_compare*/
    0,          /*tp_repr*/
    0,          /*tp_as_number*/
    0,          /*tp_as_sequence*/
    0,          /*tp_as_mapping*/
    0,          /*tp_hash */
};

static PyMethodDef helix_module_methods[] = {
    { "Helix", new_helix, METH_VARARGS },
    {NULL, NULL}
};

void initxhelix(void) 
{
    HelixType.ob_type = &PyType_Type;

    Py_InitModule("xhelix", helix_module_methods);
}


