#!/usr/bin/env python
# helix_test.py - simple functional test of the xhelix module.
# verson 0.4
# 
# Copyright (C) 2003 James Makela
# 
# This library is free software; you can redistribute it and/or
# modify it under the terms of the GNU Lesser General Public
# License as published by the Free Software Foundation; either
# version 2.1 of the License, or (at your option) any later version.
# 
# This library is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
# Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public
# License along with this library; if not, write to the Free Software
# Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA 02111-1307 USA
# -----------------------------------------------------------------------------
#
# ChangeLog:
#     11/19/2003, James Makela: added some feedback upon running a
#                               successful test.
#     11/28/2003, James Makela: added an optional performance profiling test.
#                               this is turned off by default.
#     12/06/2003, James Makela: changed the profiling test to show more
#                               accurate times for the encryption.

import string
import profile, time

#import helix
import xhelix as helix

"""
TEST VECTORS:

Initial Key: <empty string>
Nonce:       00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
Working Key: a9 3b 6e 32 bc 23 4f 6c 32 6c 0f 82 74 ff a2 41
             e3 da 57 7d ef 7c 1b 64 af 78 7c 38 dc ef e3 de
Plaintext:   00 00 00 00 00 00 00 00 00 00
Ciphertext:  70 44 c9 be 48 ae 89 22 66 e4
MAC:         65 be 7a 60 fd 3b 8a 5e 31 61 80 80 56 32 d8 10

Initial Key: 00 00 00 00 01 00 00 00 02 00 00 00 03 00 00 00
             04 00 00 00 05 00 00 00 06 00 00 00 07 00 00 00
Nonce:       00 00 00 00 01 00 00 00 02 00 00 00 03 00 00 00
Working Key: 6e e9 a7 6c bd 0b f6 20 a6 d9 b7 59 49 d3 39 95
             04 f8 4a d6 83 12 f9 06 ed d1 a6 98 9e c8 9d 45
Plaintext:   00 00 00 00 01 00 00 00 02 00 00 00 03 00 00 00
             04 00 00 00 05 00 00 00 06 00 00 00 07 00 00 00
Ciphertext:  7a 72 a7 5b 62 50 38 0b 69 75 1c d1 28 30 8d 9a
             0c 74 46 a3 bf 3f 99 e6 65 56 b9 c1 18 ca 7d 87
MAC:         e4 e5 49 01 c5 0b 34 e7 80 c0 9c 39 b1 09 a1 17

Initial Key: 48 65 6c 69 78
Nonce:       30 31 32 33 34 35 36 37 38 39 61 62 63 64 65 66
Working Key: 6c 1e d7 7a cb a3 a1 d2 8f 1c d6 20 6d f1 15 da
             f4 03 28 4a 73 9b b6 9f 35 7a 85 f5 51 32 11 39
Plaintext:   48 65 6c 6c 6f 2c 20 77 6f 72 6c 64 21
Ciphertext:  6c 4c 27 b9 7a 82 a0 c5 80 2c 23 f2 0d
MAC:         6c 82 d1 aa 3b 90 5f 12 f1 44 3f a7 f6 a1 01 d2

"""

#test 1
if 1:
    l_workingkeylist1 = [0xa9,0x3b,0x6e,0x32,0xbc,0x23,0x4f,0x6c,
                         0x32,0x6c,0x0f,0x82,0x74,0xff,0xa2,0x41,
                         0xe3,0xda,0x57,0x7d,0xef,0x7c,0x1b,0x64,
                         0xaf,0x78,0x7c,0x38,0xdc,0xef,0xe3,0xde]
    l_noncelst1 = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
    l_plainlst1 = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                   0x00, 0x00]
    l_cipherlst1 = [0x70, 0x44, 0xc9, 0xbe, 0x48, 0xae, 0x89, 0x22,
                    0x66, 0xe4]
    l_maclst1 = [0x65, 0xbe, 0x7a, 0x60, 0xfd, 0x3b, 0x8a, 0x5e,
                 0x31, 0x61, 0x80, 0x80, 0x56, 0x32, 0xd8, 0x10]
    l_workkey1 = string.join(map(lambda x: chr(x), l_workingkeylist1), '')
    l_nonce1 = string.join(map(lambda x: chr(x), l_noncelst1), '')
    l_plain1 = string.join(map(lambda x: chr(x), l_plainlst1), '')
    l_cipher1 = string.join(map(lambda x: chr(x), l_cipherlst1), '')
    l_mac1 = string.join(map(lambda x: chr(x), l_maclst1), '')

    print "\n\t...TEST #1..."
    print "\t...INIT #1..."
    l_h = helix.Helix('')
    print "...ENCRYPT #1...", (l_nonce1, l_plain1)
    l_crypttext, l_tag = l_h.encrypt(l_nonce1, l_plain1)
    print (l_crypttext, l_tag)
    print (l_cipher1, l_mac1)
    assert (l_crypttext, l_tag) == (l_cipher1, l_mac1)
    print "\n\n...DECRYPT #1...", (l_nonce1, l_crypttext, l_tag)
    print (l_plain1, l_h.decrypt(l_nonce1, l_crypttext, l_tag))
    assert l_plain1 == l_h.decrypt(l_nonce1, l_crypttext, l_tag)


# test #2
if 1:
    l_initkeylst2 = [0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,
                     0x02,0x00,0x00,0x00,0x03,0x00,0x00,0x00,
                     0x04,0x00,0x00,0x00,0x05,0x00,0x00,0x00,
                     0x06,0x00,0x00,0x00,0x07,0x00,0x00,0x00]
    l_noncelst2 = [0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,
                   0x02,0x00,0x00,0x00,0x03,0x00,0x00,0x00]
    l_workingkeylist2 = [0x6e,0xe9,0xa7,0x6c,0xbd,0x0b,0xf6,0x20,
                         0xa6,0xd9,0xb7,0x59,0x49,0xd3,0x39,0x95,
                         0x04,0xf8,0x4a,0xd6,0x83,0x12,0xf9,0x06,
                         0xed,0xd1,0xa6,0x98,0x9e,0xc8,0x9d,0x45]
    l_plainlst2 = [0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,
                   0x02,0x00,0x00,0x00,0x03,0x00,0x00,0x00,
                   0x04,0x00,0x00,0x00,0x05,0x00,0x00,0x00,
                   0x06,0x00,0x00,0x00,0x07,0x00,0x00,0x00]
    l_cipherlst2 = [0x7a,0x72,0xa7,0x5b,0x62,0x50,0x38,0x0b,
                    0x69,0x75,0x1c,0xd1,0x28,0x30,0x8d,0x9a,
                    0x0c,0x74,0x46,0xa3,0xbf,0x3f,0x99,0xe6,
                    0x65,0x56,0xb9,0xc1,0x18,0xca,0x7d,0x87]
    l_maclst2 = [0xe4,0xe5,0x49,0x01,0xc5,0x0b,0x34,0xe7,
                 0x80,0xc0,0x9c,0x39,0xb1,0x09,0xa1,0x17]
    l_initkey2 = string.join(map(lambda x: chr(x), l_initkeylst2), '')
    l_workkey2 = string.join(map(lambda x: chr(x), l_workingkeylist2), '')
    l_nonce2 = string.join(map(lambda x: chr(x), l_noncelst2), '')
    l_plain2 = string.join(map(lambda x: chr(x), l_plainlst2), '')
    l_cipher2 = string.join(map(lambda x: chr(x), l_cipherlst2), '')
    l_mac2 = string.join(map(lambda x: chr(x), l_maclst2), '')

    print "\n\t...TEST #2..."
    print "\t...INIT #2..."
    l_h = helix.Helix(l_initkey2)
    print "...ENCRYPT #2...", (l_nonce2, l_plain2)
    l_crypttext, l_tag = l_h.encrypt(l_nonce2, l_plain2)
    print (l_crypttext, l_tag)
    print (l_cipher2, l_mac2)
    assert (l_crypttext, l_tag) == (l_cipher2, l_mac2)
    print "\n\n...DECRYPT #2...", (l_nonce2, l_crypttext, l_tag)
    print (l_plain2, l_h.decrypt(l_nonce2, l_crypttext, l_tag),)
    assert l_plain2 == l_h.decrypt(l_nonce2, l_crypttext, l_tag)


# test #3
if 1:
    l_initkeylst3 = [0x48,0x65,0x6c,0x69,0x78]
    l_noncelst3 = [0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,
                   0x38,0x39,0x61,0x62,0x63,0x64,0x65,0x66]
    l_workingkeylist3 = [0x6c,0x1e,0xd7,0x7a,0xcb,0xa3,0xa1,0xd2,
                         0x8f,0x1c,0xd6,0x20,0x6d,0xf1,0x15,0xda,
                         0xf4,0x03,0x28,0x4a,0x73,0x9b,0xb6,0x9f,
                         0x35,0x7a,0x85,0xf5,0x51,0x32,0x11,0x39]
    l_plainlst3 = [0x48,0x65,0x6c,0x6c,0x6f,0x2c,0x20,0x77,
                   0x6f,0x72,0x6c,0x64,0x21]
    l_cipherlst3 = [0x6c,0x4c,0x27,0xb9,0x7a,0x82,0xa0,0xc5,
                    0x80,0x2c,0x23,0xf2,0x0d]
    l_maclst3 = [0x6c,0x82,0xd1,0xaa,0x3b,0x90,0x5f,0x12,
                 0xf1,0x44,0x3f,0xa7,0xf6,0xa1,0x01,0xd2]
    l_initkey3 = string.join(map(lambda x: chr(x), l_initkeylst3), '')
    l_workkey3 = string.join(map(lambda x: chr(x), l_workingkeylist3), '')
    l_nonce3 = string.join(map(lambda x: chr(x), l_noncelst3), '')
    l_plain3 = string.join(map(lambda x: chr(x), l_plainlst3), '')
    l_cipher3 = string.join(map(lambda x: chr(x), l_cipherlst3), '')
    l_mac3 = string.join(map(lambda x: chr(x), l_maclst3), '')

    print "\n\t...TEST #3..."
    print "\t...INIT #3..."
    l_h = helix.Helix(l_initkey3)
    print "...ENCRYPT #3...", (l_nonce3, l_plain3)
    l_crypttext, l_tag = l_h.encrypt(l_nonce3, l_plain3)
    print (l_crypttext, l_tag)
    print (l_cipher3, l_mac3)
    assert (l_crypttext, l_tag) == (l_cipher3, l_mac3)
    print "\n\n...DECRYPT #3...", (l_nonce3, l_crypttext, l_tag)
    print (l_plain3, l_h.decrypt(l_nonce3, l_crypttext, l_tag),)
    assert l_plain3 == l_h.decrypt(l_nonce3, l_crypttext, l_tag)

# test short plaintext block
if 1:
    initkeylst = [0x78, 0x9a, 0x2c, 0x6e, 0x76, 0x34, 0x59, 0x1e,
                  0x3f, 0x68, 0x4b, 0x64, 0x26, 0xd2, 0x16, 0xfc]
    l_initkey = string.join(map(lambda x: chr(x), initkeylst), '')
    l_nonce  = '\x00\xad\x82E\x00\xb5A\xa2\x11\xca\x08&\x88S\x10d'
    l_plain  = 'LS'
    l_cipher = '\xcdY'
    l_mac    = '\x10\x81\x18\xf9\xd4\xbe\x16\x9d\xa8\xbc7\x800!\x10\xea'

    print "\n\t...TEST short block..."
    print "\t...INIT..."
    l_h = helix.Helix(l_initkey)
    print "...ENCRYPT...", (l_nonce, l_plain)
    l_crypttext, l_tag = l_h.encrypt(l_nonce, l_plain)
    print (l_crypttext, l_tag)
    print (l_cipher, l_mac)
    assert (l_crypttext, l_tag) == (l_cipher, l_mac)
    print "\n\n...DECRYPT...", (l_nonce, l_crypttext, l_tag)
    print (l_plain, l_h.decrypt(l_nonce, l_crypttext, l_tag),)
    assert l_plain == l_h.decrypt(l_nonce, l_crypttext, l_tag)

# test an empty buffer
if 1:
    initkeylst = [0x78, 0x9a, 0x2c, 0x6e, 0x76, 0x34, 0x59, 0x1e,
                  0x3f, 0x68, 0x4b, 0x64, 0x26, 0xd2, 0x16, 0xfc]
    l_initkey = string.join(map(lambda x: chr(x), initkeylst), '')
    l_nonce  = '\x00\xad\x82E\x00\xb5A\xa2\x11\xca\x08&\x88S\x10d'
    l_plain  = ''
    l_cipher = ''
    l_mac    = '\x14\x12j0c\x10>\n\x8dg\x15\x99zq\xd5\xc9'

    print "\n\t...TEST empty block..."
    print "\t...INIT..."
    l_h = helix.Helix(l_initkey)
    print "...ENCRYPT...", (l_nonce, l_plain)
    l_crypttext, l_tag = l_h.encrypt(l_nonce, l_plain)
    print (l_crypttext, l_tag)
    print (l_cipher, l_mac)
    assert (l_crypttext, l_tag) == (l_cipher, l_mac)
    print "\n\n...DECRYPT...", (l_nonce, l_crypttext, l_tag)
    print (l_plain, l_h.decrypt(l_nonce, l_crypttext, l_tag),)
    assert l_plain == l_h.decrypt(l_nonce, l_crypttext, l_tag)

def perftest(i_helix, i_plain, i_nonce):
    l_crypttext, l_tag = i_helix.encrypt(i_nonce, i_plain)
    i_helix.decrypt(i_nonce, l_crypttext, l_tag)

if 0:
    initkeylst = [0x78, 0x9a, 0x2c, 0x6e, 0x76, 0x34, 0x59, 0x1e,
                  0x3f, 0x68, 0x4b, 0x64, 0x26, 0xd2, 0x16, 0xfc]
    l_initkey = string.join(map(lambda x: chr(x), initkeylst), '')
    l_nonce  = '\x00\xad\x82E\x00\xb5A\xa2\x11\xca\x08&\x88S\x10d'
    l_plain  = ''
    l_cipher = ''
    l_mac    = '#\x0c\x86\x9b\x1d\x00\x97\xc0\xfd|B\xd28\xea\xeb,'


    l_file = "H:\spool\shared\R31894.EXE"
    l_fd = open(l_file, 'rb')
    l_plain = l_fd.read()
    l_fd.close()
    print "file:", l_file, "size:", len(l_plain)
    time.sleep(10)
    for x in range(10):
        print "\n\t...TEST very large file..."
        print "plaintext size:", len(l_plain)

        print "\t...INIT..."
        l_h = helix.Helix(l_initkey)
        #print "...ENCRYPT...", (l_nonce, l_plain)
        #perftest(l_h, l_plain, l_nonce)
        profile.run('perftest(l_h, l_plain, l_nonce)')
        time.sleep(2)
    print "########### FINISHED ALL TESTING ##############"
    #time.sleep(20)
    print "done!"


# if we fail any of the asserts, an exception will be thrown,
# and the script will stop before getting to this point.
print "\n\t...ALL TESTS PASSED..."
