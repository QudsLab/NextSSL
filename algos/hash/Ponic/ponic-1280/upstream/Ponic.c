#include "SHA3api_ref.h"

/*Tunable Security Parameters*/
const int ROUNDS=128;
const int POST_ROUNDS=256;

int NLF(BitSequence *x);

/*Constants*/
const int bitsperblock=256;
const int bitsperbyte=8;
const int bytesperblock=32;

/*Sboxess*/
const unsigned char sbox0[256] = {0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d};
const unsigned char sbox1[256] = {218, 87, 92, 101, 242, 44, 221, 84, 28, 155, 55, 43, 158, 246, 223, 16, 120, 116, 202, 54, 214, 211, 219, 194, 197, 60, 172, 65, 199, 25, 152, 61, 121, 104, 82, 191, 135, 36, 249, 68, 239, 13, 63, 110, 165, 136, 71, 67, 125, 127, 114, 73, 7, 11, 210, 235, 212, 4, 163, 175, 201, 47, 134, 62, 243, 107, 122, 70, 146, 167, 200, 248, 29, 253, 21, 156, 139, 66, 228, 226, 96, 220, 123, 149, 23, 192, 12, 118, 166, 184, 217, 90, 17, 69, 49, 222, 237, 229, 181, 115, 141, 190, 37, 208, 24, 124, 159, 111, 14, 129, 244, 77, 193, 161, 0, 30, 207, 9, 245, 251, 102, 2, 41, 130, 34, 106, 187, 182, 75, 140, 142, 203, 51, 64, 1, 40, 81, 56, 225, 35, 177, 15, 31, 153, 100, 83, 97, 174, 113, 59, 131, 179, 18, 224, 8, 78, 32, 95, 19, 170, 38, 132, 79, 195, 109, 189, 46, 173, 183, 45, 52, 215, 196, 33, 103, 22, 216, 233, 144, 119, 91, 80, 168, 143, 232, 137, 94, 231, 205, 198, 85, 93, 180, 162, 178, 76, 186, 185, 108, 26, 128, 42, 209, 89, 169, 112, 188, 151, 27, 105, 39, 157, 150, 236, 227, 58, 48, 230, 53, 57, 206, 255, 88, 250, 117, 241, 126, 240, 3, 10, 154, 72, 20, 238, 254, 160, 74, 176, 148, 6, 147, 5, 145, 50, 133, 247, 86, 98, 171, 234, 99, 204, 213, 252, 138, 164};
const unsigned char sbox2[256] = {162, 198, 227, 166, 25, 154, 90, 6, 115, 218, 210, 120, 187, 52, 188, 215, 224, 205, 91, 185, 62, 43, 110, 153, 117, 17, 253, 67, 3, 42, 216, 251, 112, 163, 0, 4, 113, 242, 36, 28, 46, 223, 30, 89, 219, 39, 55, 142, 7, 60, 87, 234, 102, 190, 130, 139, 209, 69, 175, 93, 141, 104, 174, 232, 50, 212, 13, 131, 38, 180, 168, 70, 204, 40, 246, 235, 201, 11, 33, 94, 44, 214, 233, 231, 118, 68, 161, 244, 125, 122, 140, 155, 238, 250, 41, 27, 192, 8, 137, 86, 220, 189, 178, 165, 182, 177, 167, 213, 121, 51, 138, 134, 128, 169, 96, 202, 225, 239, 18, 101, 56, 157, 82, 176, 237, 181, 245, 199, 100, 59, 184, 158, 228, 24, 99, 240, 66, 73, 200, 119, 152, 123, 20, 151, 106, 164, 114, 9, 207, 255, 74, 173, 57, 16, 109, 243, 111, 186, 105, 129, 47, 241, 92, 45, 26, 127, 171, 48, 29, 1, 147, 31, 80, 84, 208, 54, 252, 193, 49, 156, 98, 85, 103, 195, 79, 21, 145, 236, 14, 230, 203, 23, 150, 247, 194, 211, 159, 191, 22, 64, 126, 143, 249, 179, 160, 206, 217, 124, 229, 77, 88, 132, 37, 183, 12, 172, 83, 146, 97, 136, 35, 95, 144, 10, 135, 5, 19, 32, 63, 71, 78, 61, 148, 196, 15, 133, 72, 76, 107, 2, 58, 170, 149, 75, 116, 81, 65, 254, 248, 53, 108, 222, 197, 34, 221, 226};
const unsigned char sbox3[256] = {71, 47, 90, 46, 1, 123, 33, 4, 117, 219, 157, 252, 173, 95, 182, 176, 89, 223, 208, 249, 37, 45, 247, 100, 128, 48, 131, 196, 232, 233, 20, 65, 14, 16, 224, 91, 59, 11, 82, 202, 30, 127, 2, 141, 225, 72, 158, 175, 84, 77, 43, 103, 166, 114, 228, 149, 169, 73, 246, 167, 36, 164, 129, 220, 122, 107, 142, 201, 85, 17, 148, 53, 9, 162, 156, 40, 111, 178, 116, 210, 199, 124, 108, 163, 251, 8, 61, 184, 52, 119, 106, 203, 83, 76, 143, 62, 186, 44, 66, 190, 54, 165, 222, 150, 242, 216, 238, 41, 248, 137, 69, 187, 153, 172, 19, 155, 104, 160, 49, 51, 255, 93, 170, 125, 185, 214, 34, 161, 78, 177, 146, 236, 204, 189, 179, 38, 254, 97, 133, 87, 174, 212, 113, 139, 94, 120, 211, 171, 88, 205, 206, 13, 135, 24, 226, 243, 102, 192, 86, 145, 29, 7, 134, 96, 50, 98, 63, 12, 101, 81, 35, 250, 234, 231, 144, 56, 207, 193, 64, 21, 92, 240, 57, 168, 18, 27, 74, 213, 217, 147, 237, 28, 183, 152, 132, 25, 15, 221, 31, 60, 109, 67, 200, 3, 229, 99, 112, 244, 22, 215, 253, 239, 55, 75, 191, 121, 126, 227, 197, 198, 194, 26, 195, 136, 70, 241, 42, 159, 235, 110, 154, 23, 209, 6, 80, 115, 105, 218, 118, 39, 10, 188, 32, 245, 0, 5, 138, 181, 79, 68, 58, 230, 140, 180, 130, 151};
const unsigned char sbox4[256] = {59, 232, 192, 227, 22, 7, 188, 72, 44, 122, 222, 32, 210, 16, 199, 221, 166, 37, 213, 64, 83, 27, 208, 123, 106, 254, 84, 118, 180, 67, 110, 82, 165, 172, 28, 103, 157, 241, 62, 212, 24, 1, 235, 203, 201, 231, 142, 9, 237, 255, 109, 197, 238, 159, 70, 152, 190, 135, 144, 94, 252, 214, 243, 21, 15, 168, 26, 95, 215, 248, 11, 150, 251, 207, 85, 236, 121, 36, 140, 223, 99, 209, 31, 158, 20, 205, 89, 51, 130, 71, 53, 154, 225, 184, 151, 6, 73, 155, 240, 77, 160, 198, 52, 242, 90, 133, 169, 0, 136, 148, 129, 185, 156, 195, 93, 107, 74, 120, 167, 4, 76, 246, 200, 253, 117, 38, 153, 63, 78, 113, 174, 128, 149, 138, 3, 87, 55, 96, 132, 211, 186, 23, 196, 233, 217, 226, 250, 49, 13, 54, 41, 179, 100, 68, 175, 194, 141, 164, 60, 247, 134, 229, 147, 124, 102, 101, 12, 119, 61, 69, 143, 187, 75, 80, 177, 81, 33, 46, 98, 14, 25, 234, 40, 218, 108, 56, 48, 224, 88, 202, 228, 45, 127, 79, 191, 2, 183, 91, 10, 189, 193, 244, 239, 17, 181, 146, 65, 173, 34, 115, 18, 145, 161, 57, 170, 66, 19, 104, 35, 131, 5, 171, 216, 8, 139, 220, 137, 126, 29, 116, 92, 176, 47, 219, 230, 105, 178, 111, 249, 162, 112, 97, 206, 42, 204, 182, 86, 39, 245, 58, 163, 30, 50, 43, 114, 125};
const unsigned char sbox5[256] = {200, 186, 59, 152, 249, 39, 65, 2, 124, 239, 174, 188, 66, 214, 238, 128, 145, 191, 44, 112, 42, 172, 4, 240, 163, 27, 45, 199, 6, 147, 108, 102, 134, 197, 132, 109, 92, 14, 138, 25, 26, 49, 114, 18, 60, 175, 149, 135, 130, 235, 43, 106, 111, 164, 50, 194, 201, 142, 126, 185, 9, 212, 224, 253, 206, 84, 3, 189, 165, 118, 180, 144, 158, 69, 29, 242, 161, 34, 79, 121, 51, 234, 82, 71, 183, 198, 56, 125, 208, 207, 218, 176, 13, 205, 184, 169, 76, 195, 219, 22, 32, 156, 223, 113, 15, 110, 94, 209, 38, 215, 137, 204, 90, 136, 33, 182, 107, 20, 168, 225, 127, 53, 23, 155, 226, 80, 139, 154, 177, 178, 81, 246, 232, 122, 78, 222, 119, 116, 146, 217, 97, 30, 87, 221, 150, 148, 67, 91, 173, 196, 115, 8, 129, 74, 228, 16, 68, 213, 237, 48, 52, 123, 159, 245, 62, 210, 254, 101, 233, 47, 248, 120, 24, 12, 241, 229, 100, 181, 5, 70, 95, 61, 83, 166, 0, 117, 21, 89, 10, 236, 98, 63, 64, 99, 141, 131, 37, 143, 157, 19, 230, 104, 88, 179, 251, 151, 216, 41, 35, 250, 75, 96, 133, 170, 36, 57, 193, 77, 46, 231, 85, 93, 54, 40, 160, 162, 187, 255, 73, 227, 247, 11, 171, 103, 202, 220, 55, 211, 86, 243, 31, 17, 1, 190, 203, 244, 72, 140, 105, 252, 28, 192, 167, 7, 153, 58};
const unsigned char sbox6[256] = {250, 184, 41, 219, 253, 18, 40, 95, 122, 198, 9, 159, 211, 178, 15, 176, 45, 163, 128, 65, 124, 61, 67, 3, 181, 22, 112, 133, 167, 34, 4, 246, 196, 146, 186, 129, 210, 142, 179, 109, 32, 59, 156, 141, 30, 99, 1, 222, 24, 49, 238, 119, 215, 207, 244, 80, 137, 21, 66, 12, 96, 201, 157, 169, 54, 193, 29, 33, 132, 107, 46, 177, 251, 105, 229, 138, 255, 194, 243, 89, 241, 106, 94, 117, 101, 120, 144, 76, 216, 173, 87, 25, 152, 52, 240, 83, 153, 78, 8, 155, 224, 247, 85, 108, 214, 225, 127, 90, 69, 164, 86, 154, 131, 175, 10, 235, 20, 126, 140, 28, 143, 190, 57, 195, 64, 110, 116, 53, 223, 168, 220, 37, 231, 51, 189, 158, 245, 50, 93, 134, 147, 55, 74, 82, 212, 79, 0, 183, 118, 84, 237, 19, 208, 209, 218, 172, 6, 73, 113, 200, 43, 188, 249, 62, 161, 36, 58, 239, 100, 103, 130, 145, 150, 248, 136, 135, 97, 205, 13, 192, 233, 98, 27, 226, 148, 16, 242, 185, 92, 236, 149, 60, 23, 88, 39, 217, 5, 228, 11, 230, 71, 68, 213, 202, 139, 234, 199, 221, 204, 72, 63, 171, 7, 56, 165, 197, 114, 254, 35, 182, 42, 81, 174, 191, 75, 26, 206, 31, 187, 151, 203, 162, 125, 115, 91, 252, 166, 2, 48, 121, 123, 227, 17, 160, 170, 180, 14, 102, 232, 70, 38, 111, 47, 77, 44, 104};
const unsigned char sbox7[256] = {202, 69, 195, 232, 45, 148, 39, 255, 65, 78, 161, 168, 185, 49, 207, 90, 34, 227, 189, 103, 186, 32, 19, 131, 196, 41, 33, 204, 101, 97, 229, 155, 141, 149, 215, 88, 122, 79, 248, 85, 218, 107, 118, 212, 171, 132, 246, 237, 220, 18, 17, 86, 84, 66, 126, 219, 48, 109, 252, 55, 51, 68, 23, 194, 42, 46, 247, 116, 20, 4, 145, 21, 242, 35, 142, 8, 6, 211, 3, 64, 235, 117, 150, 236, 31, 47, 76, 244, 130, 12, 102, 239, 228, 108, 157, 143, 30, 166, 73, 2, 210, 250, 91, 57, 16, 93, 201, 221, 174, 43, 92, 234, 206, 62, 190, 197, 104, 9, 253, 37, 173, 83, 249, 98, 67, 159, 152, 95, 80, 36, 198, 74, 15, 113, 10, 199, 119, 191, 192, 135, 187, 127, 245, 40, 94, 5, 230, 77, 129, 22, 58, 121, 154, 243, 177, 13, 96, 238, 114, 110, 1, 208, 71, 162, 151, 89, 180, 144, 169, 60, 205, 140, 146, 26, 184, 14, 53, 133, 222, 99, 63, 44, 87, 124, 81, 38, 175, 231, 240, 125, 167, 153, 170, 158, 181, 54, 156, 139, 7, 224, 217, 233, 128, 59, 134, 209, 115, 24, 241, 138, 254, 56, 70, 123, 176, 100, 193, 75, 164, 183, 223, 50, 136, 182, 226, 82, 25, 179, 160, 29, 214, 178, 105, 188, 147, 106, 27, 0, 52, 111, 216, 251, 203, 28, 172, 72, 61, 213, 112, 200, 165, 163, 225, 120, 137, 11};
const unsigned char sbox8[256] = {234, 18, 95, 174, 87, 89, 32, 213, 231, 237, 207, 100, 162, 165, 152, 71, 235, 27, 253, 205, 108, 22, 90, 218, 77, 111, 233, 220, 251, 137, 247, 13, 55, 74, 38, 175, 195, 112, 91, 7, 161, 37, 125, 63, 2, 116, 23, 163, 169, 133, 166, 10, 69, 172, 93, 115, 8, 229, 141, 156, 12, 65, 204, 67, 227, 203, 143, 117, 61, 167, 0, 81, 242, 31, 109, 146, 51, 45, 66, 106, 68, 243, 142, 29, 60, 52, 248, 232, 249, 239, 145, 245, 147, 54, 150, 252, 173, 188, 194, 134, 225, 236, 168, 202, 98, 110, 151, 36, 223, 177, 197, 184, 181, 114, 132, 170, 39, 140, 226, 80, 56, 120, 50, 83, 191, 124, 153, 148, 42, 16, 102, 136, 219, 78, 43, 255, 33, 5, 135, 160, 164, 82, 122, 24, 154, 196, 149, 185, 72, 128, 21, 129, 57, 206, 210, 222, 86, 131, 64, 121, 6, 97, 73, 199, 4, 44, 35, 179, 118, 192, 59, 88, 180, 246, 47, 176, 157, 96, 14, 200, 123, 158, 25, 92, 113, 104, 215, 99, 214, 241, 217, 159, 254, 187, 209, 190, 3, 183, 127, 198, 186, 1, 15, 103, 201, 144, 17, 105, 19, 211, 26, 130, 107, 212, 75, 139, 85, 101, 244, 238, 48, 228, 84, 49, 138, 53, 189, 79, 28, 40, 240, 178, 155, 11, 221, 70, 250, 34, 94, 76, 216, 30, 62, 224, 46, 9, 20, 171, 208, 193, 126, 41, 58, 119, 182, 230};
const unsigned char sbox9[256] = {138, 250, 6, 19, 218, 189, 67, 246, 197, 223, 143, 69, 25, 154, 171, 8, 65, 26, 49, 253, 252, 173, 170, 97, 144, 152, 55, 243, 106, 255, 222, 14, 33, 164, 121, 114, 73, 224, 209, 201, 9, 183, 135, 158, 37, 178, 150, 153, 116, 43, 81, 249, 64, 216, 162, 98, 5, 188, 120, 41, 145, 72, 231, 101, 32, 74, 244, 75, 159, 181, 147, 146, 95, 137, 151, 2, 213, 245, 100, 221, 56, 82, 31, 76, 248, 59, 128, 11, 79, 165, 87, 174, 34, 92, 168, 155, 30, 166, 94, 242, 228, 27, 182, 205, 233, 80, 89, 12, 172, 230, 20, 232, 236, 66, 96, 140, 251, 208, 115, 111, 118, 204, 142, 226, 229, 58, 156, 198, 240, 117, 52, 108, 85, 36, 112, 192, 28, 237, 225, 10, 177, 48, 61, 62, 84, 3, 42, 212, 77, 110, 202, 200, 136, 68, 235, 16, 163, 191, 141, 206, 90, 133, 127, 24, 4, 83, 29, 129, 149, 7, 160, 194, 109, 220, 203, 132, 187, 179, 214, 35, 207, 45, 99, 219, 186, 91, 184, 227, 44, 40, 47, 234, 13, 102, 241, 247, 196, 122, 60, 167, 239, 161, 126, 193, 103, 210, 199, 148, 195, 175, 238, 254, 15, 169, 134, 131, 104, 119, 57, 217, 124, 107, 190, 180, 46, 211, 38, 63, 71, 50, 86, 185, 1, 139, 130, 22, 54, 88, 17, 0, 123, 125, 176, 113, 18, 93, 70, 157, 105, 215, 23, 78, 39, 51, 21, 53};
const unsigned char sbox10[256] = {249, 47, 155, 107, 205, 241, 117, 82, 208, 108, 177, 40, 156, 227, 72, 28, 18, 147, 174, 144, 199, 176, 210, 149, 7, 100, 128, 232, 91, 127, 36, 70, 25, 26, 170, 193, 104, 116, 242, 60, 77, 92, 222, 238, 152, 191, 110, 34, 148, 143, 217, 172, 29, 234, 209, 202, 120, 215, 31, 42, 250, 200, 192, 184, 252, 161, 56, 122, 233, 39, 182, 16, 246, 74, 10, 65, 247, 197, 126, 87, 19, 20, 133, 106, 52, 48, 225, 96, 86, 102, 167, 163, 124, 142, 207, 251, 43, 79, 45, 206, 159, 81, 243, 134, 183, 178, 226, 224, 71, 109, 57, 129, 6, 190, 38, 9, 32, 69, 67, 13, 130, 158, 24, 145, 235, 90, 203, 49, 37, 216, 0, 131, 113, 58, 27, 3, 213, 123, 139, 244, 88, 11, 115, 1, 162, 185, 146, 219, 212, 23, 180, 54, 169, 218, 44, 254, 62, 112, 164, 141, 118, 136, 95, 68, 22, 121, 15, 189, 229, 151, 138, 236, 186, 221, 33, 137, 204, 201, 171, 85, 187, 157, 84, 160, 220, 101, 51, 53, 76, 237, 98, 245, 255, 2, 5, 17, 55, 135, 175, 231, 61, 75, 223, 214, 195, 239, 119, 93, 73, 35, 140, 125, 166, 80, 196, 181, 89, 248, 4, 30, 78, 64, 59, 103, 198, 168, 63, 228, 97, 50, 83, 14, 173, 194, 8, 154, 179, 240, 150, 188, 99, 153, 66, 230, 114, 21, 46, 253, 211, 132, 165, 94, 105, 41, 12, 111};

/*step() steps the CSR x points to, and returns the value output by the CSRs.*/
int step(long long *x) { 
  unsigned long long xprime = (x[0]>>63)&1;
  unsigned long long yprime = (x[1]>>63)&1;
  x[0] <<= 1;
  x[1] <<= 1;
  x[0] |= yprime;
  x[1] |= xprime;
  return (int)xprime;
}

/*superstep() steps the array of CSRs pointed to by csrs in the irregular manner defined in the supporting PDF.*/
int superstep(long long *lfsrs) {
  BitSequence dump[10]; /*Have a place to put our bytes to feed into the NLF.*/
  BitSequence *cba;    /*Have a pointer to the CSRs as BitSequence, so we can extract individual bytes. (Stands for Csr Byte Array)*/
  int returnval;       /*Used to store the return value of a CSR when stepped.*/
  int x;
  for (x=0; x<10; x++) {
    returnval = step(lfsrs+(x*2)); /*Step csr(x), and store the result.*/
    switch (returnval) {
      case (0) : { step(lfsrs+(((x+1)*2)%12)); break; }      /*If a zero is given, step the next CSR an extra time*/
      case (1) : { step(lfsrs+((((x-1)*2)+12)%12)); break; } /*If a one is given, step the previous CSR and extra time*/
    }
  }
  cba = (BitSequence *)lfsrs; /*Set the Csr Byte Array to be a BitSequence into the CSRs*/
  dump[0] = cba[0]; dump[1] = cba[16]; dump[2] = cba[32]; dump[3] = cba[48]; dump[4] = cba[64]; dump[5] = cba[80]; dump[6] = cba[96]; dump[7] = cba[112]; dump[8] = cba[128]; dump[9] = cba[144]; /*Put the required bytes into dump*/
  returnval=NLF(dump); /*Call our NLF on dump array. The return value is our output.*/
  cba[0] = dump[0]; cba[16] = dump[1]; cba[32] = dump[2]; cba[48] = dump[3]; cba[64] = dump[4]; cba[80] = dump[5]; cba[96] = dump[6]; cba[112] = dump[7]; cba[128] = dump[8]; cba[144] = dump[9]; /*Put the bytes back into the CSRs*/
  return returnval;
}

/* NLF is the core non-linear function! */

int NLF(BitSequence *x) { /*Note: x[0]...x[5] are a,b,c,d,e,f from the supporting documentation PDF.*/
  unsigned char holder; /*To hold x[0] during the rotation.*/
  int i;
  for (i=0; i<6; i++) {
    holder = sbox0[sbox1[x[0]]^
                   sbox2[x[1]]^
                   sbox3[x[2]]^
                   sbox4[x[3]]^
                   sbox5[x[4]]^
                   sbox6[x[5]]^
                   sbox7[x[6]]^
                   sbox8[x[7]]^
                   sbox9[x[8]]^
                   sbox10[x[9]]]; /*Produce the new value of x[0], and store it in holder*/
    x[0] = x[1]; x[1] = x[2]; x[2] = x[3]; x[3] = x[4]; x[4] = x[5]; x[5] = x[6]; x[6] = x[7]; x[7] = x[8]; x[8] = x[9]; x[9] = holder; /*Rotate the values around by 1*/
  }
  return (sbox0[(x[0]+x[1]+x[2]+x[3]+x[4]+x[5]+x[6]+x[7]+x[8]+x[9]) & 255]>>1)&1; /*Return our keystream bit*/
}

/*add() adds in data to the internal state, and steps the CSRs. This is the core processing function*/
void add(long long *lfsr_array, long long *data_array) {
  int i;
  lfsr_array[0] ^= data_array[0]; /*Place the block into the csr(0)*/
  lfsr_array[1] ^= data_array[1]; /*Place the block into the csr(0)*/
  lfsr_array[10] ^= data_array[2]; /*Place the block into the csr(3)*/
  lfsr_array[11] ^= data_array[3]; /*Place the block into the csr(3)*/
  for (i=0; i<ROUNDS; i++) {  /*Perform ROUNDS iterations of the state function.*/
    superstep(lfsr_array);
  }
}

HashReturn Init(hashState *state, int hashbitlen) {
  long long *lfsrdata = (long long *)state->lfsr0; /*Make lfsrdata be a long long array, so we can zero the CSRs efficently.*/
  int i;
  if (hashbitlen < 1 || hashbitlen > 768 || hashbitlen%8 != 0 ) { /*Reject sizes that are too long, or too short, or not divisible by 8.*/
    return BAD_HASHBITLEN;
  }
  for (i=0; i<12; i++) { /*Iterate through csrdata, and zero the whole thing. (In this case, actually "one" the whole thing, not "zero")*/
    lfsrdata[i] = -1;
  }
  state->lfsr1[1] ^= (unsigned char)hashbitlen;      /*Put the low order bits of hashbitlen into csr1, to make the hashsum dependant on the hashsum size*/
  state->lfsr1[0] ^= (unsigned char)(hashbitlen>>8); /*Put the high order bits of hashbitlen into csr1, to make the hashsum dependant on the hashsum size*/
  state->excessblocklength = 0; /*Zero the length of the excess stored data*/
  state->totallength = 0; /*Zero the total length variable*/
  state->hashbitlen = hashbitlen; /*Set the hashbitlen to be the requested hashbitlen*/
  return SUCCESS;
}

HashReturn Update(hashState *state, const BitSequence *data, DataLength databitlen) {
  long long processed=0;   /*The number of bytes of data we have already processed.*/
  long long *lfsr_array = (long long *)state->lfsr0; /*A long long array holder to point to a CSR to efficently update it.*/
  long long *data_array = (long long *)data; /*A long long array holder to point to the data to efficently access it.*/
    /*Add data to our block until we run out, or fill the block*/
  while ((state->excessblocklength < bitsperblock) && ((processed*bitsperbyte) < databitlen)) {
    state->excessblock[state->excessblocklength/bitsperbyte] = data[processed];
    state->excessblocklength += bitsperbyte;
    processed++;
  }
    /*If that first while loop made a new block, hash it in to the internal state*/
  if (state->excessblocklength == bitsperblock) {
    data_array = (long long *)(state->excessblock); /*A long long array holder to point to the data to efficently access it.*/
    add(lfsr_array, data_array); /*Actually perform the required number crunching*/
    state->excessblocklength = 0; /*Now that we processed the block, reset the pointer.*/
  }
    /*While we have more blocks of input, process them.*/
  while ((processed*bitsperbyte)+bitsperblock <= databitlen) {
    data_array = (long long *)(data+processed); /*A long long array holder to point to the data to efficently access it.*/
    add(lfsr_array, data_array); /*Actually perform the required number crunching*/
    processed += bytesperblock; /*Increment our pointer to the next block*/
  }
    /*If any more data is availible, but not in a complete block, save it for later into state->excessblock.*/
  while ((processed*bitsperbyte) < databitlen) {
    state->excessblock[state->excessblocklength/bitsperbyte] = data[processed];
    processed++;
    state->excessblocklength += bitsperbyte;
  }
    /*If our datalen isn't divisible 8, make sure we lower our excessblocklength to respect that the data doesn't end at the end of the byte.*/
  state->excessblocklength += databitlen-(processed*bitsperbyte);
  state->excessblocklength %= bitsperblock;
  return SUCCESS;
}

HashReturn Final(hashState *state, BitSequence *hashval) {
  long long *lfsr_data = (long long *)state->lfsr0;
  int i;
  state->excessblock[state->excessblocklength/bitsperbyte] |= 128>>(state->excessblocklength%bitsperbyte); /*Pad the excess message with a 1*/
  state->excessblock[state->excessblocklength/bitsperbyte] &= 32640>>(state->excessblocklength%bitsperbyte); /*Pad the last byte with zeros*/
    /*While there is more to pad, pad it.*/
  for (i=(state->excessblocklength+bitsperbyte)/bitsperbyte; i<32; i++) {
    state->excessblock[i] = 0; /*Zero the excess space after the padding bit.*/
  }
  add(lfsr_data, (long long *)state->excessblock); /*Process the padded excess block*/
    /*Perform POST_ROUNDS iterations of the state function.*/
  for (i=0; i<POST_ROUNDS; i++) {
    superstep(lfsr_data);
  }
    /*For each byte in the requested hashbitlen, generate a byte, and output it.*/
  for (i=0; i<state->hashbitlen/bitsperbyte; i++) {
    { int bit; hashval[i] = 0; for (bit = 0; bit < 8; bit++) hashval[i] ^= (BitSequence)(superstep(lfsr_data)<<bit); } /* NextSSL: order fixed, bit 0 first */
  }
  return SUCCESS;
}

HashReturn Hash(int hashbitlen, const BitSequence *data, DataLength databitlen, BitSequence *hashval) {
  hashState internalstate; /*To store the state.*/
  if (hashbitlen < 1 || hashbitlen > 768 || hashbitlen%8 != 0 ) { /*Reject sizes that are too long, or too short, or not divisible by 8.*/
    return BAD_HASHBITLEN;
  }
  Init(&internalstate, hashbitlen);         /*Init the memory*/
  Update(&internalstate, data, databitlen); /*Update it with the data*/
  Final(&internalstate, hashval);           /*Finalize the state, and save the result where requested*/
  return SUCCESS;
}

