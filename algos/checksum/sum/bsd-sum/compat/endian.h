/* NextSSL compat (not upstream): htobe16 is used only by the never called print functions of src/sum.c. */
#define htobe16(x) (x)
