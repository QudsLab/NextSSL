long teab( long * v, long n , long * k ) {
unsigned long z=v[n-1], sum=0,e,
DELTA=0x9e3779b9 ;
long m, p, q ;
if ( n>1) {
/* Coding Part */
q=6+52/n ;
while (q-- > 0)         {
sum += DELTA ;
e = sum>>2&3 ;
for (p=0 ; p<n ; p++ )
z=v[p] += (z<<4 ^ z>>5) + z ^ k[p&3^e] + sum ;
                        }
return 0 ; }
/* Decoding Part */
else if (n<-1) {
n= -n ;
q=6+52/n ;
sum=q*DELTA ;
while (sum != 0) {
e= sum>>2 & 3 ;
for (p=n-1 ; p>0 ; p-- )       {
z=v[p-1] ;
v[p] -= (z<<4 ^ z>>5) + z ^ k[p&3^e] + sum ;
                               }
z=v[n-1] ;
v[0] -= (z<<4 ^ z>>5) + z ^ k[p&3^e] + sum ;
sum-=DELTA ; }
return 0 ; }
return 1 ; } /* Signal n=0 */
