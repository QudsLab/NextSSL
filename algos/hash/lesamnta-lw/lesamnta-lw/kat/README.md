# KAT provenance: lesamnta-lw

- Source: README.md of https://github.com/kuwakado/Lesamnta-LW at dc73cfc6 (output of `lesamnta-LW message1.txt`, `message2.txt`, `message3.txt`); the message bytes are the files message1.txt ('abc'), message2.txt (32 x 'L'), message3.txt (1000 bytes, '0123456789' x 100), checked.
- Same-source vectors: the values are what the upstream code prints. The paper's own value for 'abc' (starts 25588c1d3...) is not used because the upstream README says it is incorrect and only that prefix is known here.
- To do: obtain an independent vector (ISO/IEC 29192-5 or a second implementation) before lifting the tier.
