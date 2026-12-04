# KAT provenance: spritz

- Source: examples/SpritzStreamTest/SpritzStreamTest.ino of https://github.com/abderraouf-adjal/ArduinoSpritzCipher at d089f368: testVector1..3 (32 bytes each) for the keys 'ABC', 'spam', 'arcfour', checked through spritz_setup + spritz_random8. They match the keystream test vectors of the Spritz paper (Rivest and Schuldt 2014), so they do not depend on the C code under test.
- Replayed as keystream over 32 zero bytes (XOR with zero data).
