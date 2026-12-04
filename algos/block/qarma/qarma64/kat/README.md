# KAT provenance: qarma64

- Source: `check_box[3]` (sigma2 set, the uncommented one) and the inputs in main() of code/QARMA64.c at d8c70038 of https://github.com/Phantom1003/QARMA64.
- plaintext fb623599da6e8127, w0 84be85ce9804e94b, k0 ec2802d4e0a488e9, tweak 477d469dec0b8762; r=5 -> c003b93999b33765, r=6 -> 270a787275c48d10, r=7 -> 5c06a7501b63b2fd. These are the vectors of the QARMA paper (independent of the code under test).
- The sigma0 and sigma1 vectors in the file are commented out and the S-box is not selectable here.
