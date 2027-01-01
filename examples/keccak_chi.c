// Keccak chi row step: straight-line constant-time C function for --c-file
// Collapses to a single AVX-512 VPTERNLOGQ(a, b, c, 0xD2) instruction.
static inline uint64_t keccak_chi_row(uint64_t a, uint64_t b, uint64_t c) {
    uint64_t nb = ~b;
    uint64_t t = nb & c;
    return a ^ t;
}
