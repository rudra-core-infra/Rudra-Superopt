/* Ascon S-box chi + parity mixing step: straight-line CT C function for --c-file */
uint64_t ascon_sbox_step(uint64_t a, uint64_t b, uint64_t c) {
    uint64_t chi = a ^ ((~b) & c);
    return chi;
}
