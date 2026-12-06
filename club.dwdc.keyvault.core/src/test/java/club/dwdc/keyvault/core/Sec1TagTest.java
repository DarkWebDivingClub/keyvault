package club.dwdc.keyvault.core;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * API 0.6.0 section 5: a P-256 peer key is SEC1 compressed (33 bytes, tag 02
 * or 03) or uncompressed (65 bytes, tag 04). Every other tag is an invalid
 * point, including the X9.62 hybrid 06/07 that Bouncy Castle decodes.
 * Bug: keymaster-wks plan/bugs/keyvault-java-sec1-hybrid-point-accepted.md.
 */
class Sec1TagTest {

    private static final String ALICE = "abandon abandon abandon abandon abandon abandon abandon abandon "
            + "abandon abandon abandon about";
    /** m/44'/1240'/mangle("alice@atlanta.com")'/4'/0': Alice's S/MIME P-256 key. */
    private static final int[] SMIME = {0x8000002C, 0x800004D8, 0xF48B0A69, 0x80000004, 0x80000000};

    @Test
    void onlyTags02_03And04AreTaken() {
        KeyVault v = new Bip32KeyVault(ALICE);
        byte[] uncompressed = v.execute(Alg.P256, KeyVault.FN_GET_PUBLIC_KEY, 0, null, SMIME).data();
        byte[] compressed = new byte[33];
        compressed[0] = (byte) (0x02 | (uncompressed[64] & 1));
        System.arraycopy(uncompressed, 1, compressed, 1, 32);

        for (int tag = 0; tag < 256; tag++) {
            byte[] p65 = uncompressed.clone();
            p65[0] = (byte) tag;
            int want65 = tag == 0x04 ? VaultResult.OK : VaultResult.ERR_CRYPTO_FAILURE;
            assertEquals(want65, v.execute(Alg.P256, KeyVault.FN_KEY_AGREEMENT, 0, p65, SMIME).status(),
                    String.format("65 bytes, tag %02x", tag));

            byte[] p33 = compressed.clone();
            p33[0] = (byte) tag;
            // 02 and 03 are both valid: x with either y (the point or its negation).
            int want33 = tag == 0x02 || tag == 0x03 ? VaultResult.OK : VaultResult.ERR_CRYPTO_FAILURE;
            assertEquals(want33, v.execute(Alg.P256, KeyVault.FN_KEY_AGREEMENT, 0, p33, SMIME).status(),
                    String.format("33 bytes, tag %02x", tag));
        }
    }
}
